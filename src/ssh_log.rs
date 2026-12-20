//! Trust only journald's process metadata. Offered keys are not failed logins.
//! Keep the candidate and journal cursor in the same transaction across restarts.
use crate::*;
use regex::Regex;
use rusqlite::{OptionalExtension, params};
use std::sync::LazyLock;

static AUTH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(Failed|Accepted|Partial) (password|publickey|keyboard-interactive(?:/pam)?|hostbased|gssapi-with-mic|none) for (invalid user )?(\S+) from ([0-9a-fA-F.:]+) port ([0-9]{1,5})(?: ssh2(?:: (.*))?)?(?: \[preauth\])?$").unwrap()
});
static END: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:Connection (?:closed|reset) by|Disconnected from|Disconnecting|Received disconnect from|(?:error: )?maximum authentication attempts exceeded for)(?: (?:authenticating user |invalid user |user )?\S+(?: from)?)? ([0-9a-fA-F.:]+) port ([0-9]{1,5})(?: ssh2|:.*)? \[preauth\]$").unwrap()
});
static FP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_@.-]+ (SHA256:[A-Za-z0-9+/]{43})$").unwrap());
pub struct Message<'a> {
    pub ip: IpAddr,
    port: u16,
    pub accepted: bool,
    partial: bool,
    method: &'a str,
    invalid: bool,
    account: Option<&'a str>,
    fingerprint: Option<&'a str>,
}

pub fn parse(v: &Value) -> Option<Message<'_>> {
    if v["_UID"] != "0" || !matches!(v["_COMM"].as_str()?, "sshd" | "sshd-session" | "sshd-auth") {
        return None;
    }
    let line = v["MESSAGE"].as_str()?;
    if line.len() > 4096 || line.contains(['\r', '\n', '\0']) {
        return None;
    }
    let (address, port, accepted, method, invalid, account, fingerprint) =
        if let Some(c) = AUTH.captures(line) {
            let accepted = &c[1] == "Accepted";
            let method = c.get(2)?.as_str();
            let invalid = c.get(3).is_some();
            if (!accepted && method == "none") || (accepted && invalid) {
                return None;
            }
            // Do not store attempted names, key material or free-form key comments.
            let account = c.get(4).map(|m| m.as_str()).filter(|s| {
                accepted
                    && s.len() <= 128
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.$@".contains(&b))
            });
            let fingerprint = if method == "publickey" && account.is_some() {
                c.get(7)
                    .and_then(|s| FP.captures(s.as_str()))
                    .and_then(|f| f.get(1))
                    .map(|f| f.as_str())
            } else {
                None
            };
            (
                c.get(5)?,
                c.get(6)?,
                accepted,
                method,
                invalid,
                account,
                fingerprint,
            )
        } else {
            let c = END.captures(line)?;
            (c.get(1)?, c.get(2)?, false, "preauth", false, None, None)
        };
    let port = port.as_str().parse::<u16>().ok()?;
    let ip = address.as_str().parse::<IpAddr>().ok()?.to_canonical();
    if port == 0 || ip.is_unspecified() || ip.is_multicast() {
        return None;
    }
    Some(Message {
        partial: line.starts_with("Partial "),
        ip,
        port,
        accepted,
        method,
        invalid,
        account,
        fingerprint,
    })
}

fn signal(db: &Db, stamp: i64, name: &str) -> Result<()> {
    db.0.execute(
        "INSERT INTO ssh_daily VALUES(?,?,1) ON CONFLICT(day,signal) DO UPDATE SET n=n+1",
        params![day(stamp), name],
    )?;
    Ok(())
}
pub fn stats(db: &Db, d: &str) -> Result<Value> {
    let mut out = json!({"password_failed":0,"publickey_failed":0,"other_failed":0,"invalid_user":0,
        "publickey_accepted":0,"other_accepted":0,"key_rejections":0,"preauth_closed":0});
    let mut q = db.0.prepare("SELECT signal,n FROM ssh_daily WHERE day=?")?;
    let mut rows = q.query([d])?;
    while let Some(r) = rows.next()? {
        out[r.get::<_, String>(0)?] = json!(r.get::<_, i64>(1)?);
    }
    Ok(out)
}
pub fn recent(db: &Db, limit: i64) -> Result<Value> {
    let mut q = db.0.prepare(
        "SELECT e.at,e.kind,e.origin,s.method,s.invalid,s.account,s.fingerprint,r.result,
                c.generation,c.hold_fast,c.hold_slow,c.action,a.outcome
        FROM ssh_detail s JOIN events e ON e.id=s.id
        LEFT JOIN ssh_review r ON r.id=s.id
        LEFT JOIN ssh_context c ON c.id=s.id
        LEFT JOIN guard_actions a ON a.id=c.action ORDER BY s.id DESC LIMIT ?",
    )?;
    let rows=q.query_map([limit],|r|Ok(json!({
        "time":r.get::<_,i64>(0)?,"result":r.get::<_,String>(1)?,"source":r.get::<_,String>(2)?,
        "method":r.get::<_,String>(3)?,"invalid_user":r.get::<_,bool>(4)?,
        "account":r.get::<_,Option<String>>(5)?,"fingerprint":r.get::<_,Option<String>>(6)?,
        "key_review":r.get::<_,Option<String>>(7)?,
        "policy_generation":r.get::<_,Option<i64>>(8)?,
        "pending_fast":r.get::<_,Option<bool>>(9)?,
        "pending_slow":r.get::<_,Option<bool>>(10)?,
        "action_id":r.get::<_,Option<i64>>(11)?,
        "action_state":r.get::<_,Option<String>>(12)?
    })))?.collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(
        json!({"logins":rows,"ssh_today":stats(db,&day(now()))?,"ssh_logging":ssh_auth::logging(),"journal_active":defense::journal_active()}),
    )
}

// Compare every successful login to the *current* approved account baseline.
// Notification suppression is separate and is invalidated on baseline changes.
fn review_key(
    db: &Db,
    p: &Policy,
    event: i64,
    source: &str,
    user: &str,
    fp: Option<&str>,
    at: i64,
) -> Result<()> {
    let Some(fp) = fp else {
        // Certificates, external authorization and missing fingerprint detail
        // cannot be evaluated as ordinary authorized_keys entries.
        db.0.execute(
            "INSERT INTO ssh_review VALUES(?,'unverifiable','')",
            [event],
        )?;
        return signal(db, at, "key_unverifiable");
    };
    let baseline = db.get::<Value>("baseline")?;
    let generation: String = db.0.query_row(
        "SELECT coalesce((SELECT sha FROM kv WHERE key='baseline'),'')",
        [],
        |r| r.get(0),
    )?;
    let passwd = fs::read_to_string("/etc/passwd").unwrap_or_default();
    let approved = baseline
        .as_ref()
        .and_then(|b| reviewed(b, &passwd, user, fp));
    let previous =
        db.0.query_row(
            "SELECT baseline,result,notified FROM ssh_identities WHERE account=? AND fingerprint=?",
            params![user, fp],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            },
        )
        .optional()?;
    let known = previous
        .as_ref()
        .is_some_and(|(_, s, _)| matches!(s.as_str(), "matched" | "removed"));
    let (result, level, kind, text) = match approved {
        Some(true) => ("matched", 1, "key_match", ""),
        Some(false) if known => (
            "removed",
            3,
            "key_mismatch",
            "曾匹配的登录指纹已移出该账号基线，请核对外部授权",
        ),
        Some(false) => (
            "mismatch",
            3,
            "key_mismatch",
            "登录指纹未列入该账号基线，核对公钥和外部授权来源",
        ),
        None => (
            "unreviewed",
            2,
            "new_key",
            "没有可比的账号基线，请核对登录指纹",
        ),
    };
    db.0.execute(
        "INSERT INTO ssh_review VALUES(?,?,?)",
        params![event, result, generation],
    )?;
    signal(db, at, &format!("key_{result}"))?;
    let mut notified = previous
        .filter(|(rev, state, _)| rev == &generation && state == result)
        .map_or(0, |(_, _, t)| t);
    if approved != Some(true)
        && (0..=600).contains(&(now() - at))
        && p.defense.identity != defense::Response::Off
        && at - notified >= 3600
    {
        p.defense
            .identity
            .emit(db, level, kind, source, &format!("{text} · {user} · {fp}"))?;
        notified = at;
    }
    db.0.execute(
        "INSERT INTO ssh_identities VALUES(?,?,?,?,?,?)
         ON CONFLICT(account,fingerprint) DO UPDATE SET baseline=excluded.baseline,
         result=excluded.result,last_seen=excluded.last_seen,notified=excluded.notified
         WHERE excluded.last_seen>=ssh_identities.last_seen",
        params![user, fp, generation, result, at, notified],
    )?;
    Ok(())
}
fn reviewed(base: &Value, passwd: &str, user: &str, fp: &str) -> Option<bool> {
    let home = passwd
        .lines()
        .find(|line| line.split(':').next() == Some(user))?
        .split(':')
        .nth(5)?;
    if !home.starts_with('/') {
        return None;
    }
    let path = Path::new(home).join(".ssh/authorized_keys");
    let mut result = None;
    for name in [path.to_str()?, &credentials::file(user)] {
        if let Some(ids) = base["files"][name]["keys"].as_array() {
            if ids
                .iter()
                .filter_map(Value::as_str)
                .any(|id| id.split_once(' ').is_some_and(|(_, id)| id == fp))
            {
                return Some(true);
            }
            result = Some(false);
        }
    }
    result
}

impl Message<'_> {
    fn session(&self, v: &Value) -> Option<String> {
        let boot = v["_BOOT_ID"].as_str()?;
        let pid = v["_PID"].as_str()?.parse::<u32>().ok()?;
        if boot.len() != 32 || !boot.bytes().all(|b| b.is_ascii_hexdigit()) || pid == 0 {
            return None;
        }
        Some(format!("{boot}/{pid}/{}/{}", self.ip, self.port))
    }

    // Return a verdict only for completed evidence. Missing terminal lines
    // expire without turning an interrupted journal into a ban.
    pub fn record(
        mut self,
        db: &Db,
        p: &Policy,
        source: &str,
        v: &Value,
        stamp: i64,
    ) -> Result<Option<(bool, i64, i64)>> {
        let session = self.session(v);
        let mut started = v["__REALTIME_TIMESTAMP"]
            .as_str()
            .and_then(|s| s.parse().ok())
            .unwrap_or(stamp * 1_000_000);
        if !self.accepted && !self.partial && self.method == "publickey" {
            signal(db, stamp, "key_rejections")?;
            if let Some(id) = session {
                db.0.execute(
                    "INSERT INTO ssh_pending VALUES(?,?,?,?)
                     ON CONFLICT(session) DO UPDATE SET at=excluded.at,invalid=excluded.invalid,
                     micros=CASE WHEN excluded.at-ssh_pending.at<=600 THEN ssh_pending.micros ELSE excluded.micros END",
                    params![id, stamp, self.invalid,started],
                )?;
            }
            return Ok(None);
        }
        let pending = if let Some(id) = session {
            db.0.query_row(
                "DELETE FROM ssh_pending WHERE session=? RETURNING at,invalid,micros",
                [id],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, bool>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                },
            )
            .optional()?
        } else {
            None
        };
        if self.partial {
            // A key satisfied the first step of multi-factor authentication.
            return Ok(None);
        }
        if self.method == "preauth" {
            signal(db, stamp, "preauth_closed")?;
            let Some((_, invalid, micros)) =
                pending.filter(|(at, _, _)| (0..=600).contains(&(stamp - at)))
            else {
                return Ok(None);
            };
            self.method = "publickey";
            self.invalid = invalid;
            started = micros;
        }
        let kind = if self.accepted { "accepted" } else { "failed" };
        let category = match (self.accepted, self.method) {
            (true, "publickey") => "publickey_accepted",
            (true, _) => "other_accepted",
            (false, "publickey") => "publickey_failed",
            (false, "password") => "password_failed",
            _ => "other_failed",
        };
        signal(db, stamp, category)?;
        if self.invalid {
            signal(db, stamp, "invalid_user")?
        }
        db.event(stamp, kind, source, 0)?;
        let event = db.0.last_insert_rowid();
        if self.accepted
            && self.method == "publickey"
            && let Some(user) = self.account
        {
            review_key(db, p, event, source, user, self.fingerprint, stamp)?;
        }
        db.0.execute(
            "INSERT INTO ssh_detail VALUES(?,?,?,?,?)",
            params![
                event,
                self.method,
                self.invalid,
                self.account,
                self.fingerprint
            ],
        )?;
        let outcome = if self.accepted { "成功" } else { "失败" };
        let scope = if self.invalid { " · 无效用户" } else { "" };
        incidents::emit(
            db,
            1,
            kind,
            source,
            &format!("SSH {} 认证{outcome}{scope}", self.method),
        )?;
        db.0.execute("INSERT INTO days VALUES(?,0,0,?,?,NULL) ON CONFLICT(day) DO UPDATE SET failed=failed+excluded.failed,accepted=accepted+excluded.accepted",params![day(stamp),!self.accepted,self.accepted])?;
        Ok(Some((self.accepted, started, event)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const FP1: &str = "SHA256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const FP2: &str = "SHA256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const REJECT: &str = "Failed publickey for alice from 192.0.2.5 port 1234 ssh2";
    const END1: &str =
        "Connection closed by authenticating user alice 192.0.2.5 port 1234 [preauth]";

    fn row(text: &str, pid: &str) -> Value {
        json!({"_UID":"0","_COMM":"sshd-session","_BOOT_ID":"123456789abcdef0123456789abcdef0","_PID":pid,"MESSAGE":text})
    }
    fn push(db: &Db, line: &str, pid: &str, at: i64) -> Result<Option<bool>> {
        let v = row(line, pid);
        let event = parse(&v).expect("recognized SSH message");
        let p = defense::fresh();
        let source = p.scope(event.ip).to_string();
        Ok(db
            .tx(|| event.record(db, &p, &source, &v, at))?
            .map(|v| v.0))
    }
    #[test]
    fn separate_connections_success_and_expiry() -> Result<()> {
        let db = Db::prepare(rusqlite::Connection::open_in_memory()?)?;
        let at = now();
        for i in ["1", "1", "2", "3"] {
            assert_eq!(push(&db, REJECT, i, at)?, None)
        }
        // Connection 1 authenticates, 2 closes, 3 expires, 4 had no evidence.
        let accepted =
            format!("Accepted publickey for alice from 192.0.2.5 port 1234 ssh2: ED25519 {FP1}");
        assert_eq!(push(&db, &accepted, "1", at)?, Some(true));
        assert_eq!(push(&db, END1, "1", at)?, None);
        assert_eq!(push(&db, END1, "2", at)?, Some(false));
        assert_eq!(push(&db, END1, "2", at)?, None);
        assert_eq!(push(&db, END1, "3", at + 601)?, None);
        assert_eq!(push(&db, END1, "4", at)?, None);
        assert_eq!(push(&db, &accepted, "5", at)?, Some(true));
        push(&db, REJECT, "8", at)?;
        assert_eq!(
            push(
                &db,
                "Partial publickey for alice from 192.0.2.5 port 1234 ssh2",
                "8",
                at
            )?,
            None
        );
        assert_eq!(push(&db, END1, "8", at)?, None);
        let s = stats(&db, &day(at))?;
        assert_eq!(s["key_rejections"], 5);
        assert_eq!(s["publickey_failed"], 1);
        assert_eq!(s["publickey_accepted"], 2);
        assert_eq!(db.count("failed", "192.0.2.5/32", 0)?, 1);
        assert_eq!(
            db.0.query_row(
                "SELECT SUM(hits) FROM incidents WHERE kind='new_key'",
                [],
                |r| r.get::<_, i64>(0)
            )?,
            1
        );
        assert_eq!(
            db.0.query_row(
                "SELECT fingerprint FROM ssh_detail WHERE account='alice'",
                [],
                |r| r.get::<_, String>(0)
            )?,
            FP1
        );
        db.0.execute("DELETE FROM events", [])?;
        assert_eq!(
            db.0.query_row("SELECT count(*) FROM ssh_detail", [], |r| r
                .get::<_, i64>(0))?,
            0
        );
        Ok(())
    }
    #[test]
    fn auth_methods_and_invalid_accounts() -> Result<()> {
        let db = Db::prepare(rusqlite::Connection::open_in_memory()?)?;
        let at = now();
        let line = "Failed password for invalid user unknown from 192.0.2.5 port 1234 ssh2";
        push(&db, REJECT, "1", at)?;
        assert_eq!(push(&db, line, "1", at)?, Some(false));
        assert_eq!(push(&db, END1, "1", at)?, None);
        assert_eq!(
            push(
                &db,
                "Failed keyboard-interactive/pam for root from ::ffff:192.0.2.5 port 999 ssh2",
                "2",
                at
            )?,
            Some(false)
        );
        let invalid = "Failed publickey for invalid user unknown from 2001:db8::a port 444 ssh2";
        push(&db, invalid, "9", at)?;
        assert_eq!(
            push(
                &db,
                "Disconnected from invalid user unknown 2001:db8::a port 444 [preauth]",
                "9",
                at
            )?,
            Some(false)
        );
        let s = stats(&db, &day(at))?;
        assert_eq!(s["password_failed"], 1);
        assert_eq!(s["other_failed"], 1);
        assert_eq!(s["publickey_failed"], 1);
        assert_eq!(s["invalid_user"], 2);
        assert_eq!(db.count("failed", "192.0.2.5/32", 0)?, 2);
        Ok(())
    }
    #[test]
    fn ignore_negotiation_and_malformed_evidence() {
        for text in ["Postponed publickey", "Failed none", "Invalid user"] {
            assert!(
                parse(&row(
                    &format!("{text} for alice from 192.0.2.5 port 1234 ssh2"),
                    "1"
                ))
                .is_none()
            );
        }
        for text in [
            REJECT.replace("1234", "65536"),
            format!("{REJECT}\n{END1}"),
            REJECT.replace("alice", "fake from 10.0.0.1 port 4242"),
        ] {
            assert!(parse(&row(&text, "1")).is_none());
        }
        for text in [
            "Connection reset by 192.0.2.5 port 1234 [preauth]",
            "Disconnecting authenticating user alice 192.0.2.5 port 1234: Too many authentication failures [preauth]",
            "error: maximum authentication attempts exceeded for alice from 192.0.2.5 port 1234 ssh2 [preauth]",
        ] {
            assert!(parse(&row(text, "1")).is_some());
        }
    }
    #[test]
    fn mismatch_is_a_local_alert_not_a_failed_login() -> Result<()> {
        let db = Db::prepare(rusqlite::Connection::open_in_memory()?)?;
        let passwd = fs::read_to_string("/etc/passwd")?;
        let home = passwd
            .lines()
            .find(|s| s.starts_with("root:"))
            .unwrap()
            .split(':')
            .nth(5)
            .unwrap();
        let path = Path::new(home).join(".ssh/authorized_keys");
        let mut base = json!({"files":{}});
        base["files"][path.to_str().unwrap()] = json!({"keys":[format!("ssh-ed25519 {FP1}")]});
        db.set("baseline", &base)?;
        for fp in [FP1, FP2, FP2] {
            let line =
                format!("Accepted publickey for root from 192.0.2.5 port 1234 ssh2: ED25519 {fp}");
            assert_eq!(push(&db, &line, "2", now())?, Some(true));
        }
        assert_eq!(db.today_failed()?, 0);
        assert_eq!(db.ban_counts()?, (0, 0, 0));
        assert_eq!(
            db.0.query_row(
                "SELECT SUM(hits) FROM incidents WHERE kind='key_mismatch' AND level=3",
                [],
                |r| r.get::<_, i64>(0)
            )?,
            1
        );
        Ok(())
    }
    #[test]
    fn same_key_after_baseline_change_is_reviewed_again() -> Result<()> {
        let db = Db::prepare(rusqlite::Connection::open_in_memory()?)?;
        let passwd = fs::read_to_string("/etc/passwd")?;
        let home = passwd
            .lines()
            .find(|s| s.starts_with("root:"))
            .unwrap()
            .split(':')
            .nth(5)
            .unwrap();
        let path = Path::new(home).join(".ssh/authorized_keys");
        let mut baseline = json!({"files":{}});
        let line =
            format!("Accepted publickey for root from 192.0.2.5 port 1234 ssh2: ED25519 {FP1}");
        let t = now();
        for (idx, key, state) in [
            (0, FP1, "matched"),
            (1, FP2, "removed"),
            (2, FP2, "removed"),
            (3, FP1, "matched"),
        ] {
            baseline["files"][path.to_str().unwrap()] =
                json!({"keys":[format!("ssh-ed25519 {key}")]});
            db.set("baseline", &baseline)?;
            assert_eq!(push(&db, &line, "2", t)?, Some(true));
            assert_eq!(
                db.0.query_row(
                    "SELECT result FROM ssh_review ORDER BY id DESC LIMIT 1",
                    [],
                    |r| r.get::<_, String>(0)
                )?,
                state,
                "{idx}"
            );
        }
        assert_eq!(
            db.0.query_row(
                "SELECT sum(hits) FROM incidents WHERE kind='key_mismatch'",
                [],
                |r| r.get::<_, i64>(0)
            )?,
            1
        );
        assert_eq!(db.ban_counts()?, (0, 0, 0));
        let external = "Accepted publickey for root from 192.0.2.5 port 1234 ssh2";
        push(&db, external, "3", t)?;
        assert_eq!(
            db.0.query_row(
                "SELECT result FROM ssh_review ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get::<_, String>(0)
            )?,
            "unverifiable"
        );
        Ok(())
    }
    #[test]
    fn only_compare_the_login_accounts_reviewed_keys() {
        let passwd =
            "alice:x:1234:1234::/home/alice:/bin/bash\nbob:x:1235:1235::/home/bob:/bin/bash";
        let base = json!({"files":{"/home/alice/.ssh/authorized_keys":{"keys":[format!("ssh-ed25519 {FP1}")]},
            "/home/bob/.ssh/authorized_keys":{"keys":[format!("ssh-ed25519 {FP2}")]}}});
        assert_eq!(reviewed(&base, passwd, "alice", FP1), Some(true));
        assert_eq!(reviewed(&base, passwd, "alice", FP2), Some(false));
        assert_eq!(reviewed(&base, passwd, "missing", FP1), None);
    }
}
