use crate::*;
use regex::Regex;
use rusqlite::params;
use std::io::{BufRead, BufReader};
use std::process::Stdio;
use std::sync::LazyLock;
static MESSAGE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(Failed|Accepted) (?:password|publickey|keyboard-interactive(?:/pam)?|none|hostbased) for (?:invalid user )?.* from ([0-9a-fA-F.:]+) port [0-9]{1,5}(?: |$)").unwrap()
});

fn login(v: &Value) -> Option<(bool, IpAddr)> {
    if v["_UID"] != "0" || !matches!(v["_COMM"].as_str()?, "sshd" | "sshd-session" | "sshd-auth") {
        return None;
    }
    let caps = MESSAGE.captures(v["MESSAGE"].as_str()?)?;
    Some((
        &caps[1] == "Accepted",
        caps[2].parse::<IpAddr>().ok()?.to_canonical(),
    ))
}
pub fn change(db: &Db, b: &Ban) -> Result<()> {
    if db.has("dirty")? {
        firewall::reconcile(&db.bans()?)?;
        db.del("dirty")?;
    }
    let set = b.set()?;
    let existing = db.has_ban(b)?;
    ensure!(existing || b.until > now(), "no active entry in {set}");
    // The database is authoritative. A crash between the two writes leaves
    // a durable dirty bit. Replay is scoped to the timed sets only.
    db.tx(|| {
        db.set("dirty", &true)?;
        db.set(
            "dynamic",
            &(db.get::<u64>("dynamic")?.unwrap_or_default() + 1),
        )?;
        if b.kind == "auto" && b.until > now() {
            db.0.execute(
                "INSERT INTO penalties VALUES(?,?)",
                params![b.network.to_string(), now()],
            )?;
        }
        db.save_ban(b)
    })?;
    let applied = {
        let _gate = db::named_lock("netlink")?;
        firewall::timed(b, existing)
    };
    if let Err(err) = applied {
        eprintln!("point update: {err}; reconciling dynamic sets");
        firewall::reconcile(&db.bans()?)
            .context("saved to database; kernel replay pending, run health --repair")?;
    }
    db.tx(|| {
        db.del("dirty")?;
        let active = b.until > now();
        incidents::emit(
            db,
            if active && b.kind == "auto" { 3 } else { 1 },
            if active { &b.kind } else { "removed" },
            &b.network.to_string(),
            &if b.permanent() {
                "永久 SSH 自动封禁".into()
            } else if active {
                format!("限时条目 {} 秒", b.until - now())
            } else {
                "解除限时或自动规则".into()
            },
        )?;
        db.event(
            now(),
            if b.until > now() { &b.kind } else { "removed" },
            &b.network.to_string(),
            (b.until - now()).max(0),
        )
    })
    .context("entry applied; event receipt pending, check bans and health")
}
pub fn manual(db: &Db, kind: &str, ip: IpAddr, ttl: Option<i64>, preview: bool) -> Result<()> {
    let _l = db::lock()?;
    policy::ready(db)?;
    let p = db.head()?.policy;
    ensure!(matches!(kind, "manual" | "trust" | "auto"), "unknown kind");
    ensure!(
        !ip.is_multicast() && !ip.is_unspecified(),
        "expected unicast"
    );
    if ttl.is_some() && kind != "trust" {
        ensure!(
            kind != "auto"
                && !p.trusted(ip)
                && !db.whitelisted(ip)?
                && peer().map(|v| v.0) != Some(ip),
            "protected address or invalid action"
        )
    }
    if preview {
        return Ok(());
    }
    let network = if kind == "auto" {
        db.auto_scope(ip)?.context("no active automatic ban")?
    } else {
        IpNet::from(ip)
    };
    change(
        db,
        &Ban {
            network,
            kind: kind.into(),
            until: ttl.map(|t| now() + t).unwrap_or(0),
        },
    )
}
fn process(db: &Db, v: Value) -> Result<()> {
    let Some((success, ip)) = login(&v) else {
        return Ok(());
    };
    let stamp = v["__REALTIME_TIMESTAMP"]
        .as_str()
        .context("journal timestamp")?
        .parse::<i64>()?
        / 1000000;
    let cursor = v["__CURSOR"].as_str().context("journal cursor")?;
    let day = day(stamp);
    // Keep the cursor unadvanced during a policy switch. The journal buffers
    // subsequent events until the effective policy is known.
    let _l = loop {
        let guard = db::lock()?;
        if !db.has("pending")? {
            break guard;
        }
        drop(guard);
        std::thread::sleep(std::time::Duration::from_millis(500));
    };
    if !db.has("active")? {
        return Ok(());
    }
    let policy = db.head()?.policy;
    let p = &policy;
    let key = p.scope(ip).to_string();
    let first = success && incidents::last_success(db, &key)?.is_none();
    let fresh=db.tx(||{
 if db.0.execute("INSERT OR IGNORE INTO cursors VALUES(?,?)",params![cursor,stamp])?==0{return Ok(false)}
 db.set("cursor",cursor)?;
 db.event(stamp,if success{"accepted"}else{"failed"},&p.scope(ip).to_string(),0)?;
 incidents::emit(db,1,if success{"accepted"}else{"failed"},&key,if success{"SSH 认证成功"}else{"SSH 认证失败"})?;
 db.0.execute("INSERT INTO days VALUES(?,0,0,?,?,NULL) ON CONFLICT(day) DO UPDATE SET failed=failed+excluded.failed,accepted=accepted+excluded.accepted",params![day,!success,success])?;
 Ok(true)})?;
    if !fresh {
        return Ok(());
    }
    if success {
        return defense::success(db, p, &key, first, stamp);
    }
    if let Some(decision) = defense::detect(db, p, ip, stamp)?
        && !decision.simulate
    {
        change(db, &decision.ban)?;
    }
    Ok(())
}
pub fn listen(db: &Db) -> Result<()> {
    let mut cmd = Command::new("journalctl");
    cmd.args([
        "-q",
        "-f",
        "--no-pager",
        "--no-tail",
        "-o",
        "json",
        "--output-fields=_COMM,_UID,MESSAGE",
    ]);
    if let Some(cursor) = db.get::<String>("cursor")? {
        cmd.arg(format!("--after-cursor={cursor}"));
    } else {
        cmd.arg("--since=-5min");
    }
    let mut child = cmd
        .args([
            "_COMM=sshd",
            "_COMM=sshd-session",
            "_COMM=sshd-auth",
            "_UID=0",
        ])
        .stdout(Stdio::piped())
        .spawn()?;
    let out = child.stdout.take().context("journal stream")?;
    for line in BufReader::new(out).lines() {
        let line = line?;
        if line.len() > 65536 {
            continue;
        }
        if let Ok(row) = serde_json::from_str(&line)
            && let Err(e) = process(db, row)
        {
            eprintln!("journal: {e}");
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
    }
    let status = child.wait()?;
    db.del("cursor")?;
    bail!("journal stream ended {status}")
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parse() {
        let mut v = json!({"_UID":"0","_COMM":"sshd-session","MESSAGE":"Failed password for invalid user fake from 2001:db8::8 port 1111 ssh2"});
        assert_eq!(login(&v), Some((false, "2001:db8::8".parse().unwrap())));
        v["_UID"] = json!("1000");
        assert!(login(&v).is_none());
        v["_UID"] = json!("0");
        v["_COMM"] = json!("logger");
        assert!(login(&v).is_none());
    }
    #[test]
    fn threshold() -> Result<()> {
        let db = Db::prepare(rusqlite::Connection::open_in_memory()?)?;
        let p = Policy {
            guard: true,
            ..Policy::default()
        };
        let ip = "192.0.2.77".parse()?;
        let key = p.scope(ip).to_string();
        for t in 1..=5 {
            db.event(now(), "failed", &key, 0)?;
            assert_eq!(defense::detect(&db, &p, ip, now())?.is_some(), t == 5);
        }
        db.save_ban(&Ban {
            kind: "trust".into(),
            network: p.scope(ip),
            until: now() + 60,
        })?;
        assert!(defense::detect(&db, &p, ip, now())?.is_none());
        Ok(())
    }
}
