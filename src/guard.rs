use crate::*;
use rusqlite::params;
use std::io::{BufRead, BufReader};
use std::process::Stdio;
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
    let Some(message) = ssh_log::parse(&v) else {
        return Ok(());
    };
    let stamp = v["__REALTIME_TIMESTAMP"]
        .as_str()
        .context("journal timestamp")?
        .parse::<i64>()?
        / 1000000;
    let cursor = v["__CURSOR"].as_str().context("journal cursor")?;
    let ip = message.ip;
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
    let first = message.accepted && incidents::last_success(db, &key)?.is_none();
    let verdict = db.tx(|| {
        if db.0.execute(
            "INSERT OR IGNORE INTO cursors VALUES(?,?)",
            params![cursor, stamp],
        )? == 0
        {
            return Ok(None);
        }
        db.set("cursor", cursor)?;
        message.record(db, p, &key, &v, stamp)
    })?;
    let Some(success) = verdict else {
        return Ok(());
    };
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
        "--output-fields=_COMM,_UID,_PID,_BOOT_ID,MESSAGE",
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
// Called only by the isolated kernel test. Feed synthetic journal records
// through cursor deduplication, scoring, storage and the real nftables writer.
#[cfg(test)]
pub fn test_journal_bans() -> Result<()> {
    let db = Db::prepare(rusqlite::Connection::open_in_memory()?)?;
    let mut state = State {
        policy: defense::fresh(),
        ..State::default()
    };
    state.policy.asns.clear();
    state.policy.drop_feed = false;
    state.generation = 1;
    firewall::apply(&mut state, &[])?;
    db.save(&state, false, true)?;
    let at = now();
    let ip: IpAddr = "192.0.2.8".parse()?;
    let record = |cursor: usize| json!({"_UID":"0","_COMM":"sshd","MESSAGE":"Failed password for invalid user example from 192.0.2.8 port 5000 ssh2", "__REALTIME_TIMESTAMP":(at*1_000_000).to_string(),"__CURSOR":cursor.to_string()});
    for cursor in [1, 2, 3, 4, 4] {
        process(&db, record(cursor))?;
    }
    assert_eq!(db.ban_counts()?, (0, 0, 0));
    process(&db, record(5))?;
    assert_eq!(db.ban_counts()?, (1, 1, 0));
    if monitor::day(at) == monitor::day(now()) {
        assert_eq!(db.today_failed()?, 5);
    }
    // The same thresholds apply to completed key-only failures, but not to
    // probes, successful fallback, repeated offers or duplicate journal rows.
    let key_ip = "192.0.2.9".parse::<IpAddr>()?;
    let key_row = |pid: u32, seq: u32, text: &str| {
        json!({"_UID":"0","_COMM":"sshd-session","_PID":pid.to_string(),"_BOOT_ID":"abcdef1234567890abcdef1234567890",
        "MESSAGE":text,"__REALTIME_TIMESTAMP":(at*1_000_000).to_string(),"__CURSOR":format!("key-{pid}-{seq}")})
    };
    for pid in 1..=6 {
        for seq in 1..=3 {
            process(
                &db,
                key_row(
                    pid,
                    seq,
                    "Failed publickey for test from 192.0.2.9 port 2345 ssh2",
                ),
            )?;
        }
        assert!(db.auto_scope(key_ip)?.is_none());
        let line = if pid == 5 {
            "Accepted publickey for test from 192.0.2.9 port 2345 ssh2"
        } else {
            "Connection closed by authenticating user test 192.0.2.9 port 2345 [preauth]"
        };
        for _ in 0..2 {
            process(&db, key_row(pid, 4, line))?;
        }
    }
    assert_eq!(db.auto_scope(key_ip)?, Some(IpNet::from(key_ip)));
    assert_eq!(db.count("failed", "192.0.2.9/32", 0)?, 5);
    assert!(firewall::timed_matches(&db.bans()?)?);
    manual(&db, "auto", key_ip, None, false)?;
    defense::configured(&mut state.policy, "pause", "")?;
    firewall::apply(&mut state, &db.bans()?)?;
    db.save(&state, false, true)?;
    let entry = |port| ingress::Entry {
        forward: false,
        udp: false,
        port,
    };
    assert_eq!(
        ingress::explain(&state, &db.bans()?, ip, entry(22))["policy_action"],
        "block"
    );
    assert_eq!(
        ingress::explain(&state, &db.bans()?, ip, entry(443))["policy_action"],
        "no-match"
    );
    assert!(firewall::timed_matches(&db.bans()?)?);
    manual(&db, "auto", ip, None, false)?;
    assert_eq!(db.ban_counts()?, (0, 0, 0));
    assert!(firewall::timed_matches(&db.bans()?)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parse() {
        let mut v = json!({"_UID":"0","_COMM":"sshd-session","MESSAGE":"Failed password for invalid user fake from 2001:db8::8 port 1111 ssh2"});
        assert_eq!(
            ssh_log::parse(&v).unwrap().ip,
            "2001:db8::8".parse::<IpAddr>().unwrap()
        );
        v["_UID"] = json!("1000");
        assert!(ssh_log::parse(&v).is_none());
        v["_UID"] = json!("0");
        v["_COMM"] = json!("logger");
        assert!(ssh_log::parse(&v).is_none());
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
