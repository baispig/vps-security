use crate::*;
use rusqlite::params;
use std::io::{BufRead, BufReader};
use std::process::Stdio;
/// The desired dynamic set and this action are durable before any netlink I/O.
/// The single writer must finish or reconcile this action before queuing another.
fn queue(db: &Db, b: &Ban) -> Result<bool> {
    ensure!(!db.has("dirty")?, "timed update already queued");
    let set = b.set()?;
    let existing = db.has_ban(b)?;
    let t = now();
    ensure!(existing || b.until > t, "no active entry in {set}");
    let origin = b.network.to_string();
    if b.kind == "auto" {
        if b.until > t {
            db.0.execute("INSERT INTO penalties VALUES(?,?)", params![origin, t])?;
        }
        defense::reset(
            db,
            &origin,
            (time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1000) as i64,
        )?;
    }
    if b.kind == "trust" {
        let floor = if b.until > t {
            b.until * 1_000_000
        } else {
            (time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1000) as i64
        };
        // A trust exception for one IPv6 host must never exempt its neighbours.
        defense::reset(db, &origin, floor)?;
    }
    db.save_ban(b)?;
    db.0.execute(
        "INSERT INTO guard_actions(generation,kind,net,until,queued,outcome)
        VALUES(?,?,?,?,?,'pending')",
        params![i64::try_from(db.generation()?)?, b.kind, origin, b.until, t],
    )?;
    let id = db.0.last_insert_rowid();
    db.set("dirty", &id)?;
    db.set("dynamic", &id)?;
    Ok(existing)
}

pub fn ban_id(db: &Db, b: &Ban) -> Result<u64> {
    Ok(db.0.query_row(
        "SELECT id FROM guard_actions WHERE kind=? AND net=? AND until=? ORDER BY id DESC LIMIT 1",
        params![b.kind, b.network.to_string(), b.until],
        |r| r.get::<_,i64>(0),
    )?.try_into()?)
}

pub fn status(db: &Db) -> Result<Value> {
    let ingest = db.get::<(i64, i64, u64)>("guard-ingest")?;
    let ack = db.get::<i64>("guard-ack")?;
    let gate = db.get::<defense::Gate>("pending-guard")?;
    Ok(json!({
        "last_event":ingest.map(|v|v.0),
        "last_processed":ingest.map(|v|v.1),
        "ingest_lag_seconds":ingest.map(|v|(v.1-v.0).max(0)),
        "effective_generation":ingest.map(|v|v.2),
        "paused_by_change":gate.is_some_and(|g|g.paused.contains(&true)),
        "kernel_sync":if db.has("dirty")?{"pending"}else if ack.is_some(){"synced"}else{"unknown"},
        "last_applied":ack,
        "capacity_warning":db.get::<i64>("guard-saturated")?.unwrap_or_default()>now()
    }))
}

// Called with the writer lock held, after an ACK or a verified reconciliation.
// A crash here leaves the dirty id intact and the whole acknowledgment retries.
pub fn ack(db: &Db) -> Result<()> {
    let Some(id) = db.get::<i64>("dirty")? else {
        return Ok(());
    };
    db.tx(|| {
        let (kind, origin, until): (String, String, i64) = db.0.query_row(
            "SELECT kind,net,until FROM guard_actions WHERE id=? AND outcome='pending'",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        let t = now();
        let active = until > t;
        let (outcome, event, detail) = if until == 0 {
            ("removed", "removed", format!("撤销 {kind}"))
        } else if !active {
            ("expired", "expired", "重放前已到期，未延长处罚".to_string())
        } else {
            let text = if until == i64::MAX {
                "永久 SSH 自动封禁".into()
            } else {
                format!("限时条目 {} 秒", until - t)
            };
            ("applied", kind.as_str(), text)
        };
        db.0.execute(
            "UPDATE guard_actions SET outcome=?,applied=? WHERE id=?",
            params![outcome, t, id],
        )?;
        db.del("dirty")?;
        db.set("guard-ack", &t)?;
        incidents::emit(
            db,
            if active && kind == "auto" { 3 } else { 1 },
            event,
            &origin,
            &format!("#{id} · {detail}"),
        )?;
        db.event(t, event, &origin, (until - t).max(0))
    })
    .context("entry applied; event receipt pending, check bans and health")
}

fn reconcile(db: &Db) -> Result<()> {
    let bans = db.bans()?;
    if !firewall::stable_timed(&bans)? {
        firewall::reconcile(&bans)
            .context("saved to database; kernel replay pending, run health --repair")?;
        ensure!(
            firewall::stable_timed(&db.bans()?)?,
            "timed set replay not verified"
        );
    }
    ack(db)
}

fn apply(db: &Db, b: &Ban, existing: bool) -> Result<()> {
    let applied = {
        let _gate = db::named_lock("netlink")?;
        firewall::timed(b, existing)
    };
    if let Err(err) = applied {
        eprintln!("point update: {err}; reconciling dynamic sets");
        return reconcile(db);
    }
    ack(db)
}
pub fn change(db: &Db, b: &Ban) -> Result<()> {
    if db.has("dirty")? {
        reconcile(db)?;
    }
    let existing = db.tx(|| queue(db, b))?;
    apply(db, b, existing)
}
pub fn manual(db: &Db, kind: &str, ip: IpAddr, ttl: Option<i64>, preview: bool) -> Result<()> {
    let _l = db::lock()?;
    manual_locked(db, kind, ip, ttl, preview)
}
/// Caller holds the writer lock across preview validation and mutation.
pub fn manual_locked(
    db: &Db,
    kind: &str,
    ip: IpAddr,
    ttl: Option<i64>,
    preview: bool,
) -> Result<()> {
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
fn ingest(db: &Db, v: &Value) -> Result<Option<(Ban, bool)>> {
    let Some(message) = ssh_log::parse(v) else {
        return Ok(None);
    };
    let stamp = v["__REALTIME_TIMESTAMP"]
        .as_str()
        .context("journal timestamp")?
        .parse::<i64>()?
        / 1_000_000;
    let cursor = v["__CURSOR"].as_str().context("journal cursor")?;
    let ip = message.ip;
    if db.has("dirty")? {
        reconcile(db)?;
    }
    let head = if db.has("active")? {
        db.head()?
    } else if let Some(summary) = policy::pending_summary(db)? {
        // A first installation has no committed policy. Keep its audit
        // context during confirmation. Both decision gates are suspended.
        db::Head::from_state(&summary.next)
    } else {
        return Ok(None);
    };
    let p = &head.policy;
    let gate = db.get::<defense::Gate>("pending-guard")?;
    let generation = gate.as_ref().map_or(head.generation, |g| g.generation);
    let held = gate.map_or([false; 2], |g| g.paused);
    let key = p.scope(ip).to_string();
    db.tx(|| {
        if db.0.execute(
            "INSERT OR IGNORE INTO cursors VALUES(?,?)",
            params![cursor, stamp],
        )? == 0
        {
            return Ok(None);
        }
        db.set("cursor", cursor)?;
        db.set("guard-ingest", &(stamp, now(), generation))?;
        let first = message.accepted && incidents::last_success(db, &key)?.is_none();
        let Some((success, started_us, event)) = message.record(db, p, &key, v, stamp)? else {
            return Ok(None);
        };
        db.0.execute(
            "INSERT INTO ssh_context VALUES(?,?,?,?,NULL)",
            params![event, i64::try_from(generation)?, held[0], held[1]],
        )?;
        if success {
            defense::success(db, p, &key, first, stamp)?;
        } else if let Some(decision) = defense::failure(db, p, ip, stamp, started_us)?
            && !decision.simulate
        {
            let existing = queue(db, &decision.ban)?;
            db.0.execute(
                "UPDATE ssh_context SET action=? WHERE id=?",
                params![db.get::<i64>("dirty")?, event],
            )?;
            return Ok(Some((decision.ban, existing)));
        }
        Ok(None)
    })
}

fn process(db: &Db, v: Value) -> Result<()> {
    let _writer = db::lock()?;
    if let Some((b, existing)) = ingest(db, &v)? {
        apply(db, &b, existing)?;
    }
    Ok(())
}
pub fn listen(db: &Db) -> Result<()> {
    {
        let _writer = db::lock()?;
        if db.has("dirty")? {
            reconcile(db)?;
        }
    }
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
    // Keep the committed cursor. Rewinding five minutes could duplicate
    // already consumed events once a busy server rotates cursor history.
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
    // Interrupt immediately after commit, then once again after the kernel
    // write. Either restart must reconcile the desired state exactly once.
    let (queued, existing) = ingest(&db, &record(5))?.context("missing queued action")?;
    assert!(!existing && db.has("dirty")?);
    assert_eq!(status(&db)?["kernel_sync"], "pending");
    assert!(!firewall::timed_matches(&db.bans()?)?);
    reconcile(&db)?;
    process(&db, record(5))?;
    assert_eq!(ban_id(&db, &queued)?, 1);
    assert_eq!(status(&db)?["kernel_sync"], "synced");
    assert!(firewall::timed_matches(&db.bans()?)?);
    assert_eq!(db.count("auto", "192.0.2.8/32", 0)?, 1);
    let staged = Ban {
        kind: "manual".into(),
        network: net("192.0.2.71")?,
        until: now() + 90,
    };
    let existed = db.tx(|| queue(&db, &staged))?;
    firewall::timed(&staged, existed)?;
    assert!(db.has("dirty")?);
    reconcile(&db)?;
    ack(&db)?;
    assert_eq!(db.count("manual", "192.0.2.71/32", 0)?, 1);
    change(&db, &Ban { until: 0, ..staged })?;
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
    fn fixture() -> Result<(Db, State)> {
        let db = Db::prepare(rusqlite::Connection::open_in_memory()?)?;
        let s = State {
            policy: defense::fresh(),
            generation: 1,
            ..Default::default()
        };
        db.set("active", &s)?;
        db.index(&s, true)?;
        Ok((db, s))
    }
    fn failure_row(seq: u32) -> Value {
        json!({"_UID":"0","_COMM":"sshd","__CURSOR":seq.to_string(),
            "MESSAGE":"Failed password for invalid user alice from 192.0.2.43 port 8080 ssh2",
            "__REALTIME_TIMESTAMP":(time::OffsetDateTime::now_utc().unix_timestamp_nanos()/1_000).to_string()})
    }
    #[test]
    fn journal_rollback_preserves_threshold_and_action_id() -> Result<()> {
        let (db, _) = fixture()?;
        for n in 1..=4 {
            assert!(ingest(&db, &failure_row(n))?.is_none());
        }
        db.0.execute_batch(
            "CREATE TRIGGER fail_outbox BEFORE INSERT ON guard_actions
            BEGIN SELECT RAISE(ABORT,'simulated interruption'); END;",
        )?;
        let record = failure_row(5);
        assert!(ingest(&db, &record).is_err());
        assert_eq!(db.get::<String>("cursor")?.as_deref(), Some("4"));
        assert_eq!(db.count("failed", "192.0.2.43/32", 0)?, 4);
        assert_eq!(db.ban_counts()?, (0, 0, 0));
        db.0.execute_batch("DROP TRIGGER fail_outbox;")?;
        let (ban, exists) = ingest(&db, &record)?.unwrap();
        assert!(!exists && db.has("dirty")?);
        assert_eq!(db.get::<String>("cursor")?.as_deref(), Some("5"));
        assert_eq!(db.get::<u64>("dirty")?, Some(ban_id(&db, &ban)?));
        assert_eq!(
            db.0.query_row("SELECT count(*) FROM penalties", [], |r| r.get::<_, i64>(0))?,
            1
        );
        ack(&db)?;
        ack(&db)?;
        assert!(ingest(&db, &record)?.is_none());
        assert_eq!(db.count("auto", "192.0.2.43/32", 0)?, 1);
        assert_eq!(db.count("failed", "192.0.2.43/32", 0)?, 5);
        Ok(())
    }
    #[test]
    fn audit_rotation_does_not_spend_or_erase_eligible_failures() -> Result<()> {
        let (db, _) = fixture()?;
        for n in 1..=4 {
            assert!(ingest(&db, &failure_row(n))?.is_none());
        }
        db.0.execute("WITH RECURSIVE tally(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM tally WHERE n<50001)
            INSERT INTO events(at,kind,origin,seconds) SELECT ?,'accepted','192.0.2.81/32',0 FROM tally",[now()])?;
        db.clean()?;
        assert_eq!(db.count("failed", "192.0.2.43/32", 0)?, 0);
        assert!(ingest(&db, &failure_row(5))?.is_some());
        assert_eq!(db.ban_counts()?, (1, 1, 0));
        Ok(())
    }
    #[test]
    fn paused_observed_trusted_and_pending_are_isolated() -> Result<()> {
        for mode in ["pause", "observe", "trust", "pending"] {
            let (db, mut s) = fixture()?;
            let mut grant = Ban {
                kind: "trust".into(),
                network: net("192.0.2.43")?,
                until: now() + 3600,
            };
            match mode {
                "pause" => s.policy.guard = false,
                "observe" => s.policy.observe = true,
                "trust" => {
                    db.tx(|| queue(&db, &grant))?;
                    ack(&db)?;
                }
                _ => {
                    db.set(
                        "pending-guard",
                        &defense::Gate {
                            generation: 2,
                            paused: [true, true],
                        },
                    )?;
                }
            }
            if mode != "pending" {
                db.index(&s, false)?;
            }
            for n in 1..=4 {
                assert!(ingest(&db, &failure_row(n))?.is_none());
            }
            let delayed = failure_row(42);
            if mode == "pending" {
                assert_eq!(status(&db)?["effective_generation"], 2);
                assert_eq!(status(&db)?["paused_by_change"], true);
                defense::cancel(&db)?;
            }
            if mode == "trust" {
                grant.until = 0;
                db.tx(|| queue(&db, &grant))?;
                ack(&db)?;
            }
            s.policy.guard = true;
            s.policy.observe = false;
            db.index(&s, false)?;
            assert!(ingest(&db, &delayed)?.is_none());
            for n in 5..=8 {
                assert!(ingest(&db, &failure_row(n))?.is_none(), "{mode}");
            }
            assert!(ingest(&db, &failure_row(9))?.is_some(), "{mode}");
            assert_eq!(db.count("failed", "192.0.2.43/32", 0)?, 10);
        }
        Ok(())
    }
    #[test]
    fn bulk_exemptions_clear_only_affected_sources() -> Result<()> {
        let (db, mut s) = fixture()?;
        let a = "192.0.2.30".parse()?;
        let b = "192.0.2.191".parse()?;
        let c = "2001:db8::3".parse()?;
        let now = now();
        for ip in [a, b, c] {
            for _ in 0..4 {
                assert!(defense::detect(&db, &s.policy, ip, now)?.is_none());
            }
        }
        s.policy.allow.push(net("192.0.2.0/25")?);
        let entry = format!("host/tcp/{}", s.policy.ssh_port).parse()?;
        ingress::rule_mut(&mut s.policy, entry)
            .allow
            .push(net("2001:db8::/64")?);
        db.index(&s, true)?;
        s.policy.allow.clear();
        s.policy.services.clear();
        db.index(&s, true)?;
        assert!(defense::detect(&db, &s.policy, a, now)?.is_none());
        assert!(defense::detect(&db, &s.policy, b, now)?.is_some());
        assert!(defense::detect(&db, &s.policy, c, now)?.is_none());
        Ok(())
    }
    #[test]
    fn unrelated_policy_edits_and_one_changed_rule_keep_other_window() -> Result<()> {
        let (db, mut s) = fixture()?;
        for n in 1..=4 {
            assert!(ingest(&db, &failure_row(n))?.is_none());
        }
        s.policy.defense.slow = defense::Response::Off;
        s.policy.block.push(net("192.0.2.80")?);
        db.index(&s, false)?;
        assert!(ingest(&db, &failure_row(5))?.is_some());
        Ok(())
    }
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
