use crate::*;
use rusqlite::{OptionalExtension, params};
pub fn day(stamp: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(stamp)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH)
        .date()
        .to_string()
}
fn delta(n: i64, prev: i64) -> i64 {
    if n >= prev { n - prev } else { n }
}
pub fn sample(db: &Db) -> Result<()> {
    let counts = firewall::counters()?;
    let old = db.get::<(i64, i64)>("counters")?.unwrap_or_default();
    db.tx(||{
 db.0.execute("INSERT INTO days VALUES(?,?,?,0,0,NULL) ON CONFLICT(day) DO UPDATE SET drops=drops+excluded.drops,observed=observed+excluded.observed",params![day(now()),delta(counts.0,old.0),delta(counts.1,old.1)])?;
 db.set("counters",&counts)
 })
}
pub fn report(db: &Db, d: &str) -> Result<Value> {
    let (mut v,stored)=db.0.query_row("SELECT drops,observed,failed,accepted,report FROM days WHERE day=?",[d],|r|Ok((json!({
 "utc":d,"dropped":r.get::<_,i64>(0)?,"observed":r.get::<_,i64>(1)?,"failed":r.get::<_,i64>(2)?,"accepted":r.get::<_,i64>(3)?}),r.get::<_,Option<String>>(4)?))).context("no data for this UTC day")?;
    if let Some(body) = stored {
        return Ok(serde_json::from_str(&body)?);
    }
    v["ssh_signals"] = ssh_log::stats(db, d)?;
    v["assessment"] = host::score(db)?;
    v["active_entries"] = json!(db.bans()?.len());
    Ok(v)
}
fn drain(db: &Db) -> Result<()> {
    let _sender = db::named_lock("notifications")?;
    if !Path::new(TOKEN).is_file() {
        return Ok(());
    }
    let conf: Value = serde_json::from_slice(&fs::read(TOKEN)?)?;
    db.0.execute("DELETE FROM queue WHERE created<?", [now() - 172800])?;
    let mut q =
        db.0.prepare("SELECT key,body,attempt FROM queue WHERE due<=? ORDER BY due LIMIT 8")?;
    let pending = q
        .query_map([now()], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, u32>(2)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    drop(q);
    for (k, body, n) in pending {
        let data = json!({"token":conf["token"],"chat":conf["chat"],"body":format!("VPS Security | {body}")});
        let response: Value = feeds::http("telegram", Some(data))
            .ok()
            .and_then(|s| serde_json::from_slice(&s).ok())
            .unwrap_or_default();
        if response["ok"] == true {
            db.tx(|| {
                db.0.execute("DELETE FROM queue WHERE key=?", [&k])?;
                db.set(&format!("sent-{k}"), &now())
            })?;
        } else {
            let delay = response["retry"]
                .as_i64()
                .unwrap_or((60_i64 << n.min(6)).min(3600))
                .clamp(60, 86400);
            db.0.execute(
                "UPDATE queue SET attempt=attempt+1,due=? WHERE key=?",
                params![now() + delay, k],
            )?;
        }
    }
    Ok(())
}
pub fn telegram(db: &Db, action: &str) -> Result<Value> {
    match action {
        "enable" => {
            let chat = rpassword::prompt_password("Telegram Chat ID: ")?;
            let token = rpassword::prompt_password("Bot token: ")?;
            ensure!(
                chat.parse::<i64>()? != 0
                    && regex::Regex::new(r"^\d{5,20}:[A-Za-z0-9_-]{25,100}$")?.is_match(&token),
                "invalid credential format"
            );
            let _l = db::named_lock("notifications")?;
            fs::create_dir_all("/etc/vps-security-v6")?;
            db.0.execute("DELETE FROM queue", [])?;
            atomic(
                TOKEN,
                &serde_json::to_vec(&json!({"chat":chat,"token":token}))?,
                0o600,
            )?;
        }
        "disable" => {
            let _l = db::named_lock("notifications")?;
            if Path::new(TOKEN).exists() {
                fs::remove_file(TOKEN)?;
            }
            db.0.execute("DELETE FROM queue", [])?;
        }
        "status" => {}
        "test" => {
            ensure!(Path::new(TOKEN).exists(), "enable notifications first");
            db.del("sent-test")?;
            db.alert("test", "Delivery test")?;
            drain(db)?;
            ensure!(
                db.get::<i64>("sent-test")?.is_some(),
                "delivery failed, queued"
            )
        }
        _ => bail!("enable | disable | test | status"),
    }
    Ok(
        json!({"enabled":Path::new(TOKEN).is_file(),"minimum_level":incidents::LEVELS.get(incidents::minimum(db)?.saturating_sub(1) as usize),"queued":db.0.query_row("SELECT count(*) FROM queue",[],|r|r.get::<_,i64>(0))?}),
    )
}
pub fn run(db: &Db) -> Result<Value> {
    if db.has("pending")? || db.has("maintenance")? {
        return Ok(Value::Null);
    }
    let health = match policy::health(db, true, true) {
        Ok(v) => v,
        Err(_) if db.has("maintenance")? || db.has("pending")? => return Ok(Value::Null),
        Err(e) => {
            db.alert("health", "Local state verification failed")?;
            drain(db)?;
            return Err(e);
        }
    };
    if health["ok"] != true {
        db.alert("health", "Check protection status and feed freshness")?;
    }
    if matches!(health["firewall"].as_str(), Some("enforce" | "observe")) {
        let _l = db::lock()?;
        sample(db)?;
    }
    let ok = health["ok"] == true;
    if db.get::<bool>("last-health")? != Some(ok) {
        if !ok {
            incidents::emit(db, 3, "health", "host", "防护异常，请检查规则与名单")?;
        } else if db.has("last-health")? {
            incidents::emit(db, 1, "recovery", "health", "防护核验已恢复")?;
            db.alert("recovery", "Protection health restored")?;
        }
        db.set("last-health", &ok)?;
    }
    if db.has("active")? {
        credentials::reminders(db)?;
        integrity::scan(db)?;
    }
    let yesterday = day(now() - 86400);
    let needs =
        db.0.query_row(
            "SELECT report IS NULL FROM days WHERE day=?",
            [&yesterday],
            |r| r.get::<_, bool>(0),
        )
        .optional()?
        .unwrap_or(false);
    if needs {
        let r = report(db, &yesterday)?;
        let msg = format!(
            "{yesterday} UTC | dropped {} | observed {} | SSH failures {} | score {}",
            r["dropped"], r["observed"], r["failed"], r["assessment"]["score"]
        );
        db.tx(|| {
            db.0.execute(
                "UPDATE days SET report=? WHERE day=?",
                params![r.to_string(), yesterday],
            )?;
            db.alert("daily", &msg)
        })?;
    }
    db.clean()?;
    drain(db)?;
    Ok(health)
}
#[test]
fn skip_monitor_during_uninstall() -> Result<()> {
    let db = Db::prepare(rusqlite::Connection::open_in_memory()?)?;
    db.set("maintenance", &"uninstall")?;
    assert!(run(&db)?.is_null());
    assert!(!db.has("last-check")?);
    Ok(())
}

#[test]
fn day_and_reset() {
    assert_eq!(day(86400), "1970-01-02");
    assert_eq!(delta(4, 9), 4);
    assert_eq!(delta(10, 7), 3);
}
