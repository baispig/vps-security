//! Local incident ledger. Raw authentication samples stay in the short-lived
//! indexed journal. A burst shares one incident, never an action or identity.
use crate::*;
use rusqlite::{OptionalExtension, params};
pub const LEVELS: [&str; 4] = ["info", "warning", "high", "critical"];
pub fn severity(s: &str) -> Result<i64> {
    LEVELS
        .iter()
        .position(|v| *v == s)
        .map(|i| i as i64 + 1)
        .context("info | warning | high | critical")
}
pub fn minimum(db: &Db) -> Result<i64> {
    Ok(db.get("notify-minimum")?.unwrap_or(2))
}
fn clean(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control() && !matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
        .take(350)
        .collect()
}
pub fn emit(db: &Db, level: i64, kind: &str, subject: &str, detail: &str) -> Result<()> {
    let t = now();
    let subject = clean(subject);
    let detail = clean(detail);
    let changed=db.0.execute("UPDATE incidents SET at=?1,hits=hits+1,detail=?2 WHERE id=(SELECT id FROM incidents WHERE kind=?3 AND subject=?4 AND level=?5 AND closed IS NULL AND at>=?1-300 AND started>?1-3600 ORDER BY at DESC LIMIT 1)",params![t,detail,kind,subject,level])?;
    if changed == 0 {
        db.0.execute(
            "INSERT INTO incidents(started,at,level,kind,subject,detail) VALUES(?1,?1,?2,?3,?4,?5)",
            params![t, level, kind, subject, detail],
        )?;
    }
    if Path::new(TOKEN).is_file()
        && level >= minimum(db)?
        && !matches!(kind, "failed" | "accepted" | "simulation")
    {
        // Only a severity and a category leave the machine. Merge unsent messages.
        let key = format!("notice-{level}-{kind}");
        if t - db.get::<i64>(&format!("sent-{key}"))?.unwrap_or_default() >= 900 {
            let body = format!(
                "{} · {kind} · see local events",
                LEVELS[(level - 1) as usize]
            );
            db.0.execute(
                "INSERT OR IGNORE INTO queue VALUES(?,?,?,?,0)",
                params![key, body, t, t],
            )?;
        }
    }
    Ok(())
}
pub fn totals(db: &Db) -> Result<[i64; 4]> {
    let mut out = [0; 4];
    let mut q = db.0.prepare(
        "SELECT level,count(*) FROM incidents WHERE closed IS NULL AND at>=? GROUP BY level",
    )?;
    let mut rows = q.query([now() - 86400])?;
    while let Some(row) = rows.next()? {
        let i = row.get::<_, u32>(0)? as usize;
        if (1..=4).contains(&i) {
            out[i - 1] = row.get(1)?
        }
    }
    Ok(out)
}
#[derive(Default, clap::Args, Debug)]
pub struct Filter {
    /// Minimum severity: info, warning, high, critical
    #[arg(long)]
    pub level: Option<String>,
    #[arg(long)]
    pub kind: Option<String>,
    #[arg(long)]
    pub subject: Option<String>,
    #[arg(long)]
    pub open: bool,
    #[arg(long)]
    pub id: Option<i64>,
    /// Mark one incident reviewed. Does not change any rule.
    #[arg(long, exclusive = true)]
    pub resolve: Option<i64>,
    #[arg(long,default_value_t=50,value_parser=clap::value_parser!(i64).range(1..=1000))]
    pub limit: i64,
    /// Save JSON to a new private file
    #[arg(long)]
    pub export: Option<String>,
}
pub fn save(path: &str, doc: &Value) -> Result<Value> {
    let bytes = serde_json::to_vec_pretty(doc)?;
    let mut f = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(&bytes)?;
    f.sync_all()?;
    Ok(json!({"saved":path,"bytes":bytes.len()}))
}
pub fn query(db: &Db, opts: Filter) -> Result<Value> {
    if let Some(id) = opts.resolve {
        ensure!(
            db.0.execute(
                "UPDATE incidents SET closed=? WHERE id=? AND closed IS NULL",
                params![now(), id]
            )? == 1,
            "事件已处理或不存在"
        );
        return Ok(json!({"resolved":id}));
    }
    let level = severity(opts.level.as_deref().unwrap_or("info"))?;
    let mut q=db.0.prepare("SELECT id,started,at,level,kind,subject,detail,hits,closed FROM incidents WHERE level>=?1 AND (?2 IS NULL OR kind=?2) AND (?3 IS NULL OR subject=?3) AND (?4=0 OR closed IS NULL) AND (?5 IS NULL OR id=?5) ORDER BY at DESC,id DESC LIMIT ?6")?;
    let rows=q.query_map(params![level,opts.kind,opts.subject,opts.open,opts.id,opts.limit],|r|Ok(json!({
        "id":r.get::<_,i64>(0)?,"first":r.get::<_,i64>(1)?,"time":r.get::<_,i64>(2)?,
        "level":LEVELS.get((r.get::<_,u32>(3)? as usize).saturating_sub(1)),"kind":r.get::<_,String>(4)?,
        "subject":r.get::<_,String>(5)?,"detail":r.get::<_,String>(6)?,"count":r.get::<_,i64>(7)?,
        "resolved":r.get::<_,Option<i64>>(8)?
    })))?.collect::<rusqlite::Result<Vec<_>>>()?;
    let doc = json!({"incidents":rows,"open_24h":totals(db)?});
    if let Some(path) = opts.export {
        return save(&path, &doc);
    }
    Ok(doc)
}
pub fn last_success(db: &Db, source: &str) -> Result<Option<i64>> {
    Ok(db
        .0
        .query_row(
            "SELECT at FROM events WHERE kind='accepted' AND origin=? ORDER BY at DESC LIMIT 1",
            [source],
            |r| r.get(0),
        )
        .optional()?)
}
#[test]
fn grouped_reviewed_and_filtered() -> Result<()> {
    let db = Db::prepare(rusqlite::Connection::open_in_memory()?)?;
    for _ in 0..2 {
        emit(&db, 3, "auth", "ip", "audit")?;
    }
    assert_eq!(totals(&db)?, [0, 0, 1, 0]);
    let filter = || Filter {
        limit: 10,
        level: Some("high".into()),
        ..Default::default()
    };
    let doc = query(&db, filter())?;
    assert_eq!(doc["incidents"][0]["count"], 2);
    query(
        &db,
        Filter {
            resolve: Some(1),
            ..Default::default()
        },
    )?;
    assert_eq!(totals(&db)?, [0; 4]);
    emit(&db, 3, "auth", "ip", "review")?;
    assert_eq!(
        query(&db, filter())?["incidents"].as_array().unwrap().len(),
        2
    );
    Ok(())
}
