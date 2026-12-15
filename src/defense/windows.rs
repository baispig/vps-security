//! SSH enforcement evidence is independent of the short-lived audit tables.
//! All writes happen inside the caller's policy, event or action transaction.
use super::*;

pub fn schema(c: &rusqlite::Connection) -> Result<()> {
    c.execute_batch(
        "CREATE TABLE IF NOT EXISTS ssh_windows (
            rule INTEGER NOT NULL, origin TEXT NOT NULL, at INTEGER NOT NULL,
            n INTEGER NOT NULL, expires INTEGER NOT NULL,
            PRIMARY KEY(rule,origin,at)) WITHOUT ROWID;
         CREATE INDEX IF NOT EXISTS ssh_windows_expiry ON ssh_windows(expires);
         CREATE INDEX IF NOT EXISTS ssh_windows_origin ON ssh_windows(origin);
         CREATE TABLE IF NOT EXISTS ssh_floor (
            origin TEXT PRIMARY KEY, since INTEGER NOT NULL) WITHOUT ROWID;
         CREATE INDEX IF NOT EXISTS ssh_floor_expiry ON ssh_floor(since);
         CREATE TABLE IF NOT EXISTS ssh_identities (
            account TEXT NOT NULL, fingerprint TEXT NOT NULL, baseline TEXT NOT NULL,
            result TEXT NOT NULL, last_seen INTEGER NOT NULL, notified INTEGER NOT NULL,
            PRIMARY KEY(account,fingerprint)) WITHOUT ROWID;
         CREATE TABLE IF NOT EXISTS ssh_review (
            id INTEGER PRIMARY KEY REFERENCES events(id) ON DELETE CASCADE,
            result TEXT NOT NULL, baseline TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS ssh_context (
            id INTEGER PRIMARY KEY REFERENCES events(id) ON DELETE CASCADE,
            generation INTEGER NOT NULL, hold_fast INTEGER NOT NULL,
            hold_slow INTEGER NOT NULL, action INTEGER);
         CREATE TABLE IF NOT EXISTS guard_actions (
            id INTEGER PRIMARY KEY AUTOINCREMENT, generation INTEGER NOT NULL,
            kind TEXT NOT NULL, net TEXT NOT NULL, until INTEGER NOT NULL,
            queued INTEGER NOT NULL, applied INTEGER, outcome TEXT NOT NULL);
         CREATE INDEX IF NOT EXISTS guard_action_ban ON guard_actions(kind,net,id DESC);
         CREATE INDEX IF NOT EXISTS guard_action_cleanup ON guard_actions(applied);
         CREATE TABLE IF NOT EXISTS ssh_capacity (
            id INTEGER PRIMARY KEY CHECK(id=1), entries INTEGER NOT NULL);
         CREATE TRIGGER IF NOT EXISTS window_add AFTER INSERT ON ssh_windows
            BEGIN INSERT INTO ssh_capacity VALUES(1,1) ON CONFLICT(id) DO UPDATE SET entries=entries+1; END;
         CREATE TRIGGER IF NOT EXISTS window_drop AFTER DELETE ON ssh_windows
            BEGIN UPDATE ssh_capacity SET entries=entries-1 WHERE id=1; END;"
    )?;
    Ok(())
}

pub fn detach(db: &Db) -> Result<()> {
    db.0.execute_batch(
        "DELETE FROM ssh_windows; DELETE FROM ssh_floor; DELETE FROM ssh_identities;
         DELETE FROM guard_actions;
         DELETE FROM kv WHERE key IN ('guard-context','guard-since','pending-guard',
             'guard-ingest','guard-ack','guard-saturated','distributed-until');",
    )?;
    Ok(())
}

pub fn clean(db: &Db) -> Result<()> {
    let t = now();
    db.0.execute("DELETE FROM ssh_windows WHERE expires<?", [t])?;
    db.0.execute(
        "DELETE FROM ssh_floor WHERE since<?",
        [(t - 1200) * 1_000_000],
    )?;
    db.0.execute(
        "DELETE FROM ssh_identities WHERE last_seen<?",
        [t - 90 * 86400],
    )?;
    db.0.execute(
        "DELETE FROM guard_actions WHERE applied<? AND until<=?",
        params![t - 31 * 86400, t],
    )?;
    Ok(())
}

pub(super) fn micros() -> i64 {
    (time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1000) as i64
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Window {
    guard: bool,
    observe: bool,
    port: u16,
    prefix: u8,
    response: Response,
    attempts: u32,
    seconds: u32,
}
fn contexts(p: &Policy) -> [Window; 2] {
    let d = &p.defense;
    [
        (d.fast, d.attempts, d.window),
        (d.slow, d.slow_attempts, d.slow_window),
    ]
    .map(|(response, attempts, seconds)| Window {
        guard: p.guard,
        observe: observed(p),
        port: p.ssh_port,
        prefix: p.ipv6_prefix,
        response,
        attempts,
        seconds,
    })
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Gate {
    pub generation: u64,
    pub paused: [bool; 2],
}

pub fn stage(db: &Db, p: &policy::Pending) -> Result<()> {
    let old = db.get::<[Window; 2]>("guard-context")?;
    let candidate = contexts(&p.next.policy);
    let changed = p.ssh_auth.is_some()
        || p.ssh_move.is_some()
        || p.replace_allow
        || db.head().is_ok_and(|h| {
            let a = &h.policy;
            let b = &p.next.policy;
            a.admin != b.admin
                || a.ssh_allow != b.ssh_allow
                || ssh_allow(a) != ssh_allow(b)
                || a.defense.ladder != b.defense.ladder
                || a.defense.permanent_after != b.defense.permanent_after
        });
    db.set(
        "pending-guard",
        &Gate {
            generation: p.next.generation,
            paused: std::array::from_fn(|i| {
                changed || old.as_ref().is_none_or(|o| o[i] != candidate[i])
            }),
        },
    )
}
fn ssh_allow(p: &Policy) -> &[IpNet] {
    p.services
        .iter()
        .find(|r| r.entry.ssh(p))
        .map_or(&[], |r| r.allow.as_slice())
}

// Reject delayed journal rows produced while this rule was suspended. Keep
// evidence for unrelated rules and never erase the independent penalty ladder.
pub fn cancel(db: &Db) -> Result<()> {
    if let Some(g) = db.get::<Gate>("pending-guard")? {
        let mut since = db.get::<[i64; 2]>("guard-since")?.unwrap_or_default();
        for (start, paused) in since.iter_mut().zip(g.paused) {
            if paused {
                *start = micros();
            }
        }
        db.set("guard-since", &since)?;
        db.del("pending-guard")?;
    }
    Ok(())
}

pub fn activate(db: &Db, p: &Policy) -> Result<()> {
    let old = db.get::<[Window; 2]>("guard-context")?;
    let new = contexts(p);
    let mut since = db.get::<[i64; 2]>("guard-since")?.unwrap_or_default();
    if let Some(old) = old {
        for i in 0..2 {
            if new[i] != old[i] {
                db.0.execute("DELETE FROM ssh_windows WHERE rule=?", [i as i64])?;
                since[i] = micros();
            }
        }
        db.set("guard-since", &since)?;
        let gate = db.get::<Gate>("pending-guard")?;
        if gate.is_none_or(|g| g.paused.contains(&true))
            && (!p.allow.is_empty() || !ssh_allow(p).is_empty() || p.admin.is_some())
            && db
                .0
                .query_row("SELECT EXISTS(SELECT 1 FROM ssh_windows)", [], |r| {
                    r.get::<_, bool>(0)
                })?
        {
            let mut allow = p.allow.clone();
            allow.extend_from_slice(ssh_allow(p));
            allow.extend(p.admin.map(IpNet::from));
            let mut ranges = IpNet::aggregate(&allow);
            ranges.sort_unstable_by_key(IpNet::network);
            clear_matching(db, &ranges)?;
        }
    }
    db.set("guard-context", &new)?;
    cancel(db)
}

// A trust grant and its revocation start a fresh window only for the affected
// origin. For a subnet, only walk active evidence, never the whole policy.
pub fn exempt(db: &Db, network: IpNet) -> Result<()> {
    let scope = match db.get::<[Window; 2]>("guard-context")? {
        Some([ctx, _]) if network.addr().is_ipv6() => {
            IpNet::new(network.addr(), ctx.prefix)?.trunc()
        }
        _ => IpNet::from(network.addr()),
    };
    if network.prefix_len() >= scope.prefix_len() {
        return reset(db, &scope.to_string(), micros());
    }
    clear_matching(db, &[network])
}

// Active keys can be IPv6 prefixes. Compare the entire span. Ranges are
// disjoint and sorted. Keyset pagination bounds scratch space during edits.
fn clear_matching(db: &Db, ranges: &[IpNet]) -> Result<()> {
    let mut q = db.0.prepare(
        "SELECT DISTINCT origin FROM ssh_windows WHERE origin>? ORDER BY origin LIMIT 256",
    )?;
    let mut last = String::new();
    let since = micros();
    loop {
        let rows = q
            .query_map([&last], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if rows.is_empty() {
            break;
        }
        for origin in rows {
            let scope = net(&origin)?;
            let i = ranges.partition_point(|n| n.network() <= scope.broadcast());
            if i > 0 && ranges[i - 1].broadcast() >= scope.network() {
                reset(db, &origin, since)?;
            }
            last = origin;
        }
    }
    Ok(())
}
pub(crate) fn reset(db: &Db, key: &str, since: i64) -> Result<()> {
    db.0.execute("DELETE FROM ssh_windows WHERE origin=?", [key])?;
    db.0.execute(
        "INSERT INTO ssh_floor VALUES(?,?) ON CONFLICT(origin) DO UPDATE SET since=excluded.since",
        params![key, since],
    )?;
    Ok(())
}
pub(super) fn suspended(db: &Db, key: &str, ip: IpAddr, when: i64) -> Result<[bool; 2]> {
    let since = db.get::<[i64; 2]>("guard-since")?.unwrap_or_default();
    let paused = db
        .get::<Gate>("pending-guard")?
        .map_or([false; 2], |g| g.paused);
    let floor: i64 = db.0.query_row(
        "SELECT coalesce(max(since),0) FROM ssh_floor WHERE origin IN (?,?)",
        params![key, IpNet::from(ip).to_string()],
        |r| r.get(0),
    )?;
    Ok(std::array::from_fn(|i| {
        paused[i] || when < since[i].max(floor)
    }))
}

// Each bucket is one second. Cap per-source rows at the rule threshold and
// report the global safety limit explicitly rather than silently evicting
// evidence for a different source.
const LIMIT: i64 = 1_000_000;
pub(super) fn hit(db: &Db, rule: i64, key: &str, at: i64, n: u32, window: u32) -> Result<i64> {
    let since = at - i64::from(window);
    let full: bool = db.0.query_row(
        "SELECT EXISTS(SELECT 1 FROM ssh_capacity WHERE entries>=?)",
        [LIMIT],
        |r| r.get(0),
    )?;
    if full {
        db.0.execute("DELETE FROM ssh_windows WHERE expires<?", [now()])?;
        if db.0.query_row(
            "SELECT EXISTS(SELECT 1 FROM ssh_capacity WHERE entries>=?)",
            [LIMIT],
            |r| r.get::<_, bool>(0),
        )? {
            if db.get::<i64>("guard-saturated")?.unwrap_or_default() <= now() {
                incidents::emit(
                    db,
                    4,
                    "capacity",
                    "SSH",
                    "有效失败计数达到容量上限，新增计数受限，请立即检查",
                )?;
                db.set("guard-saturated", &(now() + 300))?;
            }
            return Ok(0);
        }
    }
    db.0.execute(
        "INSERT INTO ssh_windows VALUES(?1,?2,?3,1,?4)
         ON CONFLICT(rule,origin,at) DO UPDATE SET n=min(n+1,?5)",
        params![rule, key, at, at + i64::from(window), n],
    )?;
    db.0.execute(
        "DELETE FROM ssh_windows WHERE rule=?1 AND origin=?2 AND at<=(
          SELECT at FROM ssh_windows WHERE rule=?1 AND origin=?2 ORDER BY at DESC LIMIT 1 OFFSET ?3)",
         params![rule,key,n])?;
    Ok(db.0.query_row(
        "SELECT coalesce(sum(n),0) FROM ssh_windows WHERE rule=? AND origin=? AND at BETWEEN ? AND ?",
        params![rule,key,since,at],|r|r.get(0))?)
}
