use crate::*;
use rusqlite::{Connection, OptionalExtension, params};
use serde::de::DeserializeOwned;
use std::{fs::File, os::fd::AsRawFd};
pub struct Db(pub Connection);
pub struct Lock(File);
impl Drop for Lock {
    fn drop(&mut self) {
        unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}
pub fn lock() -> Result<Lock> {
    let f = File::options()
        .create(true)
        .write(true)
        .truncate(false)
        .open(format!("{ROOT}/writer.lock"))?;
    // SAFETY: the open descriptor lives until the RAII guard is released.
    ensure!(
        unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } == 0,
        "cannot lock state"
    );
    Ok(Lock(f))
}
impl Db {
    pub fn open() -> Result<Self> {
        let db = Self::prepare(Connection::open(format!("{ROOT}/state.db"))?)?;
        Ok(db)
    }
    pub fn prepare(c: Connection) -> Result<Self> {
        c.busy_timeout(std::time::Duration::from_secs(5))?;
        c.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA journal_size_limit=4194304;
 PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF;
 CREATE TABLE IF NOT EXISTS cursors(cursor TEXT PRIMARY KEY,at INTEGER);
 CREATE TABLE IF NOT EXISTS kv(key TEXT PRIMARY KEY,val TEXT NOT NULL,sha TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS snapshots(id INTEGER PRIMARY KEY AUTOINCREMENT,at INTEGER,data TEXT,sha TEXT);
 CREATE TABLE IF NOT EXISTS bans(kind TEXT,net TEXT,until INTEGER,PRIMARY KEY(kind,net));
 CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY,at INTEGER,kind TEXT,origin TEXT,seconds INTEGER);
 CREATE INDEX IF NOT EXISTS events_ip ON events(origin,kind,at);
 CREATE INDEX IF NOT EXISTS events_time ON events(at);
 CREATE TABLE IF NOT EXISTS days(day TEXT PRIMARY KEY,drops INTEGER,observed INTEGER,failed INTEGER,accepted INTEGER,report TEXT);
 CREATE TABLE IF NOT EXISTS queue(key TEXT PRIMARY KEY,body TEXT,created INTEGER,due INTEGER,attempt INTEGER);")?;
        Ok(Self(c))
    }
    pub fn get<T: DeserializeOwned>(&self, k: &str) -> Result<Option<T>> {
        let result: Option<(String, String)> = self
            .0
            .query_row("SELECT val,sha FROM kv WHERE key=?", [k], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?;
        result
            .map(|(v, h)| {
                ensure!(hash(v.as_bytes()) == h, "damaged record {k}");
                Ok(serde_json::from_str(&v)?)
            })
            .transpose()
    }
    pub fn set<T: serde::Serialize + ?Sized>(&self, k: &str, value: &T) -> Result<()> {
        let data = serde_json::to_string(value)?;
        self.0.execute(
            "INSERT OR REPLACE INTO kv VALUES(?,?,?)",
            params![k, data, hash(data.as_bytes())],
        )?;
        Ok(())
    }
    pub fn del(&self, k: &str) -> Result<()> {
        self.0.execute("DELETE FROM kv WHERE key=?", [k])?;
        Ok(())
    }
    // Point updates need trusted ranges and SSH settings only. Avoid decoding
    // a potentially very large static deny list for each authentication event.
    pub fn save_guard_policy(&self, policy: &Policy) -> Result<()> {
        let mut projection = policy.clone();
        projection.block = Vec::new();
        self.set("policy", &projection)
    }
    pub fn has_ban(&self, b: &Ban) -> Result<bool> {
        Ok(self.0.query_row(
            "SELECT EXISTS(SELECT 1 FROM bans WHERE kind=? AND net=? AND until>?)",
            params![b.kind, b.network.to_string(), now()],
            |r| r.get(0),
        )?)
    }
    pub fn state(&self) -> Result<State> {
        let s: State = self
            .get("active")?
            .context("initialize or apply a policy first")?;
        s.valid()?;
        Ok(s)
    }
    pub fn tx<T>(&self, op: impl FnOnce() -> Result<T>) -> Result<T> {
        let tx = self.0.unchecked_transaction()?;
        let v = op()?;
        tx.commit()?;
        Ok(v)
    }
    fn archive_active(&self) -> Result<()> {
        if self.get::<State>("active")?.is_some() {
            self.0.execute(
                "INSERT INTO snapshots(at,data,sha) SELECT ?,val,sha FROM kv WHERE key='active'",
                [now()],
            )?;
            self.0.execute_batch(
                "DELETE FROM snapshots WHERE id NOT IN (SELECT id FROM snapshots ORDER BY id DESC LIMIT 5)"
            )?;
        }
        Ok(())
    }
    pub fn detach(&self) -> Result<()> {
        // Uninstalled policy is history only. An installer must never mistake it
        // for a live policy or inherit temporary trusted clients.
        self.tx(|| {
            self.archive_active()?;
            self.0.execute_batch(
                "DELETE FROM kv WHERE key IN ('active','policy','dirty','counters','previous','cursor','last-repair');
                 DELETE FROM bans; DELETE FROM queue;"
            )?;
            Ok(())
        })
    }
    pub fn save(&self, s: &State) -> Result<()> {
        self.tx(|| {
            self.archive_active()?;
            self.set("active", s)?;
            self.save_guard_policy(&s.policy)?;
            self.del("pending")
        })?;
        self.mirror(s)
    }
    pub fn mirror(&self, s: &State) -> Result<()> {
        let text = serde_json::to_string(s)?;
        atomic(
            &format!("{ROOT}/verified.json"),
            &serde_json::to_vec(&(hash(text.as_bytes()), text))?,
            0o600,
        )
    }
    pub fn backup(&self) -> Result<State> {
        let (h, data): (String, String) =
            serde_json::from_slice(&fs::read(format!("{ROOT}/verified.json"))?)?;
        ensure!(hash(data.as_bytes()) == h, "invalid backup");
        let s: State = serde_json::from_str(&data)?;
        s.valid()?;
        Ok(s)
    }
    pub fn revision(&self, id: i64) -> Result<State> {
        let (s, h): (String, String) =
            self.0
                .query_row("SELECT data,sha FROM snapshots WHERE id=?", [id], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })?;
        ensure!(hash(s.as_bytes()) == h, "invalid snapshot");
        let state: State = serde_json::from_str(&s)?;
        state.valid()?;
        Ok(state)
    }
    pub fn history(&self) -> Result<Value> {
        let mut q = self
            .0
            .prepare("SELECT id,at FROM snapshots ORDER BY id DESC")?;
        let list = q
            .query_map([], |r| {
                Ok(json!({"revision":r.get::<_,i64>(0)?,"time":r.get::<_,i64>(1)?}))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(json!(list))
    }
    pub fn bans(&self) -> Result<Vec<Ban>> {
        let mut q = self
            .0
            .prepare("SELECT kind,net,until FROM bans WHERE until>? ORDER BY until")?;
        let data = q.query_map([now()], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })?;
        let mut result = vec![];
        for row in data {
            let (kind, n, until) = row?;
            result.push(Ban {
                kind,
                network: net(&n)?,
                until,
            });
        }
        Ok(result)
    }
    pub fn save_ban(&self, b: &Ban) -> Result<()> {
        if b.until <= now() {
            self.0.execute(
                "DELETE FROM bans WHERE kind=? AND net=?",
                params![b.kind, b.network.to_string()],
            )?;
        } else {
            self.0.execute(
                "INSERT OR REPLACE INTO bans VALUES(?,?,?)",
                params![b.kind, b.network.to_string(), b.until],
            )?;
        }
        Ok(())
    }
    pub fn event(&self, at: i64, kind: &str, origin: &str, sec: i64) -> Result<()> {
        self.0.execute(
            "INSERT INTO events(at,kind,origin,seconds) VALUES(?,?,?,?)",
            params![at, kind, origin, sec],
        )?;
        Ok(())
    }
    pub fn count(&self, kind: &str, origin: &str, since: i64) -> Result<i64> {
        Ok(self.0.query_row(
            "SELECT count(*) FROM events WHERE at>=? AND kind=? AND origin=?",
            params![since, kind, origin],
            |r| r.get(0),
        )?)
    }
    pub fn events(&self) -> Result<Value> {
        let mut q=self.0.prepare("SELECT at,kind,origin,seconds FROM events WHERE kind NOT IN ('failed','accepted') ORDER BY id DESC LIMIT 100")?;
        let rows=q.query_map([],|r|Ok(json!({"time":r.get::<_,i64>(0)?,"event":r.get::<_,String>(1)?,"source":r.get::<_,String>(2)?,"seconds":r.get::<_,i64>(3)?})))?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(json!(rows))
    }
    pub fn clean(&self) -> Result<()> {
        self.0.execute(
            "DELETE FROM cursors WHERE at<? OR rowid <= (SELECT max(rowid)-50000 FROM cursors)",
            [now() - 86400],
        )?;
        self.0.execute("DELETE FROM bans WHERE until<=?", [now()])?;
        self.0.execute(
            "DELETE FROM events WHERE at<? OR id <= (SELECT max(id)-50000 FROM events)",
            [now() - 31 * 86400],
        )?;
        self.0.execute_batch("DELETE FROM days WHERE day NOT IN (SELECT day FROM days ORDER BY day DESC LIMIT 31);PRAGMA wal_checkpoint(PASSIVE);")?;
        Ok(())
    }
    pub fn alert(&self, key: &str, text: &str) -> Result<()> {
        if !Path::new(TOKEN).exists() {
            return Ok(());
        }
        let last = self.get::<i64>(&format!("sent-{key}"))?.unwrap_or_default();
        if now() - last >= 3600 {
            self.0.execute(
                "INSERT OR IGNORE INTO queue VALUES(?,?,?,?,0)",
                params![key, text, now(), now()],
            )?;
        }
        Ok(())
    }
}
#[test]
fn detached_policy_is_history_only() -> Result<()> {
    let db = Db::prepare(Connection::open_in_memory()?)?;
    let mut state = State::default();
    state.policy.asns.clear();
    state.policy.drop_feed = false;
    db.set("active", &state)?;
    db.save_guard_policy(&state.policy)?;
    db.save_ban(&Ban {
        network: net("192.0.2.8")?,
        kind: "trust".into(),
        until: now() + 600,
    })?;
    db.detach()?;
    db.detach()?;
    assert!(db.get::<State>("active")?.is_none());
    assert!(db.get::<Policy>("policy")?.is_none());
    assert!(db.bans()?.is_empty());
    assert_eq!(db.revision(1)?.policy, state.policy);
    assert_eq!(db.history()?.as_array().unwrap().len(), 1);
    Ok(())
}

#[test]
fn integrity() -> Result<()> {
    let db = Db::prepare(Connection::open_in_memory()?)?;
    db.set("a", &42)?;
    db.0.execute("UPDATE kv SET val=123", [])?;
    assert!(db.get::<i32>("a").is_err());
    let _: Result<()> = db.tx(|| {
        db.set("b", "test")?;
        bail!("rollback")
    });
    assert!(db.get::<String>("b")?.is_none());
    Ok(())
}

#[test]
fn point_update_projection() -> Result<()> {
    let db = Db::prepare(Connection::open_in_memory()?)?;
    let p = Policy {
        block: vec![net("192.0.2.1")?],
        allow: vec![net("192.0.2.9")?],
        ..Policy::default()
    };
    db.save_guard_policy(&p)?;
    let projected: Policy = db.get("policy")?.unwrap();
    assert!(projected.block.is_empty());
    assert_eq!(projected.allow, p.allow);
    let mut b = Ban {
        network: net("2001:db8::9")?,
        kind: "manual".into(),
        until: now() + 20,
    };
    db.save_ban(&b)?;
    assert!(db.has_ban(&b)?);
    b.until = 0;
    db.save_ban(&b)?;
    assert!(!db.has_ban(&b)?);
    Ok(())
}
