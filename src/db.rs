use crate::*;
use rusqlite::{Connection, OptionalExtension, params};
use serde::de::DeserializeOwned;
use std::{fs::File, os::fd::AsRawFd};
#[path = "index.rs"]
mod index;
pub struct Db(pub Connection);

#[derive(Debug, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct Head {
    pub generation: u64,
    pub policy: Policy,
    pub kernel: String,
    pub stale: usize,
    pub feeds: usize,
}
impl Head {
    pub fn from_state(s: &State) -> Self {
        Self {
            generation: s.generation,
            policy: s.policy.without_lists(),
            kernel: s.kernel.clone(),
            stale: s.stale.len(),
            feeds: s.feeds.len(),
        }
    }
}
fn address(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(x) => x.octets().to_vec(),
        IpAddr::V6(x) => x.octets().to_vec(),
    }
}
pub fn slot(g: u64) -> String {
    format!("{ROOT}/snapshot-{}.json", g % 2)
}

pub struct Lock(File);
impl Drop for Lock {
    fn drop(&mut self) {
        unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}
pub fn lock() -> Result<Lock> {
    named_lock("writer")
}
pub fn named_lock(name: &str) -> Result<Lock> {
    let f = File::options()
        .create(true)
        .write(true)
        .truncate(false)
        .open(format!("{ROOT}/{name}.lock"))?;
    // SAFETY: the open descriptor lives until the RAII guard is released.
    ensure!(
        unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } == 0,
        "cannot lock state"
    );
    Ok(Lock(f))
}
impl Db {
    pub fn open() -> Result<Self> {
        let path = format!("{ROOT}/state.db");
        match fs::symlink_metadata(&path) {
            Ok(info) => ensure!(
                info.is_file()
                    && info.uid() == 0
                    && info.mode() & 0o077 == 0
                    && info.nlink() == 1
                    && info.len() > 0,
                "拒绝接管未知数据库文件 {path}"
            ),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => ensure!(
                fs::read_dir(ROOT)?.next().is_none(),
                "状态目录 {ROOT} 已被占用，未写入"
            ),
            Err(e) => return Err(e.into()),
        }
        Self::prepare(Connection::open(path)?)
    }
    pub fn prepare(c: Connection) -> Result<Self> {
        c.busy_timeout(std::time::Duration::from_secs(5))?;
        // A short CLI process should not force a checkpoint at every close.
        // Retain FULL WAL sync, SQLite auto-checkpoints and monitor checkpoints.
        c.set_db_config(
            rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
            true,
        )?;
        let version: i64 = c.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        let owner: i64 = c.query_row("PRAGMA application_id", [], |r| r.get(0))?;
        if version == 0 {
            ensure!(owner == 0, "unknown database owner");
            ensure!(!c.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table') AND (SELECT user_version FROM pragma_user_version)=0",[],|r|r.get::<_,bool>(0))?, "unknown database, refusing to initialize");
        } else {
            ensure!(
                version == 6 && owner == 0x56505336,
                "unknown database owner or format"
            );
        }
        c.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA journal_size_limit=4194304;
 PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF;",
        )?;
        if version == 0 {
            c.execute_batch("BEGIN IMMEDIATE;
 CREATE TABLE IF NOT EXISTS allowed(family INTEGER,lo BLOB,hi BLOB,PRIMARY KEY(family,lo)) WITHOUT ROWID;
 CREATE TABLE IF NOT EXISTS penalties(origin TEXT,at INTEGER);
 CREATE INDEX IF NOT EXISTS penalties_key ON penalties(origin,at);
 CREATE TABLE IF NOT EXISTS cursors(cursor TEXT PRIMARY KEY,at INTEGER);
 CREATE TABLE IF NOT EXISTS kv(key TEXT PRIMARY KEY,val TEXT NOT NULL,sha TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS snapshots(id INTEGER PRIMARY KEY AUTOINCREMENT,at INTEGER,base TEXT NOT NULL,data TEXT NOT NULL,sha TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS bases(sha TEXT PRIMARY KEY,data TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS pages(kind TEXT,family INTEGER,prefix INTEGER,lo BLOB,data BLOB NOT NULL,sha BLOB NOT NULL,PRIMARY KEY(kind,family,prefix,lo)) WITHOUT ROWID;
 CREATE TABLE IF NOT EXISTS bans(kind TEXT,net TEXT,until INTEGER,PRIMARY KEY(kind,net));
 CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY,at INTEGER,kind TEXT,origin TEXT,seconds INTEGER);
 CREATE INDEX IF NOT EXISTS events_ip ON events(origin,kind,at);
 CREATE INDEX IF NOT EXISTS bans_until ON bans(until);
 CREATE INDEX IF NOT EXISTS events_kind_time ON events(kind,at);
 CREATE INDEX IF NOT EXISTS events_time ON events(at);
 CREATE TABLE IF NOT EXISTS days(day TEXT PRIMARY KEY,drops INTEGER,observed INTEGER,failed INTEGER,accepted INTEGER,report TEXT);
 CREATE TABLE IF NOT EXISTS incidents(id INTEGER PRIMARY KEY AUTOINCREMENT,started INTEGER NOT NULL,at INTEGER NOT NULL,level INTEGER NOT NULL,kind TEXT NOT NULL,subject TEXT NOT NULL,detail TEXT NOT NULL,hits INTEGER NOT NULL DEFAULT 1,closed INTEGER);
 CREATE INDEX IF NOT EXISTS incident_recent ON incidents(at DESC,id DESC);
 CREATE INDEX IF NOT EXISTS incident_group ON incidents(kind,subject,level,at DESC);
 CREATE INDEX IF NOT EXISTS incident_open ON incidents(closed,level,at);
 CREATE TABLE IF NOT EXISTS queue(key TEXT PRIMARY KEY,body TEXT,created INTEGER,due INTEGER,attempt INTEGER);
 PRAGMA application_id=0x56505336; PRAGMA user_version=6; COMMIT;")?;
        }
        // Session evidence and the journal cursor share one SQLite transaction.
        c.execute_batch("
 CREATE TABLE IF NOT EXISTS ssh_pending(session TEXT PRIMARY KEY,at INTEGER NOT NULL,invalid INTEGER NOT NULL,micros INTEGER NOT NULL);
 CREATE INDEX IF NOT EXISTS ssh_pending_at ON ssh_pending(at);
 CREATE TABLE IF NOT EXISTS ssh_daily(day TEXT,signal TEXT,n INTEGER NOT NULL,PRIMARY KEY(day,signal)) WITHOUT ROWID;
 CREATE TABLE IF NOT EXISTS ssh_detail(id INTEGER PRIMARY KEY REFERENCES events(id) ON DELETE CASCADE,
    method TEXT NOT NULL,invalid INTEGER NOT NULL,account TEXT,fingerprint TEXT);
 CREATE INDEX IF NOT EXISTS ssh_keys ON ssh_detail(account,fingerprint) WHERE fingerprint IS NOT NULL;")?;
        defense::schema(&c)?;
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
    pub fn has(&self, k: &str) -> Result<bool> {
        Ok(self
            .0
            .query_row("SELECT EXISTS(SELECT 1 FROM kv WHERE key=?)", [k], |r| {
                r.get(0)
            })?)
    }
    pub fn generation(&self) -> Result<u64> {
        Ok(self.get("generation")?.unwrap_or(0))
    }
    pub fn head(&self) -> Result<Head> {
        let h: Head = self
            .get("head")?
            .context("missing active index; run health --repair")?;
        ensure!(
            h.generation == self.generation()?,
            "invalid index generation"
        );
        Ok(h)
    }
    pub fn index(&self, s: &State, replace: bool) -> Result<()> {
        defense::activate(self, &s.policy)?;
        self.reindex(s)?;
        self.set("generation", &s.generation)?;
        self.set("head", &Head::from_state(s))?;
        if replace {
            self.0.execute("DELETE FROM allowed", [])?;
            let mut q = self.0.prepare("INSERT INTO allowed VALUES(?,?,?)")?;
            for n in IpNet::aggregate(
                &s.policy
                    .allow
                    .iter()
                    .filter(|n| n.network() != n.broadcast())
                    .copied()
                    .collect::<Vec<_>>(),
            ) {
                q.execute(params![
                    n.addr().is_ipv4(),
                    address(n.network()),
                    address(n.broadcast())
                ])?;
            }
        }
        Ok(())
    }
    pub fn index_matches(&self, s: &State) -> Result<bool> {
        if self.head().ok().as_ref() != Some(&Head::from_state(s)) {
            return Ok(false);
        }
        let mut q = self
            .0
            .prepare("SELECT lo,hi,family FROM allowed ORDER BY family DESC,lo")?;
        let mut rows = q.query([])?;
        if !self.pages_match(s)? {
            return Ok(false);
        }
        let mut nets = IpNet::aggregate(
            &s.policy
                .allow
                .iter()
                .filter(|n| n.network() != n.broadcast())
                .copied()
                .collect::<Vec<_>>(),
        );
        nets.sort_by_key(|n| n.addr());
        for n in nets {
            let Some(row) = rows.next()? else {
                return Ok(false);
            };
            if row.get::<_, i64>(2)? != i64::from(n.addr().is_ipv4())
                || row.get_ref(0)?.as_blob()? != address(n.network())
                || row.get_ref(1)?.as_blob()? != address(n.broadcast())
            {
                return Ok(false);
            }
        }
        Ok(rows.next()?.is_none())
    }
    pub fn whitelisted(&self, ip: IpAddr) -> Result<bool> {
        if self.has("lookup")? {
            if self.exact_match("allow", ip)? {
                return Ok(true);
            }
        } else {
            ensure!(
                !self.has("active")?,
                "missing policy index; run health --repair"
            );
        }
        Ok(self.0.query_row("SELECT coalesce((SELECT hi>=?2 FROM allowed WHERE family=?1 AND lo<=?2 ORDER BY lo DESC LIMIT 1),0)",params![ip.is_ipv4(),address(ip)],|r|r.get(0))?)
    }
    // Lookup cost is bounded by the number of supported prefix lengths, even
    // when older IPv6 prefixes are still live after a policy change.
    pub fn auto_scope(&self, ip: IpAddr) -> Result<Option<IpNet>> {
        let lengths = if ip.is_ipv4() { 32..=32 } else { 64..=128 };
        let mut q = self
            .0
            .prepare_cached("SELECT 1 FROM bans WHERE kind='auto' AND net=? AND until>?")?;
        let at = now();
        for n in lengths.rev() {
            let key = IpNet::new(ip, n)?.trunc();
            if q.exists(params![key.to_string(), at])? {
                return Ok(Some(key));
            }
        }
        Ok(None)
    }
    pub fn matches(&self, kind: &str, ip: IpAddr) -> Result<bool> {
        if kind == "auto" {
            return Ok(self.auto_scope(ip)?.is_some());
        }
        self.has_ban(&Ban {
            kind: kind.into(),
            network: IpNet::from(ip),
            until: 0,
        })
    }
    // Read only aggregate values. Never load the policy lists to paint the home screen.
    pub fn ban_counts(&self) -> Result<(i64, i64, i64)> {
        Ok(self.0.query_row(
            "SELECT count(*),count(*) FILTER (WHERE kind='auto'),
             count(*) FILTER (WHERE kind='auto' AND until=?2) FROM bans WHERE until>?1",
            rusqlite::params![now(), i64::MAX],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?)
    }
    pub fn today_failed(&self) -> Result<i64> {
        Ok(self.0.query_row(
            "SELECT coalesce((SELECT failed FROM days WHERE day=?),0)",
            [monitor::day(now())],
            |r| r.get(0),
        )?)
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
            .active()?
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
        if self.has("active")? {
            let points = self.points()?;
            let data = serde_json::to_string(&points)?;
            let sha = hash(data.as_bytes());
            self.0.execute(
                "INSERT INTO snapshots(at,base,data,sha) VALUES(?,?,?,?)",
                params![now(), points.base, data, sha],
            )?;
            self.0.execute_batch(
                "DELETE FROM snapshots WHERE id NOT IN (SELECT id FROM snapshots ORDER BY id DESC LIMIT 5)"
            )?;
        }
        Ok(())
    }
    fn retain_base(&self) -> Result<()> {
        // One immutable base per full generation. Hundreds of point edits
        // can share the same base without a full snapshot copy per edit.
        self.0.execute_batch("DELETE FROM bases WHERE sha NOT IN (SELECT base FROM snapshots);
          INSERT OR IGNORE INTO bases(sha,data) SELECT sha,val FROM kv WHERE key='active' AND sha IN (SELECT base FROM snapshots);")?;
        Ok(())
    }
    pub fn detach(&self) -> Result<()> {
        // Uninstalled policy is history only. An installer must never mistake it
        // for a live policy or inherit temporary trusted clients.
        self.tx(|| {
            defense::detach(self)?;
            self.archive_active()?;
            self.retain_base()?;
            self.0.execute_batch("DELETE FROM pages; DELETE FROM kv WHERE key IN ('points','points-backup','lookup','pending-summary')")?;
            self.0.execute_batch(
                "DELETE FROM kv WHERE key IN ('active','generation','head','mirror','dirty','receipt','sysctl-intent','counters','previous','cursor','last-repair','last-check','next-refresh','feed-retries','prefetched');
                 DELETE FROM kv WHERE key IN ('baseline','inventory-cache','drift-key','last-health','last-feeds','feed-deltas','auth-backup');
                 DELETE FROM ssh_pending; DELETE FROM bans; DELETE FROM allowed; DELETE FROM penalties; DELETE FROM queue;"
            )?;
            Ok(())
        })
    }
    // Write the unreferenced recovery slot before moving the SQLite commit pointer.
    pub fn save(&self, s: &State, archive: bool, replace: bool) -> Result<()> {
        let raw = serde_json::to_string(s)?;
        let sha = hash(raw.as_bytes());
        let target = self.next_slot(s.generation)?;
        atomic(&slot(target), raw.as_bytes(), 0o600)?;
        self.tx(|| {
            if archive {
                self.archive_active()?;
            }
            self.retain_base()?;
            self.0.execute(
                "INSERT OR REPLACE INTO kv VALUES('active',?,?)",
                params![raw, sha],
            )?;
            self.set("mirror", &(target, &sha))?;
            self.index(s, replace)?;
            if let Some((_, after)) =
                self.get::<(host::Baseline, host::Baseline)>("sysctl-intent")?
            {
                self.set("sysctl", &after)?;
            }
            self.del("sysctl-intent")?;
            self.del("last-check")?;
            self.del("prefetched")?;
            if s.generation == 1 || !self.has("next-refresh")? {
                self.set("next-refresh", &(now() + 86400))?;
            }
            if feeds::soonest(self)?
                .is_some_and(|r| r.initial || r.policy().sources() != s.policy.sources())
            {
                self.del("feed-retries")?;
            }
            if let Some(before) = self.get::<ssh_auth::Options>("auth-intent")? {
                self.set("auth-backup", &before)?;
                self.del("auth-intent")?;
            }
            if let Some(delta) = self.get::<Value>("delta-intent")? {
                let mut merged = self
                    .get::<Value>("feed-deltas")?
                    .unwrap_or_else(|| json!({}));
                let map = merged.as_object_mut().context("bad source report")?;
                map.retain(|k, _| s.feeds.contains_key(k));
                map.extend(delta.as_object().context("source delta")?.clone());
                self.set("feed-deltas", &merged)?;
                self.del("delta-intent")?;
            }
            self.del("pending-clock")?;
            self.del("pending-summary")?;
            self.del("pending")?;
            incidents::emit(
                self,
                1,
                "policy",
                &s.generation.to_string(),
                "策略已核验并提交",
            )?;
            self.set("receipt", &(s.generation, "committed", now()))
        })
    }
    pub fn republish(&self, s: &State) -> Result<()> {
        let data = serde_json::to_vec(s)?;
        let target = self.next_slot(s.generation).unwrap_or(s.generation);
        atomic(&slot(target), &data, 0o600)?;
        self.tx(|| {
            self.retain_base()?;
            self.set("active", s)?;
            self.set("mirror", &(target, hash(&data)))?;
            self.index(s, true)
        })
    }
    fn next_slot(&self, generation: u64) -> Result<u64> {
        // The mirror identifies the immutable base slot. Point edits advance
        // the generation independently, so parity alone isn't sufficient.
        Ok(self
            .get::<(u64, String)>("mirror")?
            .map_or(generation, |(previous, _)| 1 - previous % 2))
    }
    pub fn mirror_matches(&self, s: &State) -> Result<bool> {
        let (generation, digest): (u64, String) =
            self.get("mirror")?.context("missing mirror pointer")?;
        let journal = self.points()?;
        if journal.base != digest
            || self.get::<index::Journal>("points-backup")?.as_ref() != Some(&journal)
            || journal.generation() != s.generation
        {
            return Ok(false);
        }
        let mut hash = Sha256::new();
        std::io::copy(&mut fs::File::open(slot(generation))?, &mut hash)?;
        if format!("{:x}", hash.finalize_reset()) != digest {
            return Ok(false);
        }
        let sha: String = self
            .0
            .query_row("SELECT sha FROM kv WHERE key='active'", [], |r| r.get(0))?;
        Ok(sha == digest)
    }
    pub fn mirror_data(&self) -> Result<Vec<u8>> {
        let (g, h): (u64, String) = self.get("mirror")?.context("missing mirror pointer")?;
        let bytes = fs::read(slot(g))?;
        ensure!(hash(&bytes) == h, "invalid mirror");
        let points = self
            .get::<index::Journal>("points-backup")?
            .context("missing backup journal")?;
        ensure!(points.base == h, "wrong snapshot base");
        if points.edits.is_empty() {
            return Ok(bytes);
        }
        let s = points.apply(serde_json::from_slice(&bytes)?)?;
        Ok(serde_json::to_vec(&s)?)
    }
    pub fn backup(&self) -> Result<State> {
        let s: State = serde_json::from_slice(&self.mirror_data()?)?;
        s.valid()?;
        Ok(s)
    }
    // A corrupt active row may still be the shared parent of several
    // revisions. Preserve the verified base from disk before republishing
    // the reconstructed policy, otherwise history would copy the damage.
    pub fn preserve_backup_base(&self) -> Result<()> {
        let (g, sha): (u64, String) = self.get("mirror")?.context("missing mirror pointer")?;
        if self.0.query_row(
            "SELECT EXISTS(SELECT 1 FROM snapshots WHERE base=?)",
            [&sha],
            |r| r.get::<_, bool>(0),
        )? {
            let raw = fs::read_to_string(slot(g))?;
            ensure!(hash(raw.as_bytes()) == sha, "invalid mirror base");
            self.0.execute(
                "INSERT OR REPLACE INTO bases(sha,data) VALUES(?,?)",
                params![sha, raw],
            )?;
        }
        Ok(())
    }
    pub fn revision(&self, id: i64) -> Result<State> {
        let (s, h, base): (String, String, String) =
            self.0
                .query_row("SELECT data,sha,COALESCE((SELECT data FROM bases WHERE sha=snapshots.base),(SELECT val FROM kv WHERE key='active' AND sha=snapshots.base)) FROM snapshots WHERE id=?", [id], |r| {
                    Ok((r.get(0)?, r.get(1)?,r.get(2)?))
                })?;
        ensure!(hash(s.as_bytes()) == h, "invalid snapshot");
        let journal: index::Journal = serde_json::from_str(&s)?;
        ensure!(
            hash(base.as_bytes()) == journal.base,
            "invalid snapshot base"
        );
        let state = journal.apply(serde_json::from_str(&base)?)?;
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
    pub fn clean(&self) -> Result<()> {
        defense::clean(self)?;
        self.0.execute(
            "DELETE FROM cursors WHERE at<? OR rowid <= (SELECT max(rowid)-50000 FROM cursors)",
            [now() - 86400],
        )?;
        self.0
            .execute("DELETE FROM ssh_pending WHERE at<?", [now() - 600])?;
        self.0.execute(
            "DELETE FROM ssh_daily WHERE day<?",
            [monitor::day(now() - 30 * 86400)],
        )?;
        self.0.execute("DELETE FROM bans WHERE until<=?", [now()])?;
        self.0
            .execute("DELETE FROM penalties WHERE at<?", [now() - 90 * 86400])?;
        self.0.execute(
            "DELETE FROM events WHERE at<? OR id <= (SELECT max(id)-50000 FROM events)",
            [now() - 31 * 86400],
        )?;
        self.0.execute(
            "DELETE FROM incidents WHERE at<? OR id <= (SELECT max(id)-50000 FROM incidents)",
            [now() - 31 * 86400],
        )?;
        self.0.execute_batch("DELETE FROM days WHERE day NOT IN (SELECT day FROM days ORDER BY day DESC LIMIT 31);PRAGMA wal_checkpoint(PASSIVE);")?;
        Ok(())
    }
    pub fn alert(&self, key: &str, text: &str) -> Result<()> {
        if !Path::new(TOKEN).exists() {
            return Ok(());
        }
        let level = match key {
            "test" | "daily" | "recovery" => 4,
            "health" | "ban" | "drift" => 3,
            _ => 2,
        };
        if level < incidents::minimum(self)? {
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
    db.index(&state, true)?;
    db.save_ban(&Ban {
        network: net("192.0.2.8")?,
        kind: "trust".into(),
        until: now() + 600,
    })?;
    db.detach()?;
    db.detach()?;
    assert!(db.get::<State>("active")?.is_none());
    assert!(db.get::<Head>("head")?.is_none());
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
    let s = State {
        policy: p.clone(),
        generation: 1,
        ..State::default()
    };
    db.index(&s, true)?;
    assert!(db.index_matches(&s)?);
    let projected = db.head()?.policy;
    assert!(projected.block.is_empty());
    assert!(projected.allow.is_empty());
    assert!(db.whitelisted("192.0.2.9".parse()?)?);
    db.del("head")?;
    assert!(!db.index_matches(&s)?);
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
    let scope = net("2001:db8::/64")?;
    db.save_ban(&Ban {
        kind: "auto".into(),
        network: scope,
        until: now() + 60,
    })?;
    assert_eq!(db.auto_scope("2001:db8::9".parse()?)?, Some(scope));
    assert_eq!(db.auto_scope("2001:db8:1::9".parse()?)?, None);
    Ok(())
}
