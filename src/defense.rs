//! Evidence and enforcement are separate. Only failures attributed to a
//! single source may request a ban. All other scenarios are passive.
use crate::*;
use rusqlite::params;
use serde::{Deserialize, Serialize};
mod windows;
pub(crate) use windows::{Gate, activate, cancel, clean, detach, exempt, reset, schema, stage};
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Response {
    Off,
    Observe,
    Alert,
    Block,
}
use Response::*;
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    pub fast: Response,
    pub slow: Response,
    pub distributed: Response,
    pub after_failure: Response,
    pub new_login: Response,
    pub identity: Response,
    pub listener: Response,
    pub attempts: u32,
    pub window: u32,
    pub slow_attempts: u32,
    pub slow_window: u32,
    pub distinct: u32,
    pub distributed_window: u32,
    pub ladder: Vec<u32>,
    pub permanent_after: Option<u32>,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            fast: Block,
            slow: Alert,
            distributed: Alert,
            after_failure: Alert,
            new_login: Alert,
            identity: Alert,
            listener: Alert,
            attempts: 5,
            window: 600,
            slow_attempts: 12,
            slow_window: 86400,
            distinct: 10,
            distributed_window: 300,
            ladder: vec![3600, 86400, 604800, 2592000],
            permanent_after: None,
        }
    }
}
impl Settings {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            [
                self.distributed,
                self.after_failure,
                self.new_login,
                self.identity,
                self.listener
            ]
            .iter()
            .all(|x| *x != Block),
            "无单一攻击来源的场景不能执行封禁"
        );
        ensure!(
            [self.attempts, self.slow_attempts, self.distinct]
                .iter()
                .all(|n| (2..=1000).contains(n))
                && [self.window, self.slow_window, self.distributed_window]
                    .iter()
                    .all(|n| (10..=604800).contains(n))
                && self.slow_window >= self.window,
            "触发次数 2–1000，窗口 10 秒至 7 天"
        );
        ensure!(
            (1..=16).contains(&self.ladder.len())
                && self.ladder.is_sorted()
                && self.ladder.iter().all(|n| (1..=2592000).contains(n)),
            "期限应为递增的秒数列表，每项 1 秒至 30 天"
        );
        ensure!(
            self.permanent_after.is_none_or(|n| (2..=20).contains(&n)),
            "永久封禁须至少重复触发 2 次"
        );
        Ok(())
    }
}
impl Response {
    pub fn emit(self, db: &Db, level: i64, kind: &str, origin: &str, detail: &str) -> Result<()> {
        match self {
            Off => Ok(()),
            Observe => incidents::emit(db, 1, "simulation", &format!("{kind} {origin}"), detail),
            Alert | Block => incidents::emit(db, level, kind, origin, detail),
        }
    }
}
// Apply only the SSH controls. Imported policies and existing installs keep
// their persisted settings until the operator explicitly selects a preset.
pub fn recommended(p: &mut Policy, permanent: bool) {
    let defaults = Settings::default();
    let d = &mut p.defense;
    d.fast = Block;
    d.slow = Block;
    d.attempts = defaults.attempts;
    d.window = defaults.window;
    d.slow_attempts = defaults.slow_attempts;
    d.slow_window = defaults.slow_window;
    d.ladder = defaults.ladder;
    d.permanent_after = permanent.then_some(5);
    p.guard = true;
    p.rate = true;
    p.profile = "custom".into();
}
pub fn fresh() -> Policy {
    let mut p = Policy::default();
    recommended(&mut p, true);
    p
}
pub fn observed(p: &Policy) -> bool {
    p.observe || p.services.iter().any(|r| r.entry.ssh(p) && r.observe)
}
pub fn mode(p: &Policy) -> &'static str {
    if !p.guard {
        "paused"
    } else if p.defense.fast != Block && p.defense.slow != Block {
        "passive"
    } else if observed(p) {
        "observe"
    } else {
        "enabled"
    }
}
pub fn journal_active() -> bool {
    capture(
        "systemctl",
        &["is-active", "--quiet", "vps-security-v6-journal.service"],
    )
    .is_some()
}

pub fn configured(p: &mut Policy, key: &str, value: &str) -> Result<()> {
    match key {
        "recommended" | "limited" | "pause" | "resume" => {
            ensure!(value.is_empty(), "unexpected argument");
            if matches!(key, "pause" | "resume") {
                if key == "resume" {
                    ensure!(
                        p.defense.fast == Block || p.defense.slow == Block,
                        "没有已配置的封禁场景，请选择推荐方案或调整场景"
                    );
                }
                let enabled = key == "resume";
                if p.guard != enabled {
                    p.guard = enabled;
                    p.profile = "custom".into();
                }
            } else {
                recommended(p, key == "recommended");
            }
        }
        "stable" | "strict" => {
            p.defense.ladder = Settings::default().ladder;
            p.defense.permanent_after = None;
            p.guard = true;
            p.profile = "custom".into();
            if key == "strict" {
                p.defense.permanent_after = Some(5)
            }
        }
        "custom" => {
            p.defense = toml::from_str(value)?;
            p.guard = true;
            p.profile = "custom".into();
        }
        _ => {
            let next = match value {
                "off" => Off,
                "observe" => Observe,
                "alert" => Alert,
                "block" => Block,
                _ => bail!("off | observe | alert | block"),
            };
            let d = &mut p.defense;
            *match key {
                "fast" => &mut d.fast,
                "slow" => &mut d.slow,
                "distributed" => &mut d.distributed,
                "after_failure" => &mut d.after_failure,
                "new_login" => &mut d.new_login,
                "identity" => &mut d.identity,
                "listener" => &mut d.listener,
                _ => bail!("unknown scenario"),
            } = next;
            if next == Block && !p.guard {
                p.guard = true;
                p.profile = "custom".into();
            }
        }
    }
    p.defense.validate()
}
pub fn success(db: &Db, p: &Policy, origin: &str, first: bool, at: i64) -> Result<()> {
    if now() - at > 600 {
        return Ok(());
    }
    if first {
        p.defense.new_login.emit(
            db,
            2,
            "new_login",
            origin,
            "首次在保留期内看到此来源成功登录",
        )?;
    }
    let n = db.count("failed", origin, at - p.defense.window as i64)?;
    if n >= 2 {
        p.defense.after_failure.emit(
            db,
            3,
            "after_failure",
            origin,
            &format!("{n} 次失败后成功登录，请核对来源"),
        )?;
    }
    Ok(())
}
pub struct Decision {
    pub ban: Ban,
    pub simulate: bool,
}
#[cfg(test)]
pub fn detect(db: &Db, p: &Policy, ip: IpAddr, at: i64) -> Result<Option<Decision>> {
    failure(db, p, ip, at, windows::micros())
}
/// Called once per completed failure in the same transaction as its cursor.
pub fn failure(
    db: &Db,
    p: &Policy,
    ip: IpAddr,
    at: i64,
    started_us: i64,
) -> Result<Option<Decision>> {
    if now() - at > 600 || at > now() + 30 {
        return Ok(None);
    }
    let d = &p.defense;
    let ssh = p.services.iter().find(|r| r.entry.ssh(p));
    let observe = observed(p);
    if d.distributed != Off && at >= db.get::<i64>("distributed-until")?.unwrap_or(0) {
        let total:i64=db.0.query_row("SELECT count(*) FROM (SELECT DISTINCT origin FROM events INDEXED BY events_kind_time WHERE kind='failed' AND at>=?1 LIMIT ?2)",params![at-i64::from(d.distributed_window),d.distinct],|r|r.get(0))?;
        if total >= i64::from(d.distinct) {
            d.distributed.emit(
                db,
                3,
                "distributed",
                "SSH",
                &format!("{} 秒内至少 {total} 个来源认证失败", d.distributed_window),
            )?;
            db.set("distributed-until", &(at + i64::from(d.distributed_window)))?;
        }
    }
    if p.trusted(ip)
        || db.whitelisted(ip)?
        || ssh.is_some_and(|r| r.allow.iter().any(|n| n.contains(&ip)))
        || db.matches("trust", ip)?
        || db.matches("auto", ip)?
    {
        return Ok(None);
    }
    let scope = p.scope(ip);
    let key = scope.to_string();
    let suspended = windows::suspended(db, &key, ip, started_us)?;
    let mut block = false;
    for (i, (name, response, n, window)) in [
        ("fast", d.fast, d.attempts, d.window),
        ("slow", d.slow, d.slow_attempts, d.slow_window),
    ]
    .into_iter()
    .enumerate()
    {
        if response == Off || suspended[i] || (!p.guard && response == Block) {
            continue;
        }
        let hits = windows::hit(db, i as i64, &key, at, n, window)?;
        if hits < i64::from(n) {
            continue;
        }
        let would = response == Block && p.guard;
        let mode = if observe && response == Block {
            Observe
        } else {
            response
        };
        mode.emit(
            db,
            if would { 3 } else { 2 },
            name,
            &key,
            &format!("{window} 秒内 {hits} 次认证失败，阈值 {n}"),
        )?;
        block |= would;
    }
    if !block {
        return Ok(None);
    }
    let prior: usize = db.0.query_row(
        "SELECT count(*) FROM penalties WHERE origin=? AND at>=?",
        params![key, at - 90 * 86400],
        |r| r.get::<_, u32>(0),
    )? as usize;
    let permanent =
        d.permanent_after.is_some_and(|n| prior + 1 >= n as usize) && IpNet::from(ip) == scope;
    let until = if permanent {
        i64::MAX
    } else {
        now() + i64::from(d.ladder[prior.min(d.ladder.len() - 1)])
    };
    Ok(Some(Decision {
        ban: Ban {
            kind: "auto".into(),
            network: scope,
            until,
        },
        simulate: observe,
    }))
}
#[test]
fn observed_detection_and_repeated_bans() -> Result<()> {
    let db = Db::prepare(rusqlite::Connection::open_in_memory()?)?;
    let mut p = Policy::default();
    p.preset("strict")?;
    let ip = "192.0.2.77".parse()?;
    let key = p.scope(ip).to_string();
    let t = now();
    for global in [true, false] {
        p.observe = global;
        ingress::rule_mut(&mut p, "host/tcp/22".parse()?).observe = !global;
        activate(&db, &p)?;
        for _ in 0..4 {
            detect(&db, &p, ip, t)?;
        }
        let e = detect(&db, &p, ip, t)?.unwrap();
        assert!(e.simulate);
        assert_eq!(db.ban_counts()?.0, 0);
    }
    p.services.clear();
    p.defense.permanent_after = Some(2);
    activate(&db, &p)?;
    for _ in 0..4 {
        assert!(detect(&db, &p, ip, t)?.is_none());
    }
    db.0.execute("INSERT INTO penalties VALUES(?,?)", params![key, t - 3600])?;
    let e = detect(&db, &p, ip, t)?.unwrap();
    assert!(!e.simulate && e.ban.permanent());
    p.admin = Some(ip);
    assert!(detect(&db, &p, ip, t)?.is_none());
    p.defense.distributed = Block;
    assert!(p.validate().is_err());
    Ok(())
}
#[test]
fn passive_signals_never_ban() -> Result<()> {
    let db = Db::prepare(rusqlite::Connection::open_in_memory()?)?;
    let mut p = Policy::default();
    p.preset("strict")?;
    p.defense.distinct = 2;
    p.defense.slow_attempts = 2;
    let t = now();
    for ip in ["192.0.2.3", "192.0.2.4"] {
        let ip: IpAddr = ip.parse()?;
        let key = p.scope(ip).to_string();
        for _ in 0..2 {
            db.event(t, "failed", &key, 0)?;
            assert!(detect(&db, &p, ip, t)?.is_none());
        }
        success(&db, &p, &key, true, t)?;
    }
    assert_eq!(incidents::totals(&db)?, [0, 4, 3, 0]);
    Ok(())
}

#[test]
fn recommended_escalation_and_exemptions() -> Result<()> {
    let db = Db::prepare(rusqlite::Connection::open_in_memory()?)?;
    let mut p = fresh();
    let ip: IpAddr = "192.0.2.42".parse()?;
    let key = p.scope(ip).to_string();
    assert!(p.guard && p.rate && !p.heal);
    assert_eq!(config::parse(&config::export(&p, 0)?)?.0, p);
    let t = now();
    for i in 1..=10 {
        windows::hit(&db, 1, &key, t - i * 3600, 12, 86400)?;
    }
    assert!(detect(&db, &p, ip, t)?.is_none());
    db.event(t, "failed", &key, 0)?;
    let first = detect(&db, &p, ip, t)?.unwrap().ban;
    assert!((3598..=3600).contains(&(first.until - now())));
    for _ in 0..4 {
        db.0.execute("INSERT INTO penalties VALUES(?,?)", params![key, t - 86401])?;
    }
    assert!(detect(&db, &p, ip, t)?.unwrap().ban.permanent());
    p.admin = Some(ip);
    assert!(detect(&db, &p, ip, t)?.is_none());
    p.admin = None;
    configured(&mut p, "limited", "")?;
    assert!(!detect(&db, &p, ip, t)?.unwrap().ban.permanent());
    configured(&mut p, "pause", "")?;
    assert!(p.rate && detect(&db, &p, ip, t)?.is_none());
    p.observe = true;
    p.heal = true;
    p.defense.listener = Off;
    configured(&mut p, "recommended", "")?;
    activate(&db, &p)?;
    for _ in 0..4 {
        detect(&db, &p, ip, t)?;
    }
    assert!(p.heal && p.defense.listener == Off && detect(&db, &p, ip, t)?.unwrap().simulate);
    Ok(())
}
