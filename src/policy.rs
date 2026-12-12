use crate::*;
use serde::{Deserialize, Serialize};
#[derive(Clone, Serialize, Deserialize)]
pub struct Pending {
    pub next: State,
    pub deadline: i64,
    pub tick: u64,
    pub remote: bool,
    pub boot: String,
    pub previous_live: bool,
}
fn ticks() -> Result<u64> {
    let up = fs::read_to_string("/proc/uptime")?;
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    ensure!(hz > 0, "clock ticks unavailable");
    Ok((up
        .split_whitespace()
        .next()
        .context("uptime")?
        .parse::<f64>()?
        * hz as f64)
        .ceil() as u64)
}
pub fn session() -> Option<u64> {
    let mut pid = std::process::id();
    for _ in 0..48 {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let (start, rest) = stat.rsplit_once(')')?;
        let name = start.split_once('(')?.1;
        let f: Vec<_> = rest.split_whitespace().collect();
        if matches!(name, "sshd" | "sshd-session" | "sshd-auth") {
            return f.get(19)?.parse().ok();
        }
        pid = f.get(1)?.parse().ok()?;
        if pid <= 1 {
            break;
        }
    }
    None
}
fn boot() -> Result<String> {
    Ok(fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .into())
}
fn active_timer() -> bool {
    capture(
        "systemctl",
        &["is-active", "--quiet", "vps-security-recovery.timer"],
    )
    .is_some()
}
pub fn ready(db: &Db) -> Result<()> {
    ensure!(
        db.get::<Pending>("pending")?.is_none(),
        "change pending: confirm or cancel"
    );
    Ok(())
}
fn update_only(a: &Policy, b: &Policy) -> bool {
    let mut x = a.clone();
    x.allow.clone_from(&b.allow);
    x.block.clone_from(&b.block);
    x.asns.clone_from(&b.asns);
    x.drop_feed = b.drop_feed;
    x.dshield = b.dshield;
    x.heal = b.heal;
    x.language.clone_from(&b.language);
    x == *b
}
pub fn preview(old: Option<&State>, new: &Policy) -> Result<Value> {
    new.validate()?;
    let a = serde_json::to_value(old.map(|s| &s.policy))?;
    let b = serde_json::to_value(new)?;
    let mut changed = serde_json::Map::new();
    for (k, v) in b.as_object().context("policy")? {
        if &a[k] != v {
            changed.insert(k.clone(), json!({"before":a[k],"after":v}));
        }
    }
    Ok(
        json!({"changes":changed,"sources":new.sources(),"remote_confirmation":peer().is_some()||session().is_some(),"apply":false}),
    )
}
pub fn stage(db: &Db, mut next: State, base: u64, background: bool, safe: bool) -> Result<Value> {
    next.valid()?;
    let _write = db::lock()?;
    ready(db)?;
    let old = db.get::<State>("active")?;
    ensure!(
        old.as_ref().map_or(0, |s| s.generation) == base,
        "concurrent policy change; retry"
    );
    let live = firewall::exists()?;
    if live {
        let s = old.as_ref().context("foreign table, inspect ownership")?;
        ensure!(
            matches!(firewall::status(s)?, "observe" | "enforce"),
            "kernel rules changed; inspect health first"
        )
    }
    let remote = !background && (session().is_some() || peer().is_some());
    let wait = remote || safe;
    if wait {
        ensure!(active_timer(), "start the recovery timer first")
    }
    if let Some((ip, port)) = peer()
        && !background
        && !next.policy.observe
    {
        let v = explain(&next, &db.bans()?, ip, port, false);
        ensure!(
            !matches!(v["new_tcp"].as_str(), Some("block" | "ssh-ban")),
            "policy blocks this SSH client"
        )
    }
    let incremental = old
        .as_ref()
        .is_some_and(|s| update_only(&s.policy, &next.policy))
        && live;
    if live {
        crate::monitor::sample(db)?;
    }
    if old.is_none() {
        ensure!(
            !Path::new(SYSCTL).exists(),
            "unmanaged sysctl file detected"
        );
    }
    next.generation = base + 1;
    let mut pending = Pending {
        next,
        remote,
        previous_live: live,
        boot: boot()?,
        tick: ticks()?,
        deadline: now() + 120,
    };
    db.set("pending", &pending)?;
    let applied = (|| -> Result<()> {
        firewall::apply(&mut pending.next, &db.bans()?, incremental)?;
        if !incremental {
            db.set("counters", &(0i64, 0i64))?;
        }
        pending.tick = ticks()?;
        pending.deadline = now() + 120;
        db.set("pending", &pending)?;
        if !wait {
            commit(db, &pending)?;
        }
        Ok(())
    })();
    if let Err(e) = applied {
        if db.get::<Pending>("pending")?.is_some() {
            undo(db, &pending)?;
        }
        return Err(e);
    }
    Ok(
        json!({"generation":pending.next.generation,"pending":wait,"until":if wait{Some(pending.deadline)}else{None},
 "cached_sources":pending.next.stale,"next":if wait{"Open a NEW SSH connection, run vps-security confirm within 120s / 请新开 SSH 连接并确认"}else{"committed"}}),
    )
}
fn commit(db: &Db, p: &Pending) -> Result<()> {
    ensure!(
        matches!(firewall::status(&p.next)?, "observe" | "enforce"),
        "staged firewall failed verification"
    );
    let before: host::Baseline = db.get("sysctl")?.unwrap_or_default();
    let prior = db.get::<State>("active")?.is_some_and(|s| s.policy.harden);
    let after = if prior != p.next.policy.harden {
        host::transition(&before, p.next.policy.harden)?
    } else {
        before.clone()
    };
    db.set("sysctl", &after)?;
    if let Err(e) = db.save(&p.next) {
        if db.get::<Pending>("pending")?.is_some() && prior != p.next.policy.harden {
            db.set("sysctl", &host::transition(&after, prior)?)?;
        }
        return Err(e);
    }
    if !p.next.stale.is_empty() {
        db.alert("stale", "Some feed snapshots are stale")?;
    }
    Ok(())
}
fn undo(db: &Db, p: &Pending) -> Result<()> {
    if let Some(mut before) = db.get::<State>("active")?
        && p.previous_live
    {
        before.valid()?;
        firewall::apply(&mut before, &db.bans()?, false)?;
        db.set("active", &before)?;
    } else if firewall::exists()? {
        firewall::remove()?;
    }
    db.set("counters", &(0i64, 0i64))?;
    db.del("pending")?;
    Ok(())
}
pub fn finish(db: &Db, action: &str) -> Result<Value> {
    let _write = db::lock()?;
    if let Some(p) = db.get::<Pending>("pending")? {
        let expired = p.boot != boot()?
            || now() >= p.deadline
            || ticks()?.saturating_sub(p.tick)
                >= 120 * unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as u64;
        if expired || action == "cancel" || action == "boot" {
            undo(db, &p)?;
            ensure!(action != "confirm", "expired, rolled back");
            return Ok(json!({"rolled_back":true}));
        }
        if action == "confirm" {
            if p.remote {
                ensure!(
                    session().is_some_and(|start| start > p.tick),
                    "use a fresh SSH transport created AFTER the change"
                );
            }
            if let Err(e) = commit(db, &p) {
                if db.get::<Pending>("pending")?.is_some() {
                    undo(db, &p)?
                }
                return Err(e);
            }
            return Ok(json!({"committed":p.next.generation}));
        }
    } else if action == "boot" {
        if let Some(mut s) = db.get::<State>("active")? {
            s.valid()?;
            if !firewall::exists()? {
                firewall::apply(&mut s, &db.bans()?, false)?;
                db.set("active", &s)?;
                db.set("counters", &(0i64, 0i64))?;
            }
            db.del("dirty")?;
        }
    } else {
        ensure!(action == "tick", "no pending change")
    }
    Ok(Value::Null)
}
pub fn health(db: &Db, repair: bool, automatic: bool) -> Result<Value> {
    let _write = db::lock()?;
    ready(db)?;
    let mut s = match db.state() {
        Ok(s) => s,
        Err(e) if repair && !automatic => {
            let s = db.backup().with_context(|| e.to_string())?;
            ensure!(
                matches!(firewall::status(&s)?, "enforce" | "observe" | "missing"),
                "cannot verify mirror"
            );
            db.set("active", &s)?;
            db.save_guard_policy(&s.policy)?;
            s
        }
        Err(e) => return Err(e),
    };
    let mut status = firewall::status(&s)?;
    let mut issues = vec![];
    if status == "missing" && repair && (!automatic || s.policy.heal) {
        let blocked = automatic
            && (now() - db.get::<i64>("last-repair")?.unwrap_or_default() < 3600
                || host::services()
                    .iter()
                    .any(|n| n == "ufw" || n == "firewalld"));
        if !blocked {
            db.set("last-repair", &now())?;
            firewall::apply(&mut s, &db.bans()?, false)?;
            db.set("active", &s)?;
            db.mirror(&s)?;
            db.set("counters", &(0i64, 0i64))?;
            status = firewall::status(&s)?;
        }
    }
    if !matches!(status, "enforce" | "observe") {
        issues.push(status.to_string())
    }
    if matches!(status, "enforce" | "observe") && !firewall::timed_matches(&db.bans()?)? {
        issues.push("timed set drift".into());
        if repair && !automatic {
            firewall::reconcile(&db.bans()?)?;
            issues.pop();
        }
    }
    if db.get::<bool>("dirty")?.unwrap_or(false) {
        if repair && matches!(status, "enforce" | "observe") {
            firewall::reconcile(&db.bans()?)?;
            db.del("dirty")?
        } else {
            issues.push("timed sets require replay".into())
        }
    }
    let mut sources = vec![];
    for (name, f) in &s.feeds {
        if s.stale.contains(name)
            || now() - f.published > feeds::max_age(name)
            || now() - f.fetched > 172800
        {
            issues.push(format!("{name} stale"));
        }
        sources.push(
            json!({"name":name,"count":f.nets.len(),"fetched":f.fetched,"published":f.published}),
        );
    }
    if Path::new("/run/systemd/system").is_dir() {
        for unit in [
            "recovery.timer",
            "monitor.timer",
            "refresh.timer",
            "journal.service",
        ] {
            if capture(
                "systemctl",
                &["is-active", "--quiet", &format!("vps-security-{unit}")],
            )
            .is_none()
            {
                issues.push(unit.into())
            }
        }
    }
    Ok(
        json!({"firewall":status,"issues":issues,"sources":sources,"generation":s.generation,"ok":issues.is_empty()}),
    )
}
#[test]
fn safe_delta() {
    let a = Policy::default();
    let mut b = a.clone();
    b.block.push(net("192.0.2.1").unwrap());
    assert!(update_only(&a, &b));
    b.guard = true;
    assert!(!update_only(&a, &b));
}
