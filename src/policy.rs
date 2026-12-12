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
    pub archive: bool,
    pub replace_allow: bool,
    pub digest: String,
    pub confirmation: String,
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
pub fn boot() -> Result<String> {
    Ok(fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .into())
}
fn active_watcher() -> bool {
    capture(
        "systemctl",
        &["is-active", "--quiet", "vps-security-recovery.path"],
    )
    .is_some()
}
pub fn ready(db: &Db) -> Result<()> {
    ensure!(!db.has("maintenance")?, "maintenance in progress");
    ensure!(!db.has("pending")?, "change pending: confirm or cancel");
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
// Only permit an immediate remote commit for a monotone, narrowly scoped
// list edit. Entire policy, including the SSH exemption, must otherwise match.
fn needs_probe(old: Option<&State>, p: &Policy) -> bool {
    let Some(prior) = old else { return true };
    let prev = &prior.policy;
    if !update_only(prev, p)
        || prev.sources() != p.sources()
        || prev.heal != p.heal
        || prev.language != p.language
    {
        return true;
    }
    let single = |n: &IpNet| n.network() == n.broadcast();
    let subset = |a: &[IpNet], b: &[IpNet]| a.iter().all(|n| b.binary_search(n).is_ok());
    !(subset(&prev.allow, &p.allow)
        && subset(&p.block, &prev.block)
        && p.allow
            .iter()
            .all(|n| single(n) || prev.allow.binary_search(n).is_ok())
        && prev
            .block
            .iter()
            .all(|n| single(n) || p.block.binary_search(n).is_ok()))
}
pub fn preview(old: Option<&State>, new: &Policy) -> Result<Value> {
    new.validate()?;
    let a = serde_json::to_value(old.map(|s| &s.policy))?;
    let b = serde_json::to_value(new)?;
    let mut changed = serde_json::Map::new();
    for (k, v) in b.as_object().context("policy")? {
        if &a[k] != v {
            if let Some(prev) = old
                && matches!(k.as_str(), "allow" | "block")
            {
                let (x, y) = if k == "allow" {
                    (&prev.policy.allow, &new.allow)
                } else {
                    (&prev.policy.block, &new.block)
                };
                let diff = |from: &[IpNet], to: &[IpNet]| {
                    from.iter()
                        .filter(|n| to.binary_search(n).is_err())
                        .copied()
                        .collect::<Vec<_>>()
                };
                changed.insert(k.clone(), json!({"added":diff(y,x),"removed":diff(x,y)}));
                continue;
            }
            changed.insert(k.clone(), json!({"before":a[k],"after":v}));
        }
    }
    Ok(
        json!({"base_generation":old.map_or(0,|s|s.generation),"policy_digest":new.digest(old.map_or(0,|s|s.generation))?,"changes":changed,"sources":new.sources(),"remote_confirmation":(peer().is_some()||session().is_some()) && needs_probe(old,new),"apply":false}),
    )
}
pub fn stage(db: &Db, mut next: State, base: u64, background: bool, safe: bool) -> Result<Value> {
    next.valid()?;
    let _write = db::lock()?;
    ready(db)?;
    let old = db.get::<State>("active")?;
    ensure!(
        old.is_some() || (!db.has("head")? && base == 0),
        "inconsistent active state, run health --repair"
    );
    ensure!(db.generation()? == base, "stale base generation");
    ensure!(
        old.as_ref().map_or(0, |s| s.generation) == base,
        "concurrent policy change; retry"
    );
    if let Some(prior) = &old {
        ensure!(
            db.index_matches(prior)?,
            "active index broken, run health --repair"
        );
        if prior.policy == next.policy && prior.stale == next.stale && prior.feeds == next.feeds {
            ensure!(
                matches!(firewall::status(prior)?, "enforce" | "observe"),
                "drift, check health"
            );
            return Ok(json!({"unchanged":true,"generation":base,"pending":false}));
        }
    }
    let live = firewall::exists()?;
    let point = old
        .as_ref()
        .filter(|_| live)
        .and_then(|s| firewall::point(s, &next));
    if live {
        let s = old.as_ref().context("foreign table, inspect ownership")?;
        ensure!(
            matches!(
                if point.is_some() {
                    firewall::structure(&db.head()?)?
                } else {
                    firewall::status(s)?
                },
                "observe" | "enforce"
            ),
            "kernel rules changed; inspect health first"
        )
    }
    let remote = session().is_some() || peer().is_some();
    let wait = safe
        || (remote
            && (!live
                || !next.stale.is_empty()
                || old.as_ref().is_none_or(|p| p.feeds != next.feeds)
                || needs_probe(old.as_ref(), &next.policy)));
    if wait {
        ensure!(active_watcher(), "start the recovery watcher first")
    }
    if let Some((ip, port)) = peer()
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
        digest: next.policy.digest(base)?,
        confirmation: fs::read_to_string("/proc/sys/kernel/random/uuid")?
            .chars()
            .filter(char::is_ascii_hexdigit)
            .take(12)
            .collect(),
        archive: !background,
        replace_allow: old
            .as_ref()
            .is_none_or(|s| s.policy.allow != next.policy.allow),
        next,
        remote,
        previous_live: live,
        boot: boot()?,
        tick: ticks()?,
        deadline: now() + 120,
    };
    atomic(&format!("{ROOT}/recover"), b"pending", 0o600)?;
    db.set("pending", &pending)?;
    let applied = (|| -> Result<()> {
        if let Some((name, ip, add)) = point {
            netlink::static_point(name, ip, add)?;
            pending.next.kernel = old.as_ref().context("base")?.kernel.clone();
        } else if incremental {
            firewall::patch(old.as_ref().context("missing base")?, &mut pending.next)?;
        } else {
            firewall::apply(&mut pending.next, &db.bans()?)?;
        }
        if !incremental {
            db.set("counters", &(0i64, 0i64))?;
        }
        pending.tick = ticks()?;
        pending.deadline = now() + 120;
        if wait {
            db.set("pending", &pending)?;
        } else {
            commit(db, &pending, point.is_some())?;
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
        json!({"confirmation_code":if wait{Some(&pending.confirmation)}else{None},"policy_digest":pending.digest,"generation":pending.next.generation,"pending":wait,"until":if wait{Some(pending.deadline)}else{None},
 "cached_sources":pending.next.stale,"next":if wait{"Open a NEW SSH connection, run vps-security confirm <confirmation_code> within 120s / 请新开 SSH 连接并确认"}else{"committed"}}),
    )
}
fn commit(db: &Db, p: &Pending, acknowledged: bool) -> Result<()> {
    ensure!(
        matches!(
            if acknowledged {
                firewall::structure(&db::Head::from_state(&p.next))?
            } else {
                firewall::status(&p.next)?
            },
            "observe" | "enforce"
        ),
        "staged firewall failed verification"
    );
    if !acknowledged {
        ensure!(
            p.next.policy.digest(p.next.generation - 1)? == p.digest,
            "policy digest mismatch"
        );
    }
    let before: host::Baseline = db.get("sysctl")?.unwrap_or_default();
    let prior = db.has("active")? && db.head()?.policy.harden;
    if prior != p.next.policy.harden {
        let next = host::plan(&before, p.next.policy.harden)?;
        db.set("sysctl-intent", &(&before, &next))?;
        host::transition(&before, &next)?;
    }
    // Nothing after save may turn an acknowledged commit into an ambiguous failure.
    db.save(&p.next, p.archive, p.replace_allow)?;
    let _ = fs::remove_file(format!("{ROOT}/recover"));
    if !p.next.stale.is_empty() {
        let _ = db.alert("stale", "Some feed snapshots are stale");
    }
    Ok(())
}
fn undo(db: &Db, p: &Pending) -> Result<()> {
    if let Some((before, next)) = db.get::<(host::Baseline, host::Baseline)>("sysctl-intent")? {
        host::transition(&next, &before).context("manual recovery needed: sysctl rollback")?;
    }
    if let Some(mut before) = db.get::<State>("active")?
        && p.previous_live
    {
        before.valid()?;
        firewall::apply(&mut before, &db.bans()?)?;
        ensure!(
            matches!(firewall::status(&before)?, "enforce" | "observe")
                && firewall::timed_matches(&db.bans()?)?,
            "rollback failed kernel verification"
        );
        if db.head()?.kernel != before.kernel {
            db.republish(&before)?;
        }
    } else if firewall::exists()? {
        firewall::remove()?;
    }
    db.set("counters", &(0i64, 0i64))?;
    db.tx(|| {
        db.del("sysctl-intent")?;
        db.del("pending")?;
        db.set("receipt", &(p.next.generation, "rolled_back", now()))
    })?;
    let _ = fs::remove_file(format!("{ROOT}/recover"));
    Ok(())
}
pub fn finish(db: &Db, action: &str, code: Option<&str>) -> Result<Value> {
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
            ensure!(
                code == Some(p.confirmation.as_str()) && p.confirmation.len() == 12,
                "confirmation code mismatch"
            );
            if p.remote {
                ensure!(
                    session().is_some_and(|start| start > p.tick),
                    "use a fresh SSH transport created AFTER the change"
                );
            }
            if let Err(e) = commit(db, &p, false) {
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
                firewall::apply(&mut s, &db.bans()?)?;
                if !db.index_matches(&s)? || db.head()?.kernel != s.kernel {
                    db.republish(&s)?;
                }
                db.set("counters", &(0i64, 0i64))?;
            }
            ensure!(
                matches!(firewall::status(&s)?, "observe" | "enforce"),
                "boot rules conflict"
            );
            if !firewall::timed_matches(&db.bans()?)? {
                firewall::reconcile(&db.bans()?)?;
            }
            ensure!(
                firewall::timed_matches(&db.bans()?)?,
                "expiry verification failed"
            );
            db.del("dirty")?;
        }
    } else {
        ensure!(action == "tick", "no pending change")
    }
    Ok(Value::Null)
}
pub fn health(db: &Db, repair: bool, automatic: bool) -> Result<Value> {
    let assessed = inspect(db, repair, automatic);
    if !db.has("pending")?
        && let Ok(h) = db.head()
    {
        let (g, ok, issues) = match &assessed {
            Ok(doc) => (
                doc["generation"].clone(),
                doc["ok"].clone(),
                doc["issues"].clone(),
            ),
            Err(_) => (
                json!(h.generation),
                json!(false),
                json!(["inspection failed"]),
            ),
        };
        db.set(
            "last-check",
            &json!({"at":now(),"boot_id":boot()?,"generation":g,"ok":ok,"issues":issues}),
        )?;
    }
    assessed
}
fn inspect(db: &Db, repair: bool, automatic: bool) -> Result<Value> {
    // Deep inspections run without the mutation lock. Recheck the revision under
    // lock only if a write is needed. A racing writer invalidates this observation.
    ready(db)?;
    let mut s = match db.state() {
        Ok(s) => s,
        Err(err) if repair && !automatic => {
            let _lock = db::lock()?;
            ready(db)?;
            ensure!(db.state().is_err(), "concurrent recovery");
            let s = db.backup().with_context(|| err.to_string())?;
            ensure!(
                matches!(firewall::status(&s)?, "enforce" | "observe" | "missing"),
                "mirror not applicable"
            );
            db.republish(&s)?;
            s
        }
        Err(e) => return Err(e),
    };
    let g = s.generation;
    let dynamic = db.get::<u64>("dynamic")?;
    let mut status = firewall::status(&s)?;
    let mut issues = vec![];
    let index = db.index_matches(&s).unwrap_or(false);
    let mirror = db
        .mirror_data()
        .is_ok_and(|data| serde_json::to_vec(&s).is_ok_and(|v| v == data));
    if !index || !mirror {
        if repair && matches!(status, "enforce" | "observe" | "missing") {
            let _l = db::lock()?;
            ready(db)?;
            ensure!(db.state()?.generation == g, "concurrent switch");
            db.republish(&s)?;
            ensure!(
                db.index_matches(&s)? && db.mirror_data()? == serde_json::to_vec(&s)?,
                "index recovery failed"
            );
        } else {
            if !index {
                issues.push("SSH index invalid".to_owned())
            }
            if !mirror {
                issues.push("snapshot unavailable".to_owned())
            }
        }
    }
    if status == "missing" && repair && (!automatic || s.policy.heal) {
        let blocked = automatic
            && (now() - db.get::<i64>("last-repair")?.unwrap_or_default() < 3600
                || host::services()
                    .iter()
                    .any(|n| n == "ufw" || n == "firewalld"));
        if !blocked {
            let _l = db::lock()?;
            ready(db)?;
            ensure!(
                db.generation()? == g && !firewall::exists()?,
                "concurrent repair"
            );
            firewall::apply(&mut s, &db.bans()?)?;
            db.republish(&s)?;
            db.set("counters", &(0i64, 0i64))?;
            db.set("last-repair", &now())?;
            status = firewall::status(&s)?;
        }
    }
    if !matches!(status, "enforce" | "observe") {
        issues.push(status.to_owned())
    } else if db.has("dirty")?
        || !firewall::timed_matches(&db.bans()?)?
        || db.get::<u64>("dynamic")? != dynamic
    {
        // Retry just the timed sets if a point update raced the snapshot.
        let _l = db::lock()?;
        ready(db)?;
        ensure!(db.generation()? == g, "concurrent switch");
        if repair {
            if !firewall::timed_matches(&db.bans()?)? {
                firewall::reconcile(&db.bans()?)?;
            }
            ensure!(
                firewall::timed_matches(&db.bans()?)?,
                "expiry verification failed"
            );
            db.del("dirty")?;
        } else if db.has("dirty")? || !firewall::timed_matches(&db.bans()?)? {
            issues.push("timed set drift or recovery pending".to_owned());
        }
    }
    if s.policy.harden
        && (!db
            .get::<host::Baseline>("sysctl")?
            .is_some_and(|target| host::matches(&target))
            || !host::hardened())
    {
        issues.push("kernel baseline drift".to_owned())
    }
    if db.has("pending")? || db.generation().ok() != Some(g) {
        issues.push("concurrent change; retry check".to_owned())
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
            "recovery.path",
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

#[test]
fn remote_probe_preserves_access() {
    let mut old = State::default();
    let mut new = old.policy.clone();
    new.allow.push(net("192.0.2.2").unwrap());
    assert!(!needs_probe(Some(&old), &new));
    new.allow[0] = net("192.0.2.0/24").unwrap();
    assert!(needs_probe(Some(&old), &new));
    new = old.policy.clone();
    new.block.push(net("192.0.2.3").unwrap());
    assert!(needs_probe(Some(&old), &new));
    old.policy = new;
    assert!(!needs_probe(Some(&old), &Policy::default()));
    old.policy.observe = true;
    assert!(needs_probe(Some(&old), &Policy::default()));
}
