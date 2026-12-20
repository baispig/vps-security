use crate::*;
use serde::{Deserialize, Serialize};
#[derive(Clone, Serialize, Deserialize)]
pub struct Pending {
    pub next: State,
    pub feed_delta: Value,
    pub ssh_auth: Option<ssh_auth::Plan>,
    pub ssh_move: Option<ssh_port::Move>,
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
// Persist the small deadline record in the very same transaction as the
// candidate. Idle ticks never take the writer lock or parse the address lists.
#[derive(Serialize, Deserialize)]
struct Timer {
    boot: String,
    deadline: i64,
    tick: u64,
}
impl Timer {
    fn for_change(p: &Pending) -> Self {
        Self {
            boot: p.boot.clone(),
            deadline: p.deadline,
            tick: p.tick,
        }
    }
    fn expired(&self) -> Result<bool> {
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        ensure!(hz > 0, "clock ticks unavailable");
        Ok(self.boot != boot()?
            || now() >= self.deadline
            || ticks()?.saturating_sub(self.tick) >= 120 * hz as u64)
    }
}
fn record(db: &Db, p: &Pending) -> Result<()> {
    db.tx(|| {
        defense::stage(db, p)?;
        let compact = Summary {
            deadline: p.deadline,
            confirmation: p.confirmation.clone(),
            ssh_move: p.ssh_move.clone(),
            next: State {
                generation: p.next.generation,
                kernel: p.next.kernel.clone(),
                policy: p.next.policy.without_lists(),
                stale: p.next.stale.clone(),
                feeds: p
                    .next
                    .feeds
                    .iter()
                    .map(|(k, f)| {
                        (
                            k.clone(),
                            Feed {
                                published: f.published,
                                fetched: f.fetched,
                                nets: vec![],
                                credit: String::new(),
                            },
                        )
                    })
                    .collect(),
                ..State::default()
            },
        };
        db.set("pending-summary", &compact)?;
        db.set("pending", p)?;
        db.set("pending-clock", &Timer::for_change(p))
    })
}
#[derive(Serialize, Deserialize)]
pub struct Summary {
    pub next: State,
    pub deadline: i64,
    pub confirmation: String,
    pub ssh_move: Option<ssh_port::Move>,
}
pub fn pending_summary(db: &Db) -> Result<Option<Summary>> {
    let summary = db.get("pending-summary")?;
    ensure!(
        summary.is_some() == db.has("pending")?,
        "pending state mismatch; retry"
    );
    Ok(summary)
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
        &["is-active", "--quiet", "vps-security-v6-recovery.path"],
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
// Both lists are normalized before preview. Advance the second cursor only
// forwards instead of performing a binary search for every matching host.
fn difference(from: &[IpNet], to: &[IpNet]) -> Vec<IpNet> {
    let mut out = Vec::new();
    let mut i = 0;
    for entry in from {
        while i < to.len() && to[i] < *entry {
            i += 1;
        }
        if to.get(i) != Some(entry) {
            out.push(*entry);
        }
    }
    out
}

pub fn preview(old: Option<&State>, candidate: &State) -> Result<Value> {
    let new = &candidate.policy;
    new.validate()?;
    let mut changed = serde_json::Map::new();
    let (a, b) = if let Some(prev) = old {
        for (key, before, after) in [
            ("allow", &prev.policy.allow, &new.allow),
            ("block", &prev.policy.block, &new.block),
        ] {
            if before != after {
                changed.insert(
                    key.into(),
                    json!({"added":difference(after,before),"removed":difference(before,after)}),
                );
            }
        }
        (
            serde_json::to_value(prev.policy.without_lists())?,
            serde_json::to_value(new.without_lists())?,
        )
    } else {
        (Value::Null, serde_json::to_value(new)?)
    };
    for (k, v) in b.as_object().context("policy")? {
        if k == "services" {
            let previous = old.map(|s| s.policy.services.as_slice()).unwrap_or(&[]);
            let entries = previous
                .iter()
                .chain(&new.services)
                .map(|r| r.entry)
                .collect::<std::collections::BTreeSet<_>>();
            for key in entries {
                let before = previous.iter().find(|r| r.entry == key);
                let after = new.services.iter().find(|r| r.entry == key);
                if before != after {
                    let covered = key.covered(new);
                    let enabled = new
                        .sources()
                        .into_iter()
                        .filter(|k| covered && !after.is_some_and(|r| r.skip.contains(k)))
                        .collect::<Vec<_>>();
                    changed.insert(key.to_string(),json!({"before":before,"after":after,"sources":enabled,"covered":covered,"observe":new.observe||after.is_some_and(|r|r.observe)}));
                }
            }
            continue;
        }
        if &a[k] != v {
            changed.insert(k.clone(), json!({"before":a[k],"after":v}));
        }
    }
    Ok(
        json!({"base_generation":old.map_or(0,|s|s.generation),"policy_digest":candidate.digest(old.map_or(0,|s|s.generation))?,"changes":changed,"sources":new.sources(),"remote_confirmation":(peer().is_some()||session().is_some()) && (needs_probe(old,new)||old.is_none_or(|s|s.feeds!=candidate.feeds)||!candidate.stale.is_empty()),"apply":false}),
    )
}
pub fn stage(db: &Db, next: State, base: u64, background: bool, safe: bool) -> Result<Value> {
    stage_inner(db, next, base, background, safe, None, None)
}

// Exact host edits do not need to deserialize, clone or publish the full
// policy. Any remote change requiring confirmation takes the complete path.
pub fn point_edit(
    db: &Db,
    kind: &str,
    op: &str,
    n: IpNet,
    preview: bool,
    safe: bool,
    digest: Option<&str>,
) -> Result<Option<Value>> {
    let add = match op {
        "add" => true,
        "del" => false,
        _ => return Ok(None),
    };
    if !matches!(kind, "allow" | "block") || n != IpNet::from(n.addr()) || safe {
        return Ok(None);
    }
    let remote = session().is_some() || peer().is_some();
    if remote && ((kind == "block") == add) {
        return Ok(None);
    }
    let _write = db::lock()?;
    ready(db)?;
    let ip = n.addr();
    let mut next = db.for_ip(ip)?;
    if remote && !next.stale.is_empty() {
        return Ok(None);
    }
    let base = next.generation;
    let list = if kind == "allow" {
        &mut next.policy.allow
    } else {
        &mut next.policy.block
    };
    let previous = list.binary_search(&n);
    ensure!(add || previous.is_ok(), "有条目不在名单中，整批未改动");
    let changed = previous.is_ok() != add;
    if !db.point_budget(changed && add)? {
        return Ok(None);
    }
    // A preview binds this operation and the immutable policy generation.
    let sum = hash(&serde_json::to_vec(&("v6-point", base, kind, op, n))?);
    if changed {
        if add {
            list.push(n);
        } else {
            list.remove(previous.expect("checked membership"));
        }
    }
    let management = if let Some((client, port)) = peer() {
        let entry = ingress::Entry {
            forward: false,
            udp: false,
            port,
        };
        let managed = if ip == client {
            &next
        } else {
            &db.for_ip(client)?
        };
        let verdict = ingress::explain(managed, &db.bans()?, client, entry);
        ensure!(
            preview || verdict["policy_action"] != "block",
            "policy blocks this SSH client"
        );
        json!({"entry":entry,"action":verdict["policy_action"],"reason":verdict["reason"]})
    } else {
        Value::Null
    };
    if preview {
        let mut changes = json!({});
        if changed {
            changes[kind] =
                json!({"added":if add{vec![n]}else{vec![]},"removed":if add{vec![]}else{vec![n]}});
        }
        return Ok(Some(
            json!({"base_generation":base,"policy_digest":sum,"changes":changes,"sources":next.policy.sources(),"remote_confirmation":false,"management":management,"apply":false}),
        ));
    }
    ensure!(
        digest.is_none_or(|d| d == sum),
        "策略或名单快照已变化，请重新预览"
    );
    let head = db.head()?;
    ensure!(
        matches!(firewall::structure(&head)?, "observe" | "enforce"),
        "kernel rules changed; inspect health first"
    );
    let set = firewall::point_set(&next, kind, ip);
    ensure!(
        netlink::contains(&set, ip)? == previous.is_ok(),
        "static drift; inspect health first"
    );
    if !changed {
        return Ok(Some(
            json!({"unchanged":true,"generation":base,"pending":false}),
        ));
    }
    next.generation = base + 1;
    // The rollback record is intentionally expired. A process killed between
    // kernel ACK and SQLite commit must undo, never confirm a partial policy.
    let p = Pending {
        next,
        feed_delta: Value::Null,
        ssh_auth: None,
        ssh_move: None,
        deadline: now(),
        tick: ticks()?,
        remote,
        boot: boot()?,
        previous_live: true,
        archive: true,
        replace_allow: kind == "allow",
        digest: sum.clone(),
        confirmation: String::new(),
    };
    atomic(&format!("{ROOT}/recover"), b"pending", 0o600)?;
    record(db, &p)?;
    let applied = (|| -> Result<()> {
        netlink::static_point(&p.next, kind, ip, add)?;
        ensure!(
            netlink::contains(&set, ip)? == add,
            "kernel point verification failed"
        );
        db.commit_point(kind, ip, add)
    })();
    if let Err(err) = applied {
        if db.has("pending")? {
            undo(db, &p)?;
        }
        return Err(err);
    }
    let _ = fs::remove_file(format!("{ROOT}/recover"));
    Ok(Some(
        json!({"policy_digest":sum,"generation":base+1,"pending":false,"cached_sources":p.next.stale,"next":"committed"}),
    ))
}
pub fn stage_ssh(db: &Db, next: State, base: u64, plan: ssh_port::Move) -> Result<Value> {
    stage_inner(db, next, base, false, true, Some(plan), None)
}
pub fn stage_auth(db: &Db, old: State, plan: ssh_auth::Plan) -> Result<Value> {
    let base = old.generation;
    stage_inner(db, old, base, false, true, None, Some(plan))
}
fn stage_inner(
    db: &Db,
    mut next: State,
    base: u64,
    background: bool,
    safe: bool,
    ssh_move: Option<ssh_port::Move>,
    ssh_auth: Option<ssh_auth::Plan>,
) -> Result<Value> {
    next.valid()?;
    let _write = db::lock()?;
    ready(db)?;
    let old = db.active()?;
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
        if ssh_auth.is_none()
            && prior.policy == next.policy
            && prior.stale == next.stale
            && prior.feeds == next.feeds
        {
            ensure!(
                matches!(firewall::status(prior)?, "enforce" | "observe"),
                "drift, check health"
            );
            return Ok(json!({"unchanged":true,"generation":base,"pending":false}));
        }
    }
    let live = firewall::exists()?;
    ensure!(
        (ssh_auth.is_none() && ssh_move.is_none()) || live,
        "check health before moving SSH"
    );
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
    // Updated timestamps, credit notices and freshness do not change what
    // packets match. Keep counters, rate buckets and installed sets intact.
    if live
        && background
        && let Some(prior) = &old
        && prior.policy == next.policy
        && prior.feeds.len() == next.feeds.len()
        && prior
            .feeds
            .iter()
            .all(|(k, f)| next.feeds.get(k).is_some_and(|v| v.nets == f.nets))
    {
        next.generation = base + 1;
        next.kernel.clone_from(&prior.kernel);
        next.partitions.clone_from(&prior.partitions);
        db.save(&next, false, false)?;
        return Ok(
            json!({"unchanged":true,"metadata_only":true,"generation":next.generation,"pending":false,"cached_sources":next.stale}),
        );
    }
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
        let v = ingress::explain(
            &next,
            &db.bans()?,
            ip,
            ingress::Entry {
                port: ssh_move.as_ref().map_or(port, |m| m.to),
                forward: false,
                udp: false,
            },
        );
        ensure!(
            v["policy_action"] != "block",
            "policy blocks this SSH client"
        )
    }
    let incremental = old.as_ref().is_some_and(|s| {
        update_only(&s.policy, &next.policy)
            && (point.is_some()
                || ssh_auth.is_some()
                || (s.policy.block == next.policy.block && s.policy.allow == next.policy.allow)
                || (s.partitions.is_empty()
                    && next.policy.block.len() + next.policy.allow.len() <= firewall::PART / 2))
    }) && live;
    if live {
        crate::monitor::sample(db)?;
    }
    if old.is_none() {
        ensure!(
            !netlink::competing_instance()?,
            "另一个 VPS Security 实例正在管理防火墙，请先确认保护范围以免重叠接管"
        );
        ensure!(
            !Path::new(SYSCTL).exists(),
            "unmanaged sysctl file detected"
        );
    }
    next.generation = base + 1;
    let mut pending = Pending {
        feed_delta: intel::deltas(old.as_ref(), &next),
        ssh_move,
        ssh_auth,
        digest: next.digest(base)?,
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
    record(db, &pending)?;
    let applied = (|| -> Result<()> {
        if let Some(plan) = &pending.ssh_auth {
            plan.stage()?
        } else if let Some((name, ip, add)) = point {
            pending.next.partitions = old.as_ref().context("base")?.partitions.clone();
            netlink::static_point(&pending.next, name, ip, add)?;
            pending.next.kernel = old.as_ref().context("base")?.kernel.clone();
        } else if incremental {
            pending.next.partitions = old.as_ref().context("missing base")?.partitions.clone();
            firewall::patch(old.as_ref().context("missing base")?, &mut pending.next)?;
        } else {
            firewall::apply_ports(
                &mut pending.next,
                &db.bans()?,
                pending.ssh_move.as_ref().map(|m| m.from),
            )?;
            if let Some(plan) = &pending.ssh_move {
                plan.stage()?;
            }
        }
        if !incremental {
            db.set("counters", &(0i64, 0i64))?;
        }
        pending.tick = ticks()?;
        pending.deadline = now() + 120;
        if wait {
            record(db, &pending)?;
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
        json!({"ssh_auth":pending.ssh_auth.as_ref().map(|a|a.changes()),"ssh_move":pending.ssh_move,"confirmation_code":if wait{Some(&pending.confirmation)}else{None},"policy_digest":pending.digest,"generation":pending.next.generation,"pending":wait,"until":if wait{Some(pending.deadline)}else{None},
 "cached_sources":pending.next.stale,"next":if wait{"Open a NEW SSH connection, run vps-security confirm <confirmation_code> within 120s / 请新开 SSH 连接并确认"}else{"committed"}}),
    )
}
fn commit(db: &Db, p: &Pending, acknowledged: bool) -> Result<()> {
    let checked = if acknowledged {
        firewall::structure(&db::Head::from_state(&p.next))?
    } else {
        firewall::status(&p.next)?
    };
    ensure!(
        matches!(checked, "observe" | "enforce"),
        "staged firewall failed verification: {checked}"
    );
    if !acknowledged {
        ensure!(
            p.next.digest(p.next.generation - 1)? == p.digest,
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
    if let Some(plan) = &p.ssh_auth
        && plan.changes_auth()
    {
        db.set("auth-intent", &plan.before)?;
    }
    db.set("delta-intent", &p.feed_delta)?;
    db.save(&p.next, p.archive, p.replace_allow)?;
    let _ = fs::remove_file(format!("{ROOT}/recover"));
    if !p.next.stale.is_empty() {
        let _ = db.alert("stale", "Some feed snapshots are stale");
    }
    Ok(())
}
fn undo(db: &Db, p: &Pending) -> Result<()> {
    db.del("delta-intent")?;
    if let Some(plan) = &p.ssh_auth {
        plan.undo(p.boot != boot()?)?;
        db.del("auth-intent")?;
    }
    if let Some(plan) = &p.ssh_move {
        plan.undo(p.boot != boot()?)
            .context("SSH port rollback incomplete")?;
    }
    if let Some((before, next)) = db.get::<(host::Baseline, host::Baseline)>("sysctl-intent")? {
        host::transition(&next, &before).context("manual recovery needed: sysctl rollback")?;
    }
    if let Some(mut before) = db.active()?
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
        db.del("pending-clock")?;
        defense::cancel(db)?;
        db.del("pending-summary")?;
        db.del("pending")?;
        incidents::emit(
            db,
            2,
            "rollback",
            &p.next.generation.to_string(),
            "变更已撤销，恢复上次确认状态",
        )?;
        db.set("receipt", &(p.next.generation, "rolled_back", now()))
    })?;
    let _ = fs::remove_file(format!("{ROOT}/recover"));
    Ok(())
}
pub fn finish(db: &Db, action: &str, code: Option<&str>) -> Result<Value> {
    if action == "tick"
        && let Ok(Some(timer)) = db.get::<Timer>("pending-clock")
        && !timer.expired()?
    {
        return Ok(Value::Null);
    }
    let _write = db::lock()?;
    if let Some(mut p) = db.get::<Pending>("pending")? {
        // A menu can remain on the review page while another session
        // finishes this candidate. Never undo its successor by accident.
        if action == "cancel"
            && let Some(expected) = code
        {
            ensure!(
                p.confirmation == expected,
                "pending change has changed; review again"
            );
        }
        let expired = Timer::for_change(&p).expired()?;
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
                if p.ssh_move.is_none() {
                    ssh_port::login_on(p.next.policy.ssh_port)?;
                }
            }
            if let Some(plan) = &p.ssh_move {
                plan.check_login()?;
            }
            if let Some(plan) = &p.ssh_auth {
                plan.confirm()?;
            }
            let result = (|| -> Result<()> {
                if let Some(plan) = &mut p.ssh_auth {
                    if plan.needs_key_only() {
                        plan.require_keys()?;
                        p.confirmation = fs::read_to_string("/proc/sys/kernel/random/uuid")?
                            .chars()
                            .filter(char::is_ascii_hexdigit)
                            .take(12)
                            .collect();
                        p.tick = ticks()?;
                        p.deadline = now() + 120;
                        record(db, &p)?;
                        return Ok(());
                    }
                    plan.finalize()?;
                }
                if let Some(plan) = &p.ssh_move {
                    ensure!(
                        matches!(firewall::status(&p.next)?, "observe" | "enforce"),
                        "staged firewall changed"
                    );
                    plan.commit()?;
                    firewall::apply(&mut p.next, &db.bans()?)?;
                    db.set("counters", &(0i64, 0i64))?;
                }
                commit(db, &p, false)
            })();
            if let Err(e) = result {
                if db.get::<Pending>("pending")?.is_some() {
                    undo(db, &p)?
                }
                return Err(e);
            }
            if db.has("pending")? {
                return Ok(
                    json!({"generation":p.next.generation,"pending":true,"confirmation_code":p.confirmation,"until":p.deadline,"key_only_trial":true}),
                );
            }
            return Ok(json!({"committed":p.next.generation}));
        }
    } else if action == "boot" {
        if let Some(mut s) = db.active()? {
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
            guard::ack(db)?;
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
            db.preserve_backup_base()?;
            db.republish(&s)?;
            s
        }
        Err(e) => return Err(e),
    };
    let g = s.generation;
    let dynamic = db.get::<u64>("dynamic")?;
    let mut status = firewall::status(&s)?;
    let mut issues = vec![];
    let failures = feeds::retries(db)?;
    if !failures.is_empty() {
        issues.push("来源更新有异常，请查看下次重试时间".to_owned())
    }
    let index = db.index_matches(&s).unwrap_or(false);
    let mirror = db.mirror_matches(&s).unwrap_or(false);
    if !index || !mirror {
        if repair && matches!(status, "enforce" | "observe" | "missing") {
            let _l = db::lock()?;
            ready(db)?;
            ensure!(db.state()?.generation == g, "concurrent switch");
            db.republish(&s)?;
            ensure!(
                db.index_matches(&s)? && db.mirror_matches(&s)?,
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
        // A dynamic update can race the unlocked scan. Hold the writer
        // lock only for this bounded recheck of the much smaller timed sets.
        let _l = db::lock()?;
        ready(db)?;
        ensure!(db.generation()? == g, "concurrent switch");
        let bans = db.bans()?;
        let matches = firewall::stable_timed(&bans)?;
        if repair {
            if !matches {
                firewall::reconcile(&bans)?;
                ensure!(firewall::stable_timed(&bans)?, "expiry verification failed");
            }
            guard::ack(db)?;
        } else if db.has("dirty")? || !matches {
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
                &["is-active", "--quiet", &format!("vps-security-v6-{unit}")],
            )
            .is_none()
            {
                issues.push(unit.into())
            }
        }
    }
    Ok(
        json!({"firewall":status,"issues":issues,"source_errors":failures,"sources":sources,"generation":s.generation,"ok":issues.is_empty()}),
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

#[test]
fn preview_keeps_full_digest_and_only_emits_differences() -> Result<()> {
    let mut s = State::default();
    s.policy.allow.push(net("192.0.2.1")?);
    s.policy.block = vec![net("192.0.2.88")?, net("2001:db8:1::/48")?];
    s.policy.normalize();
    let mut p = s.policy.clone();
    let state = |p: &Policy| State {
        policy: p.clone(),
        ..State::default()
    };
    assert_eq!(preview(Some(&s), &state(&p))?["changes"], json!({}));
    assert_eq!(
        preview(None, &state(&p))?["changes"]["block"]["after"],
        json!(p.block)
    );
    p.language = "en".into();
    p.allow.clear();
    p.block.remove(0);
    p.block.extend([net("192.0.2.7")?, net("2001:db8:2::/48")?]);
    p.normalize();
    let got = preview(Some(&s), &state(&p))?;
    assert_eq!(got["policy_digest"], state(&p).digest(s.generation)?);
    assert_eq!(
        got["changes"],
        json!({
            "allow":{"added":[],"removed":["192.0.2.1/32"]},
            "block":{"added":["192.0.2.7/32","2001:db8:2::/48"],"removed":["192.0.2.88/32"]},
            "language":{"before":"zh","after":"en"}
        })
    );
    Ok(())
}
