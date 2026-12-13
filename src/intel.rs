use crate::*;
use std::collections::BTreeSet;
pub fn deltas(old: Option<&State>, next: &State) -> Value {
    let mut out = json!({});
    for (key, new) in &next.feeds {
        let prior = old.and_then(|s| s.feeds.get(key));
        if prior == Some(new) {
            continue;
        }
        let a = prior
            .into_iter()
            .flat_map(|x| &x.nets)
            .collect::<BTreeSet<_>>();
        let b = new.nets.iter().collect::<BTreeSet<_>>();
        out[key] = json!({"added":b.difference(&a).count(),"removed":a.difference(&b).count(),"at":new.fetched});
    }
    out
}
fn select(p: &mut Policy, name: &str, mode: &str) -> Result<()> {
    ensure!(
        matches!(mode, "off" | "observe" | "block"),
        "off / observe / block"
    );
    let enabled = mode != "off";
    match name {
        "DROP4" | "DROP6" => {
            if !p.drop_feed && enabled {
                p.drop_feed = true;
                p.disabled_drop = vec!["DROP4".into(), "DROP6".into()];
            }
            p.disabled_drop.retain(|k| k != name);
            if !enabled {
                p.disabled_drop.push(name.into())
            }
        }
        "DShield" => p.dshield = enabled,
        _ => {
            let n: u32 = name
                .strip_prefix("AS")
                .context("需要 AS 号码、DROP4、DROP6 或 DShield")?
                .parse()?;
            ensure!(n != 0 && name == format!("AS{n}"), "invalid ASN");
            p.asns.retain(|v| *v != n);
            if enabled {
                p.asns.push(n)
            }
        }
    }
    p.watch_sources.retain(|k| k != name);
    if mode == "observe" {
        p.watch_sources.push(name.into())
    }
    if !enabled {
        for rule in &mut p.services {
            rule.skip.retain(|k| k != name);
        }
    }
    Ok(())
}
pub fn run(
    db: &Db,
    name: Option<String>,
    mode: Option<String>,
    commit: bool,
    digest: Option<String>,
    accept: bool,
) -> Result<Value> {
    let old = db.state()?;
    let mut p = old.policy.clone();
    if let Some(mode) = mode {
        select(&mut p, &name.context("source required")?, &mode)?;
        return policy_change(db, Some(old), p, commit, false, accept, digest);
    }
    let counters = netlink::packet_counts().ok();
    let active = p.sources();
    let retry = feeds::retries(db)?;
    let delta = db.get::<Value>("feed-deltas")?.unwrap_or_default();
    let mut names = active.iter().cloned().collect::<BTreeSet<_>>();
    names.extend(["AS31898", "DROP4", "DROP6", "DShield"].map(str::to_owned));
    if let Some(one) = name {
        names = BTreeSet::from([one]);
    }
    let mut rows = vec![];
    for key in names {
        let mut test = p.clone();
        select(&mut test, &key, "off")?;
        let feed = old.feeds.get(&key);
        let i = active.iter().position(|s| s == &key);
        let hits = i.and_then(|i| counters.as_ref()?.get(&format!("feed_hits_{i}")));
        let mode = if i.is_none() {
            "off"
        } else if p.watch_sources.contains(&key) {
            "observe"
        } else {
            "block"
        };
        let credit = if key.starts_with("AS") {
            "RIPEstat · BGP origin"
        } else if key == "DShield" {
            "DShield.org · CC BY-NC-SA 2.5"
        } else {
            "Spamhaus DROP · see feed terms"
        };
        let stale = old.stale.contains(&key)
            || feed.is_some_and(|x| now().saturating_sub(x.published) > feeds::max_age(&key));
        rows.push(json!({"name":key,"mode":mode,"hits":hits,"stale":stale,"provider":credit,
            "notice":feed.map(|f|&f.credit),"entries":feed.map(|f|f.nets.len()),"published":feed.map(|f|f.published),
            "age_seconds":feed.map(|f|now().saturating_sub(f.fetched)),"change":if feed.is_some(){&delta[&key]}else{&Value::Null}}));
    }
    Ok(
        json!({"source_stats":rows,"global_observe":p.observe,"retries":retry,"generation":old.generation}),
    )
}
#[test]
fn source_switches() -> Result<()> {
    let mut p = Policy::default();
    select(&mut p, "DROP6", "off")?;
    select(&mut p, "DROP4", "observe")?;
    assert!(!p.sources().contains(&"DROP6".into()));
    assert_eq!(p.watch_sources, ["DROP4"]);
    select(&mut p, "DROP4", "off")?;
    p.validate()?;
    assert!(p.watch_sources.is_empty());
    assert!(select(&mut p, "AS1.3", "block").is_err());
    Ok(())
}
