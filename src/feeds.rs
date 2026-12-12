use crate::*;
use std::collections::BTreeMap;
use std::{io::Read, os::unix::process::CommandExt, process::Stdio};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

fn endpoint(name: &str) -> Result<String> {
    match name {
        "DROP4" | "DROP6" => Ok(format!(
            "https://www.spamhaus.org/drop/drop_v{}.json",
            &name[4..]
        )),
        "DShield" => Ok("https://feeds.dshield.org/block.txt".to_string()),
        _ => {
            let asn = name.strip_prefix("AS").context("source")?.parse::<u32>()?;
            Ok(format!(
                "https://stat.ripe.net/data/ris-prefixes/data.json?resource=AS{asn}&list_prefixes=true&types=o&sourceapp=vps-security"
            ))
        }
    }
}
pub fn worker(name: &str) -> Result<()> {
    ensure!(
        unsafe { libc::geteuid() } != 0,
        "HTTP worker must be unprivileged"
    );
    if let Some(which) = name.strip_prefix("update-") {
        return crate::update::download(which);
    }
    let client = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(25))
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("VPS-Security/", env!("CARGO_PKG_VERSION")))
        .build()?;
    if name == "telegram" {
        let v: Value = serde_json::from_reader(std::io::stdin().take(4096))?;
        let token = v["token"].as_str().context("no token")?;
        let r = client
            .post(format!("https://api.telegram.org/bot{token}/sendMessage"))
            .json(&json!({"chat_id":v["chat"],"text":v["body"]}))
            .send()
            .map_err(|_| anyhow::anyhow!("delivery failed"))?;
        let body: Value = serde_json::from_reader(r.take(65536))?;
        println!(
            "{}",
            json!({"ok":body["ok"],"retry":body["parameters"]["retry_after"]})
        );
    } else {
        let r = client.get(endpoint(name)?).send()?;
        ensure!(r.status() == 200, "feed returned {}", r.status());
        let mut raw = vec![];
        r.take(8388609).read_to_end(&mut raw)?;
        ensure!(
            !raw.is_empty() && raw.len() <= 8388608,
            "invalid response size"
        );
        std::io::stdout().write_all(&raw)?;
    }
    Ok(())
}
pub fn http(name: &str, input: Option<Value>) -> Result<Vec<u8>> {
    let mut cmd = Command::new(std::env::current_exe()?);
    cmd.args(["worker", name])
        .current_dir("/")
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if unsafe { libc::geteuid() } == 0 {
        cmd.gid(65534).uid(65534);
    }
    let mut child = cmd.spawn()?;
    if let Some(v) = input {
        serde_json::to_writer(child.stdin.take().context("stdin")?, &v)?;
    }
    let output = child.wait_with_output()?;
    ensure!(output.status.success(), "unprivileged {name} worker failed");
    Ok(output.stdout)
}
fn published(v: &Value) -> Result<i64> {
    if let Some(n) = v.as_i64() {
        return Ok(n);
    }
    let s = v.as_str().context("missing publication date")?;
    if let Ok(n) = s.parse::<i64>() {
        return Ok(n);
    }
    Ok(OffsetDateTime::parse(s, &Rfc3339)
        .or_else(|_| OffsetDateTime::parse(&format!("{s}Z"), &Rfc3339))?
        .unix_timestamp())
}
fn public(n: IpNet, ver: u8) -> Result<bool> {
    ensure!(
        (ver == 4) == n.addr().is_ipv4() && n.trunc() == n,
        "wrong family or CIDR"
    );
    ensure!(
        n.prefix_len() >= if ver == 4 { 8 } else { 12 },
        "overbroad network"
    );
    // A broad prefix may start outside a private or documentation range
    // and nevertheless include it.
    static SPECIAL: std::sync::LazyLock<Vec<IpNet>> = std::sync::LazyLock::new(|| {
        [
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "100.64.0.0/10",
            "169.254.0.0/16",
            "192.0.2.0/24",
            "198.51.100.0/24",
            "203.0.113.0/24",
            "198.18.0.0/15",
            "2001:db8::/32",
        ]
        .map(|s| s.parse().unwrap())
        .to_vec()
    });
    if SPECIAL
        .iter()
        .any(|reserved| reserved.contains(&n.addr()) || n.contains(&reserved.addr()))
    {
        return Ok(false);
    }
    Ok(match n.addr() {
        IpAddr::V4(a) => {
            !a.is_private()
                && !a.is_link_local()
                && !a.is_loopback()
                && !a.is_documentation()
                && a.octets()[0] > 0
                && a.octets()[0] < 224
                && !(a.octets()[0] == 100 && (64..128).contains(&a.octets()[1]))
        }
        IpAddr::V6(a) => a.segments()[0] >> 13 == 1 && a.segments()[..2] != [0x2001, 0xdb8],
    })
}
pub fn parse(name: &str, raw: &[u8]) -> Result<Feed> {
    let text = std::str::from_utf8(raw)?;
    let mut nets = vec![];
    let mut credit = String::new();
    let stamp;
    if name.starts_with("AS") {
        let reply: Value = serde_json::from_str(text)?;
        let d = &reply["data"];
        ensure!(
            reply["status"] == "ok"
                && d["resource"]
                    .as_str()
                    .is_some_and(|id| id == name || id == &name[2..]),
            "wrong ASN"
        );
        stamp = published(&d["query_time"])?;
        for ver in [4, 6] {
            let family = format!("v{ver}");
            let before = nets.len();
            let values = d["prefixes"][&family]["originating"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default();
            ensure!(
                d["counts"][&family]["originating"].as_u64().unwrap_or(0) == values.len() as u64,
                "RIPEstat count mismatch"
            );
            for value in values {
                let n = net(value.as_str().context("invalid prefix")?)?;
                if public(n, ver)? {
                    nets.push(n)
                }
            }
            ensure!(
                name != "AS31898" || nets.len() > before,
                "missing Oracle address family"
            );
        }
    } else if name == "DShield" {
        let mut date = None;
        credit = "DShield.org CC BY-NC-SA 2.5".into();
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
            if line.starts_with('#') {
                if let Some((_, d)) = line.split_once("updated:") {
                    date = Some(published(&json!(d.trim()))?)
                }
                continue;
            }
            let f: Vec<_> = line.split('\t').collect();
            ensure!(
                f.len() >= 4 && f[2] == "24" && f[3].parse::<u64>()? > 0,
                "invalid DShield record"
            );
            let n = net(&format!("{}/24", f[0]))?;
            ensure!(
                public(n, 4)? && n.broadcast().to_string() == f[1],
                "invalid DShield range"
            );
            nets.push(n)
        }
        nets.sort();
        nets.dedup();
        ensure!(nets.len() == 20, "DShield count mismatch");
        stamp = date.context("missing DShield date")?;
    } else {
        let ver = if name == "DROP4" { 4 } else { 6 };
        let mut lines = text.lines().filter(|s| !s.is_empty()).collect::<Vec<_>>();
        let meta: Value = serde_json::from_str(lines.pop().context("empty feed")?)?;
        ensure!(
            meta["type"] == "metadata" && meta["records"].as_u64() == Some(lines.len() as u64),
            "incomplete DROP feed"
        );
        stamp = published(&meta["timestamp"])?;
        credit = meta.to_string();
        ensure!(meta["copyright"].is_string(), "missing copyright");
        for row in lines {
            let v: Value = serde_json::from_str(row)?;
            let n = net(v["cidr"].as_str().context("missing cidr")?)?;
            if public(n, ver)? {
                nets.push(n)
            }
        }
    }
    ensure!(
        !nets.is_empty() && nets.len() <= 200000,
        "empty or oversized feed"
    );
    ensure!(
        (-3600..=max_age(name)).contains(&(now().saturating_sub(stamp))),
        "stale/future publication date"
    );
    Ok(Feed {
        published: stamp,
        fetched: now(),
        nets,
        credit,
    })
}
pub fn max_age(name: &str) -> i64 {
    if name.starts_with("DROP") {
        7 * 86400
    } else {
        3 * 86400
    }
}
fn altered(old: &Feed, new: &Feed) -> bool {
    for v4 in [true, false] {
        let a = firewall::ranges(&old.nets, v4);
        let b = firewall::ranges(&new.nets, v4);
        if a.is_empty() && b.is_empty() {
            continue;
        }
        if a.len().saturating_mul(2) < b.len() || b.len().saturating_mul(2) < a.len() {
            return true;
        }
        let total = |v: &[(u128, u128)]| v.iter().map(|(l, h)| (*h - *l) as f64 + 1.).sum::<f64>();
        let mut common = 0f64;
        let (mut i, mut j) = (0, 0);
        while i < a.len() && j < b.len() {
            let lo = a[i].0.max(b[j].0);
            let hi = a[i].1.min(b[j].1);
            if hi >= lo {
                common += (hi - lo) as f64 + 1.
            }
            if a[i].1 <= b[j].1 { i += 1 } else { j += 1 }
        }
        if common < 0.5 * total(&a).max(total(&b)) {
            return true;
        }
    }
    false
}
pub fn validate(name: &str, f: &Feed, prior: Option<&Feed>) -> Result<()> {
    ensure!(
        !f.nets.is_empty() && f.nets.len() <= 200000,
        "source budget"
    );
    ensure!(
        (-3600..=max_age(name)).contains(&now().saturating_sub(f.published))
            && (-60..=172800).contains(&now().saturating_sub(f.fetched)),
        "expired source"
    );
    if let Some(old) = prior {
        ensure!(f.published >= old.published, "older publication")
    }
    for n in &f.nets {
        let ver = match name {
            "DROP4" | "DShield" => 4,
            "DROP6" => 6,
            _ if n.addr().is_ipv4() => 4,
            _ => 6,
        };
        ensure!(public(*n, ver)?, "invalid stored network");
    }
    Ok(())
}
pub fn inspect(db: &Db, source: &str) -> Result<Value> {
    use std::collections::BTreeSet;
    let s = db.state()?;
    let current = s.feeds.get(source).context("no active source")?;
    let f = db
        .get::<Feed>(&format!("feed-{source}"))?
        .context("no cached candidate")?;
    validate(source, &f, Some(current))?;
    let a = current.nets.iter().collect::<BTreeSet<_>>();
    let b = f.nets.iter().collect::<BTreeSet<_>>();
    Ok(
        json!({"source":source,"generation":s.generation,"published":f.published,"sha256":hash(&serde_json::to_vec(&f)?),
       "approval_required":altered(current,&f),"added":b.difference(&a).collect::<Vec<_>>(),"removed":a.difference(&b).collect::<Vec<_>>() }),
    )
}
// Only the requested source names survive failed initialization. The timer
// must never activate a policy that the operator has not applied.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Retry {
    pub source: String,
    pub due: i64,
    pub initial: bool,
    asns: Vec<u32>,
    drop_feed: bool,
    dshield: bool,
}
impl Retry {
    fn policy(&self) -> Policy {
        Policy {
            asns: self.asns.clone(),
            drop_feed: self.drop_feed,
            dshield: self.dshield,
            ..Policy::default()
        }
    }
}
fn schedule(db: &Db, p: &Policy, source: &str, initial: bool) -> Result<()> {
    let due = if source.starts_with("DROP") {
        db.get::<i64>(&format!("attempt-{source}"))?
            .unwrap_or_default()
            + 3600
    } else {
        0
    }
    .max(now() + 300);
    let retry = Retry {
        source: source.to_string(),
        due,
        initial,
        asns: p.asns.clone(),
        drop_feed: p.drop_feed,
        dshield: p.dshield,
    };
    db.set("feed-retry", &retry)?;
    eprintln!(
        "{source} 获取失败，约 {} 分钟后可由定时器重试。首次安装只缓存名单，重跑原命令启用。",
        (due - now() + 59) / 60
    );
    Ok(())
}
pub fn refresh(db: &Db, scheduled: bool, approve: Option<&str>) -> Result<Value> {
    if scheduled && (db.has("pending")? || db.has("maintenance")?) {
        return Ok(Value::Null);
    }
    policy::ready(db)?;
    let retry = db.get::<Retry>("feed-retry")?;
    if !db.has("active")? && !db.has("head")? && db.generation()? == 0 {
        if !scheduled {
            return Ok(
                json!({"skipped":"unconfigured","retry":retry,"prefetched":db.has("prefetched")?}),
            );
        }
        if let Some(r) = retry.filter(|r| r.initial && now() >= r.due) {
            let _guard = db::named_lock("feeds")?;
            if !db.has("active")? && !db.has("pending")? && !db.has("maintenance")? {
                build(db, r.policy(), None, None)?;
                let _writer = db::lock()?;
                if !db.has("active")? && !db.has("pending")? {
                    db.set("prefetched", &now())?;
                    db.del("feed-retry")?;
                }
            }
        }
        return Ok(Value::Null);
    }
    if scheduled {
        let due = retry
            .filter(|r| !r.initial)
            .map(|r| r.due)
            .or(db.get::<i64>("next-refresh")?)
            .unwrap_or(0);
        if now() < due {
            return Ok(Value::Null);
        }
    }
    let _guard = db::named_lock("feeds")?;
    let old = db.state()?;
    if old.feeds.is_empty() {
        return Ok(if scheduled {
            Value::Null
        } else {
            json!({"skipped":"offline","generation":old.generation})
        });
    }
    db.set("next-refresh", &(now() + 86400))?;
    db.del("feed-retry")?;
    let result = build(db, old.policy.clone(), Some(&old), approve)
        .and_then(|s| policy::stage(db, s, old.generation, true, false));
    if result.is_err() {
        db.alert("refresh", "Feed refresh failed; inspect local logs")?;
    }
    result
}
pub fn build(
    db: &Db,
    policy: Policy,
    previous: Option<&State>,
    approve: Option<&str>,
) -> Result<State> {
    policy.validate()?;
    let mut feeds = BTreeMap::new();
    let mut stale = vec![];
    let mut count = 0usize;
    let mut needs = vec![];
    for label in policy.sources() {
        let prior = previous.and_then(|s| s.feeds.get(&label));
        let key = format!("feed-{label}");
        let candidate = (|| -> Result<Feed> {
            let cached = db.get::<Feed>(&key)?;
            if let Some(x) = cached.as_ref().or(prior)
                && (0..3600).contains(&now().saturating_sub(x.fetched))
                && validate(&label, x, prior).is_ok()
            {
                return Ok(x.clone());
            }
            if label.starts_with("DROP") {
                db.tx(|| {
                    let key = format!("attempt-{label}");
                    let then = db.get::<i64>(&key)?.unwrap_or(0);
                    ensure!(
                        now().saturating_sub(then) >= 3600,
                        "DROP 请求还需等待 {} 秒，已有缓存将继续用于防护",
                        (then + 3600).saturating_sub(now())
                    );
                    db.set(&key, &now())
                })?;
            }
            let f = parse(&label, &http(&label, None)?)?;
            validate(&label, &f, prior)?;
            db.set(&key, &f)?;
            Ok(f)
        })();
        let f = match candidate {
            Ok(f) => {
                if let Some(old) = prior
                    && altered(old, &f)
                {
                    needs.push((
                        label.clone(),
                        old.nets.len(),
                        f.nets.len(),
                        hash(&serde_json::to_vec(&f)?),
                    ));
                }
                f
            }
            Err(e) => {
                eprintln!("{label}: {e}");
                if previous.is_none_or(|old| old.policy.sources() == policy.sources()) {
                    schedule(db, &policy, &label, previous.is_none())?;
                }
                let f = prior.with_context(|| format!("no verified snapshot for {label}"))?;
                validate(&label, f, None)?;
                stale.push(label.clone());
                f.clone()
            }
        };
        count += f.nets.len();
        ensure!(count <= 300000, "combined feed budget exceeded");
        feeds.insert(label, f);
    }
    ensure!(
        feeds.is_empty() || stale.len() < feeds.len(),
        "all feeds failed; retaining current rules"
    );
    if !needs.is_empty() {
        let digest = hash(&serde_json::to_vec(&(
            previous.map(|s| s.generation),
            &needs,
        ))?);
        ensure!(
            approve == Some(digest.as_str()),
            "coverage change {needs:?}; inspect candidate, refresh --approve {digest}"
        );
    } else {
        ensure!(
            approve.is_none(),
            "candidate expired or no longer requires approval"
        );
    }
    Ok(State {
        policy,
        feeds,
        stale,
        ..State::default()
    })
}
#[test]
fn reject_bad_sources() {
    assert!(parse("DROP4", b"{}").is_err());
    assert!(parse("DShield", b"{}").is_err());
    assert!(parse("AS31898", b"{}").is_err());
    assert!(public(net("1.0.0.0/8").unwrap(), 6).is_err());
}
#[test]
fn cache_requires_approval() -> Result<()> {
    let db = Db::prepare(rusqlite::Connection::open_in_memory()?)?;
    let policy = Policy {
        asns: vec![1],
        drop_feed: false,
        ..Policy::default()
    };
    let f = Feed {
        published: now(),
        fetched: now(),
        nets: vec![net("1.1.1.0/24")?],
        credit: String::new(),
    };
    db.set("feed-AS1", &f)?;
    let prior = build(&db, policy.clone(), None, None)?;
    let other = Feed {
        nets: vec![net("1.1.2.0/24")?],
        ..f
    };
    db.set("feed-AS1", &other)?;
    let err = build(&db, policy.clone(), Some(&prior), None)
        .err()
        .context("approval missing")?
        .to_string();
    let digest = err.split_whitespace().last().context("no digest")?;
    assert_eq!(digest.len(), 64);
    assert!(build(&db, policy.clone(), Some(&prior), Some(digest)).is_ok());
    db.set(
        "feed-AS1",
        &Feed {
            nets: vec![net("1.1.3.0/24")?],
            ..other
        },
    )?;
    assert!(build(&db, policy, Some(&prior), Some(digest)).is_err());
    assert!(!public(net("172.0.0.0/8")?, 4)?);
    Ok(())
}
#[test]
fn drift() {
    let f = |n: &str| Feed {
        nets: vec![net(n).unwrap()],
        fetched: 0,
        published: 0,
        credit: String::new(),
    };
    assert!(altered(&f("1.1.1.0/24"), &f("1.0.0.0/8")));
    assert!(altered(&f("1.1.1.0/24"), &f("1.1.2.0/24")));
    assert!(!altered(&f("1.1.1.0/24"), &f("1.1.1.0/24")));
    let mut old = f("1.1.1.0/24");
    old.published = now();
    old.fetched = now();
    let mut cached = old.clone();
    cached.published -= 600;
    assert!(validate("AS1", &cached, Some(&old)).is_err());
}

#[test]
fn feed_times_and_drop_metadata() -> Result<()> {
    let t = published(&json!("2026-12-12T16:00:00"))?;
    assert_eq!(t, published(&json!("2026-12-13T00:00:00+08:00"))?);
    assert_eq!(t, published(&json!("2026-12-12T16:00:00.000000Z"))?);
    let data = |date: i64, records: u64| {
        format!(
            "{}\n{}\n",
            json!({"cidr":"1.1.1.0/24"}),
            json!({
        "type":"metadata","records":records,"timestamp":date,"copyright":"test fixture"})
        )
    };
    assert!(parse("DROP4", data(now(), 1).as_bytes()).is_ok());
    assert!(parse("DROP6", data(now(), 1).as_bytes()).is_err());
    assert!(parse("DROP4", data(1, 1).as_bytes()).is_err());
    assert!(parse("DROP4", data(now(), 2).as_bytes()).is_err());
    Ok(())
}
