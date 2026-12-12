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
        let metrics = |f: &Feed| {
            let nets = IpNet::aggregate(&f.nets);
            let mut count = 0.;
            let mut size = 0.;
            for n in nets.iter().filter(|n| n.addr().is_ipv4() == v4) {
                count += 1.;
                size += 2f64.powi((if v4 { 32 } else { 128 }) - n.prefix_len() as i32)
            }
            [count, size]
        };
        if metrics(old)
            .into_iter()
            .zip(metrics(new))
            .any(|(a, b)| a > 0. && (b * 2. < a || b > 2. * a))
        {
            return true;
        }
    }
    false
}
pub fn build(db: &Db, policy: Policy, previous: Option<&State>, accept: bool) -> Result<State> {
    policy.validate()?;
    let mut feeds = BTreeMap::new();
    let mut stale = vec![];
    for label in policy.sources() {
        let prior = previous.and_then(|s| s.feeds.get(&label));
        let get = || -> Result<Feed> {
            let cached = db.get::<Feed>(&format!("feed-{label}"))?;
            if let Some(last) = cached
                .as_ref()
                .or(prior)
                .filter(|l| (0..3600).contains(&(now() - l.fetched)))
            {
                return Ok(last.clone());
            }
            if label.starts_with("DROP") {
                db.tx(|| {
                    let key = format!("attempt-{label}");
                    let then = db.get::<i64>(&key)?.unwrap_or(0);
                    ensure!(now() - then >= 3600, "wait one hour between DROP requests");
                    db.set(&key, &now())
                })?;
            }
            let new = parse(&label, &http(&label, None)?)?;
            if let Some(old) = prior {
                ensure!(new.published >= old.published, "source went backwards");
                ensure!(
                    accept || !altered(old, &new),
                    "unusual coverage/count change; review before refresh --accept-change"
                );
            }
            db.set(&format!("feed-{label}"), &new)?;
            Ok(new)
        };
        let f = match get() {
            Ok(f) => f,
            Err(e) => {
                eprintln!("{label}: {e}");
                let f = prior.with_context(|| format!("no verified snapshot for {label}"))?;
                stale.push(label.clone());
                f.clone()
            }
        };
        feeds.insert(label, f);
    }
    ensure!(
        feeds.is_empty() || stale.len() < feeds.len(),
        "all feeds failed, retaining current rules"
    );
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
fn drift() {
    let f = |n: &str| Feed {
        nets: vec![net(n).unwrap()],
        fetched: 0,
        published: 0,
        credit: String::new(),
    };
    assert!(altered(&f("1.1.1.0/24"), &f("1.0.0.0/8")));
    assert!(!altered(&f("1.1.1.0/24"), &f("1.1.2.0/24")));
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
