use crate::*;
use std::{
    io::Write,
    process::{Command, Stdio},
};
pub const TABLE: &str = "vps_guard";
fn read(args: &[&str]) -> Result<Value> {
    let out = Command::new("nft").args(["-j", "-n"]).args(args).output()?;
    ensure!(
        out.status.success(),
        "cannot inspect nftables: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(serde_json::from_slice(&out.stdout)?)
}
fn submit(data: &str, check: bool) -> Result<()> {
    let mut cmd = Command::new("nft");
    if check {
        cmd.arg("-c");
    }
    let mut proc = cmd
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()?;
    let res = proc
        .stdin
        .take()
        .context("nft stdin")?
        .write_all(data.as_bytes());
    let ok = proc.wait()?.success();
    ensure!(ok, "nftables rejected transaction");
    res?;
    Ok(())
}
fn commit(data: &str) -> Result<()> {
    submit(data, true)?;
    submit(data, false)
}
pub fn exists() -> Result<bool> {
    let v = read(&["list", "tables"])?;
    Ok(v["nftables"]
        .as_array()
        .context("missing nftables JSON")?
        .iter()
        .any(|i| i["table"]["family"] == "inet" && i["table"]["name"] == TABLE))
}
fn own() -> Result<()> {
    let v = read(&["list", "chain", "inet", TABLE, "managed_by_vps_security"])?;
    ensure!(
        v["nftables"].as_array().is_some_and(|a| a
            .iter()
            .any(|x| x["chain"]["name"] == "managed_by_vps_security")),
        "table ownership conflict"
    );
    Ok(())
}
pub fn remove() -> Result<()> {
    if exists()? {
        own()?;
        commit("delete table inet vps_guard\n")?
    }
    Ok(())
}
fn cleanup(v: &mut Value) {
    match v {
        Value::Object(m) => {
            m.remove("handle");
            m.remove("packets");
            m.remove("bytes");
            if let Some(set) = m.get_mut("set").and_then(|x| x.as_object_mut()) {
                let name = set.get("name").and_then(|x| x.as_str()).unwrap_or("");
                if ["manual", "auto", "trust", "rate"]
                    .iter()
                    .any(|x| name.starts_with(x))
                {
                    set.remove("elem");
                }
            }
            for x in m.values_mut() {
                cleanup(x)
            }
        }
        Value::Array(a) => {
            a.retain(|x| x.get("metainfo").is_none());
            for x in a {
                cleanup(x)
            }
        }
        _ => {}
    }
}
pub fn fingerprint() -> Result<String> {
    let mut v = read(&["list", "table", "inet", TABLE])?;
    cleanup(&mut v);
    Ok(hash(&serde_json::to_vec(&v)?))
}
pub fn status(s: &State) -> Result<&'static str> {
    if !exists()? {
        return Ok("missing");
    }
    if own().is_err() {
        return Ok("conflict");
    }
    if s.kernel != fingerprint()? {
        return Ok("drift");
    }
    Ok(if s.policy.observe {
        "observe"
    } else {
        "enforce"
    })
}
pub fn counters() -> Result<(i64, i64)> {
    let v = read(&["list", "counters", "inet"])?;
    let mut pair = (0, 0);
    for x in v["nftables"].as_array().context("no counters")? {
        if x["counter"]["table"] != TABLE {
            continue;
        }
        let n = x["counter"]["packets"].as_i64().unwrap_or(0);
        match x["counter"]["name"].as_str() {
            Some("dropped") => pair.0 = n,
            Some("observed") => pair.1 = n,
            _ => {}
        }
    }
    Ok(pair)
}
fn static_sets(s: &State, replace: bool) -> String {
    let mut rules = String::new();
    for (name, nets) in [
        ("block", s.blocked()),
        ("allow", IpNet::aggregate(&s.policy.allow)),
    ] {
        for ver in [4, 6] {
            let set = format!("{name}{ver}");
            if replace {
                rules += &format!("flush set inet {TABLE} {set}\n");
            }
            let items: Vec<_> = nets
                .iter()
                .filter(|n| n.addr().is_ipv4() == (ver == 4))
                .map(ToString::to_string)
                .collect();
            for part in items.chunks(2048) {
                rules += &format!("add element inet {TABLE} {set} {{ {} }}\n", part.join(", "));
            }
        }
    }
    rules
}
fn dynamic_set(b: &Ban) -> Result<String> {
    if IpNet::from(b.network.addr()) != b.network {
        ensure!(
            b.kind == "auto" && b.network.addr().is_ipv6() && b.network.prefix_len() >= 64,
            "unsupported ban range"
        );
        return Ok("auto6net".into());
    }
    b.set()
}
fn key(b: &Ban) -> String {
    if IpNet::from(b.network.addr()) == b.network {
        b.network.addr().to_string()
    } else {
        b.network.to_string()
    }
}
fn insert(b: &Ban) -> Result<String> {
    let ttl = (b.until - now()).clamp(1, 2592000);
    Ok(format!(
        "add element inet {TABLE} {} {{ {} timeout {ttl}s }}\n",
        dynamic_set(b)?,
        key(b)
    ))
}
pub fn timed(b: &Ban, exists: bool) -> Result<()> {
    own()?;
    if dynamic_set(b)? == "auto6net" {
        let mut op = String::new();
        if exists {
            op += &format!("delete element inet {TABLE} auto6net {{ {} }}\n", key(b))
        }
        if b.until > now() {
            op += &insert(b)?;
        }
        return submit(&op, false);
    }
    crate::netlink::change(b, exists)
}
pub fn render(s: &State, bans: &[Ban], replace: bool) -> Result<String> {
    let p = &s.policy;
    s.valid()?;
    let mut t = String::new();
    if replace {
        t += "delete table inet vps_guard\n";
    }
    t += "create table inet vps_guard\ntable inet vps_guard {\nchain managed_by_vps_security { }\ncounter dropped { }\ncounter observed { }\n";
    for v in [4, 6] {
        for (name, flags) in [
            ("block", "interval"),
            ("allow", "interval"),
            ("manual", "timeout"),
            ("auto", "timeout"),
            ("trust", "timeout"),
            ("rate", "dynamic,timeout; timeout 2m; size 65536"),
        ] {
            t += &format!("set {name}{v} {{ type ipv{v}_addr; flags {flags}; }}\n")
        }
    }
    t += "set auto6net { type ipv6_addr; flags interval,timeout; }\n";
    let hit = if p.observe {
        "counter name observed return"
    } else {
        "counter name dropped drop"
    };
    t += "chain sources {\nct state established,related return\nip saddr @allow4 return\nip6 saddr @allow6 return\n";
    for set in ["block", "manual"] {
        t += &format!("ip saddr @{set}4 {hit}\nip6 saddr @{set}6 {hit}\n");
    }
    t += "}\nchain input_guard {\ntype filter hook input priority -5; policy accept;\niifname \"lo\" return\nct state established,related return\nct direction reply return\nip6 hoplimit 255 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } return\n";
    let port = p.ssh_port;
    if let Some(ip) = p.admin {
        let proto = if ip.is_ipv4() { "ip" } else { "ip6" };
        t += &format!("{proto} saddr {ip} tcp dport {port} return\n")
    }
    t += "ip saddr @allow4 return\nip6 saddr @allow6 return\njump sources\n";
    if p.guard {
        t += &format!("tcp dport {port} ip saddr != @trust4 ip saddr @auto4 {hit}\n");
        for name in ["auto6", "auto6net"] {
            t += &format!("tcp dport {port} ip6 saddr != @trust6 ip6 saddr @{name} {hit}\n");
        }
    }
    if p.rate {
        for (v, proto) in [(4, "ip"), (6, "ip6")] {
            t += &format!(
                "ct state new tcp dport {port} tcp flags & (syn | ack) == syn update @rate{v} {{ {proto} saddr limit rate over 12/minute burst 10 packets }} {hit}\n"
            );
        }
    }
    t += "}\n";
    if !p.ports.is_empty() {
        let ports = p
            .ports
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        t += &format!(
            "chain forward_guard {{\ntype filter hook forward priority -5; policy accept;\nct direction original ct status dnat meta l4proto tcp ct original proto-dst {{ {ports} }} jump sources\n}}\n"
        );
    }
    t += "}\n";
    t += &static_sets(s, false);
    for b in bans.iter().filter(|b| b.until > now()) {
        t += &insert(b)?;
    }
    Ok(t)
}
pub fn apply(s: &mut State, bans: &[Ban], update_only: bool) -> Result<()> {
    let active = exists()?;
    if active {
        own()?;
    }
    let data = if active && update_only {
        static_sets(s, true)
    } else {
        render(s, bans, active)?
    };
    commit(&data)?;
    s.kernel = fingerprint()?;
    Ok(())
}
pub fn reconcile(bans: &[Ban]) -> Result<()> {
    own()?;
    let mut data = String::new();
    for name in [
        "manual4", "manual6", "auto4", "auto6", "trust4", "trust6", "auto6net",
    ] {
        data += &format!("flush set inet {TABLE} {name}\n")
    }
    for b in bans.iter().filter(|b| b.until > now()) {
        data += &insert(b)?
    }
    commit(&data)
}
#[test]
fn valid_scope() -> Result<()> {
    let mut s = State::default();
    s.policy.asns.clear();
    s.policy.drop_feed = false;
    let x = render(&s, &[], false)?;
    assert!(!x.contains("hook forward"));
    assert!(!x.contains("flush ruleset"));
    s.policy.mode = "docker".into();
    s.policy.ports = vec![443];
    s.policy.guard = true;
    s.policy.observe = true;
    let x = render(&s, &[], false)?;
    assert!(x.contains("ct original proto-dst { 443 }"));
    assert!(x.contains("counter name observed return"));
    assert!(!x.contains("counter name dropped drop"));
    Ok(())
}

pub fn timed_matches(bans: &[Ban]) -> Result<bool> {
    let v = read(&["list", "table", "inet", TABLE])?;
    let mut active = std::collections::BTreeSet::new();
    for x in v["nftables"].as_array().context("invalid nftables JSON")? {
        let Some(name) = x["set"]["name"].as_str() else {
            continue;
        };
        if ![
            "manual4", "manual6", "auto4", "auto6", "trust4", "trust6", "auto6net",
        ]
        .contains(&name)
        {
            continue;
        }
        if let Some(items) = x["set"]["elem"].as_array() {
            for item in items {
                let data = item["elem"].get("val").unwrap_or(item);
                let ip = if let Some(value) = data.as_str() {
                    net(value)?
                } else if let Some(prefix) = data.get("prefix") {
                    net(&format!(
                        "{}/{}",
                        prefix["addr"].as_str().context("prefix")?,
                        prefix["len"]
                    ))?
                } else {
                    return Ok(false);
                };
                active.insert((name.to_owned(), ip));
            }
        }
    }
    let mut expected = std::collections::BTreeSet::new();
    for b in bans {
        let k = (dynamic_set(b)?, b.network);
        if b.until > now() + 2 || active.contains(&k) {
            expected.insert(k);
        }
    }
    Ok(active == expected)
}
