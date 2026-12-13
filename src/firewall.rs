use crate::*;
use std::{
    io::Write,
    process::{Command, Stdio},
};
pub const TABLE: &str = "vps_guard3";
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
    Ok(netlink::table()?.is_some())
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
        commit("delete table inet vps_guard3\n")?
    }
    Ok(())
}
pub fn fingerprint() -> Result<String> {
    netlink::structure()
}
pub fn structure(s: &db::Head) -> Result<&'static str> {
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
    netlink::counters()
}
fn static_sets(s: &State) -> String {
    let mut rules = String::new();
    for name in ["block", "blockip", "allow", "allowip"] {
        let nets = members(s, name);
        for ver in [4, 6] {
            let set = format!("{name}{ver}");
            let items: Vec<_> = nets
                .iter()
                .filter(|n| n.addr().is_ipv4() == (ver == 4))
                .map(|n| {
                    if name.ends_with("ip") {
                        n.addr().to_string()
                    } else {
                        n.to_string()
                    }
                })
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
        t += "delete table inet vps_guard3\n";
    }
    t += "create table inet vps_guard3\ntable inet vps_guard3 {\nchain managed_by_vps_security { }\ncounter dropped { }\ncounter observed { }\n";
    for v in [4, 6] {
        for name in ["blockip", "allowip"] {
            t += &format!("set {name}{v} {{ type ipv{v}_addr; }}\n");
        }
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
    t += "chain sources {\nct state established,related return\nip saddr @allow4 return\nip6 saddr @allow6 return\nip saddr @allowip4 return\nip6 saddr @allowip6 return\n";
    for set in ["block", "blockip", "manual"] {
        t += &format!("ip saddr @{set}4 {hit}\nip6 saddr @{set}6 {hit}\n");
    }
    t += "}\nchain input_guard {\ntype filter hook input priority -5; policy accept;\niifname \"lo\" return\nct state established,related return\nct direction reply return\nip6 hoplimit 255 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } return\n";
    let port = p.ssh_port;
    if let Some(ip) = p.admin {
        let proto = if ip.is_ipv4() { "ip" } else { "ip6" };
        t += &format!("{proto} saddr {ip} tcp dport {port} return\n")
    }
    t += "ip saddr @allow4 return\nip6 saddr @allow6 return\nip saddr @allowip4 return\nip6 saddr @allowip6 return\njump sources\n";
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
    t += &static_sets(s);
    for b in bans.iter().filter(|b| b.until > now()) {
        t += &insert(b)?;
    }
    Ok(t)
}
pub fn apply(s: &mut State, bans: &[Ban]) -> Result<()> {
    let active = exists()?;
    if active {
        own()?;
    }
    let data = render(s, bans, active)?;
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
    s.policy.profile = "custom".into();
    s.policy.guard = true;
    s.policy.observe = true;
    let x = render(&s, &[], false)?;
    assert!(x.contains("ct original proto-dst { 443 }"));
    assert!(x.contains("counter name observed return"));
    assert!(!x.contains("counter name dropped drop"));
    Ok(())
}

// A multipart set dump can straddle a kernel table resize. A mismatch
// never counts as a match. Require two new, complete, matching reads before
// accepting a previously inconsistent snapshot. Propagate read errors.
fn consistent_members(mut read: impl FnMut() -> Result<bool>) -> Result<bool> {
    if read()? {
        return Ok(true);
    }
    std::thread::sleep(std::time::Duration::from_millis(25));
    Ok(read()? && read()?)
}
pub fn status(s: &State) -> Result<&'static str> {
    let head = db::Head::from_state(s);
    let st = structure(&head)?;
    if !matches!(st, "enforce" | "observe") {
        return Ok(st);
    }
    let mut reads = 0;
    if !consistent_members(|| {
        reads += 1;
        static_matches(s)
    })? {
        return Ok("static drift");
    }
    if reads > 1 {
        // A recovered membership check is valid only for the same structure.
        let verified = structure(&head)?;
        if verified == st {
            eprintln!("名单已连续两次完整复核通过，规则结构一致。");
        }
        return Ok(verified);
    }
    Ok(st)
}

#[test]
fn full_membership_checks_are_fail_closed() -> Result<()> {
    for (samples, ok) in [
        (&[true][..], true),
        (&[false, false][..], false),
        (&[false, true, false][..], false),
        (&[false, true, true][..], true),
    ] {
        let mut reads = samples.iter();
        assert_eq!(consistent_members(|| Ok(*reads.next().unwrap()))?, ok);
        assert_eq!(reads.len(), 0);
    }
    assert!(consistent_members(|| bail!("interrupted read")).is_err());
    Ok(())
}
pub fn scalar(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v) => u32::from(v) as u128,
        IpAddr::V6(v) => u128::from(v),
    }
}
pub fn ranges(nets: &[IpNet], v4: bool) -> Vec<(u128, u128)> {
    let mut pairs: Vec<_> = nets
        .iter()
        .filter(|n| n.addr().is_ipv4() == v4)
        .map(|n| (scalar(n.network()), scalar(n.broadcast())))
        .collect();
    pairs.sort_unstable();
    let mut kept = 0;
    for i in 0..pairs.len() {
        let (lo, hi) = pairs[i];
        if kept != 0 && pairs[kept - 1].1.saturating_add(1) >= lo {
            pairs[kept - 1].1 = pairs[kept - 1].1.max(hi);
        } else {
            pairs[kept] = (lo, hi);
            kept += 1
        }
    }
    pairs.truncate(kept);
    pairs
}
// Kernel interval sets encode half-open ranges and an optional initial end marker.
fn intervals(set: &str, v4: bool, mut emit: impl FnMut(u128, u128, Option<u64>)) -> Result<()> {
    let mut start = None;
    let mut elements = netlink::dump(set, |v: &mut Vec<_>, e| v.push(e))?;
    elements.sort_unstable_by_key(|e| (e.addr, !e.end));
    for e in elements {
        if e.end {
            if let Some((lo, ttl)) = start.take() {
                ensure!(lo < e.addr, "inverted interval");
                emit(lo, e.addr - 1, ttl)
            } else {
                ensure!(e.addr == 0, "unpaired end in {set}")
            }
        } else {
            ensure!(start.is_none(), "unpaired start in {set}");
            start = Some((e.addr, e.remaining));
        }
    }
    if let Some((lo, ttl)) = start {
        emit(lo, if v4 { u32::MAX as u128 } else { u128::MAX }, ttl)
    }
    Ok(())
}
fn members(s: &State, name: &str) -> Vec<IpNet> {
    let exact = name.ends_with("ip");
    let entries = if name.starts_with("allow") {
        &s.policy.allow
    } else {
        &s.policy.block
    };
    let mut out = entries
        .iter()
        .filter(|n| exact == (n.network() == n.broadcast()))
        .copied()
        .collect::<Vec<_>>();
    if name == "block" {
        for f in s.feeds.values() {
            out.extend(&f.nets)
        }
    }
    if exact { out } else { IpNet::aggregate(&out) }
}
fn static_matches(s: &State) -> Result<bool> {
    for name in ["block", "allow", "blockip", "allowip"] {
        let nets = members(s, name);
        for v in [4, 6] {
            if name.ends_with("ip") {
                let mut expected = nets
                    .iter()
                    .filter(|n| n.addr().is_ipv4() == (v == 4))
                    .map(|n| scalar(n.network()))
                    .collect::<Vec<_>>();
                let mut actual =
                    netlink::dump(&format!("{name}{v}"), |v: &mut Vec<_>, e| v.push(e.addr))?;
                expected.sort_unstable();
                actual.sort_unstable();
                if expected != actual {
                    let duplicates = actual.windows(2).filter(|pair| pair[0] == pair[1]).count();
                    eprintln!(
                        "核验 {name}{v} 时内容不一致，预期 {} 项，读取 {} 项，其中重复 {duplicates} 项",
                        expected.len(),
                        actual.len()
                    );
                    return Ok(false);
                }
                continue;
            }
            let expect = ranges(&nets, v == 4);
            let mut at = 0;
            let mut valid = true;
            // nft may keep adjacent segments independent. Compare the union.
            let mut current: Option<(u128, u128)> = None;
            let mut check = |p| {
                valid &= expect.get(at) == Some(&p);
                at += 1;
            };
            intervals(&format!("{name}{v}"), v == 4, |lo, hi, _| {
                if let Some((a, b)) = current {
                    if b.checked_add(1) == Some(lo) {
                        current = Some((a, hi));
                        return;
                    }
                    check((a, b));
                }
                current = Some((lo, hi))
            })?;
            if let Some(p) = current {
                check(p)
            }
            if !valid || at != expect.len() {
                eprintln!(
                    "核验 {name}{v} 时范围不一致，预期 {} 段，读取 {at} 段",
                    expect.len()
                );
                return Ok(false);
            }
        }
    }
    Ok(true)
}
pub fn timed_matches(bans: &[Ban]) -> Result<bool> {
    let mut expect = std::collections::BTreeMap::new();
    for b in bans {
        expect.insert(
            (
                dynamic_set(b)?,
                scalar(b.network.network()),
                scalar(b.network.broadcast()),
            ),
            b.until,
        );
    }
    for set in [
        "manual4", "manual6", "auto4", "auto6", "trust4", "trust6", "auto6net",
    ] {
        let mut valid = true;
        let mut check = |lo, hi, ttl: Option<u64>| {
            let until = expect.remove(&(set.to_string(), lo, hi));
            valid &=
                matches!((until,ttl),(Some(t),Some(ms)) if (t-now()).abs_diff((ms/1000) as i64)<=2);
        };
        if set == "auto6net" {
            intervals(set, false, &mut check)?;
        } else {
            for e in netlink::dump(set, |v: &mut Vec<_>, e| v.push(e))? {
                check(e.addr, e.addr, e.remaining);
            }
        }
        if !valid {
            return Ok(false);
        }
    }
    Ok(expect.values().all(|t| *t <= now() + 2))
}

// A point edit never replaces a full set. Both lists are canonical and sorted.
pub fn point(old: &State, new: &State) -> Option<(&'static str, IpAddr, bool)> {
    if old.feeds != new.feeds {
        return None;
    }
    let mut other = old.policy.clone();
    other.allow.clone_from(&new.policy.allow);
    other.block.clone_from(&new.policy.block);
    if other != new.policy {
        return None;
    }
    let (name, a, b) = if old.policy.block == new.policy.block {
        ("allow", &old.policy.allow, &new.policy.allow)
    } else if old.policy.allow == new.policy.allow {
        ("block", &old.policy.block, &new.policy.block)
    } else {
        return None;
    };
    if a.len().abs_diff(b.len()) != 1 {
        return None;
    }
    let (small, big) = if a.len() < b.len() { (a, b) } else { (b, a) };
    let i = small
        .iter()
        .zip(big)
        .position(|(x, y)| x != y)
        .unwrap_or(small.len());
    let item = big[i];
    if small[i..] != big[i + 1..] || item.network() != item.broadcast() {
        return None;
    }
    Some((name, item.addr(), a.len() < b.len()))
}
pub fn patch(old: &State, next: &mut State) -> Result<()> {
    let mut ops = String::new();
    for name in ["block", "blockip", "allow", "allowip"] {
        if (name.starts_with("allow") && old.policy.allow == next.policy.allow)
            || (name.starts_with("block")
                && old.policy.block == next.policy.block
                && old.feeds.len() == next.feeds.len()
                && old
                    .feeds
                    .iter()
                    .all(|(k, f)| next.feeds.get(k).is_some_and(|n| n.nets == f.nets)))
        {
            continue;
        }
        let sub = |state: &State| {
            let mut v = members(state, name);
            v.sort_unstable();
            v
        };
        let a = sub(old);
        let b = sub(next);
        for v4 in [true, false] {
            let set = format!("{name}{}", if v4 { 4 } else { 6 });
            let dif = |a: &[IpNet], b: &[IpNet]| {
                a.iter()
                    .filter(|n| n.addr().is_ipv4() == v4 && b.binary_search(n).is_err())
                    .copied()
                    .collect::<Vec<_>>()
            };
            let del = dif(&a, &b);
            let add = dif(&b, &a);
            if del.len() + add.len() > 256 {
                ops += &format!("flush set inet {TABLE} {set}\n");
                for chunk in b
                    .iter()
                    .filter(|n| n.addr().is_ipv4() == v4)
                    .map(|n| key_text(n, name))
                    .collect::<Vec<_>>()
                    .chunks(1024)
                {
                    ops += &format!(
                        "add element inet {TABLE} {set} {{ {} }}\n",
                        chunk.join(", ")
                    );
                }
                continue;
            }
            let mut append = |verb: &str, nets: &[IpNet]| {
                for part in nets.chunks(1024) {
                    ops += &format!(
                        "{verb} element inet {TABLE} {set} {{ {} }}\n",
                        part.iter()
                            .map(|n| key_text(n, name))
                            .collect::<Vec<_>>()
                            .join(", ")
                    );
                }
            };
            append("delete", &del);
            append("add", &add);
        }
    }
    if !ops.is_empty() {
        own()?;
        commit(&ops)?;
    }
    next.kernel = old.kernel.clone();
    Ok(())
}

fn key_text(n: &IpNet, name: &str) -> String {
    if name.ends_with("ip") {
        n.addr().to_string()
    } else {
        n.to_string()
    }
}
