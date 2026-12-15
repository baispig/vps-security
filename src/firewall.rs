use crate::*;
use std::{
    io::Write,
    process::{Command, Stdio},
};
pub const TABLE: &str = "vps_guard6";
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
    ensure!(netlink::managed()?, "table ownership conflict");
    Ok(())
}
pub fn remove() -> Result<()> {
    if exists()? {
        own()?;
        commit("delete table inet vps_guard6\n")?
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
    if !netlink::managed()? {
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
// Large multipart dumps repeatedly traverse earlier elements on some
// kernels. Freeze sorted boundaries for a generation, including point edits.
// They are internal kernel layout, never user-supplied policy or CLI options.
pub const PART: usize = 65_536;
fn layout(s: &State) -> std::collections::BTreeMap<String, Vec<IpAddr>> {
    let mut layout = std::collections::BTreeMap::new();
    for (name, entries) in groups(s).into_iter().take(4) {
        let size = if name.ends_with("ip") { PART } else { PART / 2 };
        if entries.len() <= size {
            continue;
        }
        let nets = members(&name, entries);
        for v in [4, 6] {
            let mut ips = nets
                .iter()
                .filter(|n| n.addr().is_ipv4() == (v == 4))
                .map(IpNet::addr)
                .collect::<Vec<_>>();
            if ips.len() > size {
                ips.sort_unstable();
                layout.insert(
                    format!("{name}{v}"),
                    ips.into_iter().step_by(size).skip(1).collect(),
                );
            }
        }
    }
    layout
}
fn physical(key: &str, i: usize) -> String {
    if i == 0 {
        key.into()
    } else {
        format!("{key}_{i}")
    }
}
pub fn point_set(s: &State, name: &str, ip: IpAddr) -> String {
    let key = format!("{name}ip{}", if ip.is_ipv4() { 4 } else { 6 });
    physical(
        &key,
        s.partitions
            .get(&key)
            .map_or(0, |b| b.partition_point(|a| *a <= ip)),
    )
}
fn partitions<'a>(s: &State, key: &str, nets: &'a [IpNet], v: u8) -> Vec<(String, &'a [IpNet])> {
    let boundaries = s.partitions.get(key).map_or(&[][..], Vec::as_slice);
    // Normalized policies are sorted by address. Reuse sub-slices instead of
    // allocating a second copy of a million addresses on every inspection.
    let (four, six) = nets.split_at(nets.partition_point(|n| n.addr().is_ipv4()));
    let mut rest = if v == 4 { four } else { six };
    let mut out = Vec::with_capacity(boundaries.len() + 1);
    for (i, addr) in boundaries.iter().enumerate() {
        let (part, tail) = rest.split_at(rest.partition_point(|n| n.addr() < *addr));
        out.push((physical(key, i), part));
        rest = tail;
    }
    out.push((physical(key, boundaries.len()), rest));
    out
}
fn static_sets(s: &State) -> String {
    let mut rules = String::new();
    for (name, entries) in groups(s) {
        let nets = members(&name, entries);
        for v in [4, 6] {
            for (set, items) in partitions(s, &format!("{name}{v}"), &nets, v) {
                for part in items.chunks(2048) {
                    rules += &format!(
                        "add element inet {TABLE} {set} {{ {} }}\n",
                        part.iter()
                            .map(|n| key_text(n, &name))
                            .collect::<Vec<_>>()
                            .join(", ")
                    );
                }
            }
        }
    }
    rules
}
fn lookup(s: &State, name: &str, action: &str) -> String {
    let mut rules = String::new();
    for (v, proto) in [(4, "ip"), (6, "ip6")] {
        let key = format!("{name}{v}");
        let boundaries = s.partitions.get(&key).map_or(&[][..], Vec::as_slice);
        for i in 0..=boundaries.len() {
            // Single address ranges cannot overlap. Check address bounds
            // before the hash lookup. Interval sets may span a boundary.
            if name.ends_with("ip") {
                if i > 0 {
                    rules += &format!("{proto} saddr >= {} ", boundaries[i - 1]);
                }
                if i < boundaries.len() {
                    rules += &format!("{proto} saddr < {} ", boundaries[i]);
                }
            }
            rules += &format!("{proto} saddr @{} {action}\n", physical(&key, i));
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
    if b.permanent() {
        return Ok(format!(
            "add element inet {TABLE} {} {{ {} }}\n",
            dynamic_set(b)?,
            key(b)
        ));
    }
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
fn definition(s: &State, replace: bool, previous: Option<u16>) -> Result<String> {
    let p = &s.policy;
    s.valid()?;
    let mut t = String::new();
    if replace {
        t += "delete table inet vps_guard6\n";
    }
    t += "create table inet vps_guard6\ntable inet vps_guard6 {\nchain managed_by_vps_security { }\ncounter dropped { }\ncounter observed { }\n";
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
    for (key, bounds) in &s.partitions {
        let v = if key.ends_with('4') { 4 } else { 6 };
        ensure!(
            matches!(
                key.trim_end_matches(['4', '6']),
                "block" | "allow" | "blockip" | "allowip"
            ) && key.ends_with(['4', '6'])
                && bounds.windows(2).all(|w| w[0] < w[1])
                && bounds.iter().all(|a| a.is_ipv4() == (v == 4)),
            "invalid partition"
        );
        let flags = if key.contains("ip") {
            ""
        } else {
            "flags interval;"
        };
        for i in 1..=bounds.len() {
            t += &format!("set {} {{ type ipv{v}_addr; {flags} }}\n", physical(key, i));
        }
    }
    t += "set auto6net { type ipv6_addr; flags interval,timeout; }\n";
    for (name, _) in groups(s).into_iter().skip(4) {
        for v in [4, 6] {
            t += &format!("set {name}{v} {{ type ipv{v}_addr; flags interval; }}\n");
        }
    }
    // During a move both ports retain the same SSH guard, per-entry
    // lists, rate limits and management address exemption.
    let port = previous.map_or_else(
        || p.ssh_port.to_string(),
        |n| format!("{{ {n}, {} }}", p.ssh_port),
    );
    for i in 0..p.sources().len() {
        t += &format!("counter feed_hits_{i} {{ }}\n");
    }
    for (_, path) in ingress::profiles(p) {
        use ingress::Test;
        let id = &path.id;
        let (total, verdict) = if path.observe {
            ("observed", "return")
        } else {
            ("dropped", "drop")
        };
        let hit = format!("counter name count_{id} counter name {total} {verdict}");
        t += &format!("counter count_{id} {{ }}\nchain {id} {{\n");
        for test in path.tests {
            let pair = |name: &str, action: &str| lookup(s, name, action);
            match test {
                Test::Allow => {
                    t += &pair("allow", "return");
                    t += &pair("allowip", "return");
                }
                Test::LocalAllow(i) => t += &pair(&format!("permit{i}_"), "return"),
                Test::Block => {
                    t += &pair("block", &hit);
                    t += &pair("blockip", &hit);
                }
                Test::Manual => t += &pair("manual", &hit),
                Test::LocalBlock(i) => t += &pair(&format!("deny{i}_"), &hit),
                Test::CountFeed(i) => {
                    t += &pair(&format!("feed{i}_"), &format!("counter name feed_hits_{i}"))
                }
                Test::Feed(i) => t += &pair(&format!("feed{i}_"), &hit),
                Test::Guard => {
                    t += &format!("tcp dport {port} ip saddr != @trust4 ip saddr @auto4 {hit}\n");
                    for name in ["auto6", "auto6net"] {
                        t += &format!(
                            "tcp dport {port} ip6 saddr != @trust6 ip6 saddr @{name} {hit}\n"
                        );
                    }
                }
                Test::Rate => {
                    for (v, proto) in [(4, "ip"), (6, "ip6")] {
                        t += &format!(
                            "meta nfproto ipv{v} ct state new tcp dport {port} tcp flags & (syn | ack) == syn update @rate{v} {{ {proto} saddr limit rate over 12/minute burst 10 packets }} {hit}\n"
                        )
                    }
                }
            }
        }
        t += "}\n";
    }
    t += "chain input_guard {\ntype filter hook input priority -5; policy accept;\niifname \"lo\" return\nct state established,related return\nct direction reply return\nip6 hoplimit 255 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } return\n";
    if let Some(ip) = p.admin {
        let proto = if ip.is_ipv4() { "ip" } else { "ip6" };
        t += &format!("{proto} saddr {ip} tcp dport {port} return\n");
    }
    if !p.ssh_allow.is_empty() {
        let rule = p.services.iter().position(|r| r.entry.ssh(p));
        let path = ingress::PathPolicy::compile(p, rule, false);
        let verdict = if path.observe {
            "observed return"
        } else {
            "dropped drop"
        };
        for (v, proto) in [(4, "ip"), (6, "ip6")] {
            let ranges = p
                .ssh_allow
                .iter()
                .filter(|n| n.addr().is_ipv4() == (v == 4))
                .map(ToString::to_string)
                .collect::<Vec<_>>();
            let except = if ranges.is_empty() {
                String::new()
            } else {
                format!("{proto} saddr != {{ {} }} ", ranges.join(", "))
            };
            t += &format!(
                "meta nfproto ipv{v} tcp dport {port} {except}counter name count_{} counter name {verdict}\n",
                path.id
            );
        }
    }
    // goto prevents fall-through to the default policy, including for an
    // observed hit or an explicit exemption.
    for (i, r) in p
        .services
        .iter()
        .enumerate()
        .filter(|(_, r)| !r.entry.forward)
    {
        let destination = if r.entry.ssh(p) {
            port.clone()
        } else {
            r.entry.port.to_string()
        };
        t += &format!("{} dport {destination} goto svc{i}\n", r.entry.proto())
    }
    if p.mode == "ssh" {
        t += &format!("tcp dport {port} goto sources\n}}\n");
    } else {
        t += "goto sources\n}\n";
    }
    if !p.ports.is_empty() || p.services.iter().any(|r| r.entry.forward) {
        t += "chain forward_guard {\ntype filter hook forward priority -5; policy accept;\nct state established,related return\n";
        for (i, r) in p
            .services
            .iter()
            .enumerate()
            .filter(|(_, r)| r.entry.forward)
        {
            t += &format!(
                "ct direction original ct status dnat meta l4proto {} ct original proto-dst {} goto svc{i}\n",
                r.entry.proto(),
                r.entry.port
            );
        }
        if p.ports.is_empty() {
            t += "}\n";
        } else {
            let ports = p
                .ports
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            t += &format!(
                "ct direction original ct status dnat meta l4proto tcp ct original proto-dst {{ {ports} }} goto forward_sources\n}}\n"
            );
        }
    }
    t += "}\n";
    Ok(t)
}
fn render(s: &State, replace: bool, previous: Option<u16>) -> Result<String> {
    let mut t = definition(s, replace, previous)?;
    t += &static_sets(s);
    Ok(t)
}
// For first installs there is no live table to replace. Create only the
// unhooked chains first; attach input/forward in one final transaction after
// all sets have been filled and independently checked. Never flush a live set.
fn bootstrap(s: &State, bans: &[Ban], previous: Option<u16>) -> Result<()> {
    let rules = definition(s, false, previous)?;
    let (prefix, hooks) = rules
        .split_once("chain input_guard {")
        .context("missing input hook")?;
    commit(&format!("{prefix}}}\n"))?;
    let activate = || -> Result<()> {
        for (name, entries) in groups(s) {
            let nets = members(&name, entries);
            for v in [4, 6] {
                for (set, part) in partitions(s, &format!("{name}{v}"), &nets, v) {
                    let interval = !name.ends_with("ip");
                    let items = if interval {
                        ranges(part, v == 4)
                    } else {
                        part.iter()
                            .map(|n| {
                                let addr = scalar(n.addr());
                                (addr, addr)
                            })
                            .collect::<Vec<_>>()
                    };
                    netlink::populate(&set, v == 4, interval, &items)?;
                }
            }
        }
        own()?;
        ensure!(
            consistent_members(|| static_matches(s))?,
            "inactive set verification failed"
        );
        let activation = format!("table inet {TABLE} {{\nchain input_guard {{{hooks}");
        commit_timed(activation, bans)
    };
    if let Err(e) = activate() {
        remove().context("could not clear incomplete inactive table")?;
        return Err(e);
    }
    Ok(())
}
// nft takes relative timeouts. A large ruleset or a slow boot can take
// seconds even in check mode. Recompute from absolute deadlines before
// submitting, without re-rendering the static part of the transaction.
fn commit_timed(mut data: String, bans: &[Ban]) -> Result<()> {
    let base = data.len();
    for check in [true, false] {
        data.truncate(base);
        for b in bans.iter().filter(|b| b.until > now()) {
            data += &insert(b)?;
        }
        submit(&data, check)?;
    }
    Ok(())
}

// Even the real commit can take longer than the TTL verification window.
// Only the writer of a fresh transaction may correct it. Small batches
// use atomic point replacements, larger ones use one dynamic-only replay.
// Ordinary health checks still report drift without modifying anything.
pub(super) fn verify_applied_timers(bans: &[Ban]) -> Result<()> {
    if bans.iter().all(Ban::permanent) || stable_timed(bans)? {
        return Ok(());
    }
    let live = || bans.iter().filter(|b| !b.permanent() && b.until > now());
    if live().count() > 64
        || live().try_for_each(|b| timed(b, true)).is_err()
        || !stable_timed(bans)?
    {
        reconcile(bans)?;
        ensure!(
            stable_timed(bans)?,
            "expiry verification failed after timed set replay"
        );
    }
    Ok(())
}
pub fn apply(s: &mut State, bans: &[Ban]) -> Result<()> {
    apply_ports(s, bans, None)
}
pub fn apply_ports(s: &mut State, bans: &[Ban], previous: Option<u16>) -> Result<()> {
    let active = exists()?;
    if active {
        own()?;
    }
    s.partitions = layout(s);
    if !active
        && s.policy.allow.len()
            + s.policy.block.len()
            + s.feeds.values().map(|f| f.nets.len()).sum::<usize>()
            > PART
    {
        bootstrap(s, bans, previous)?;
    } else {
        let data = render(s, active, previous)?;
        commit_timed(data, bans)?;
    }
    verify_applied_timers(bans)?;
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
    commit_timed(data, bans)
}
#[test]
fn valid_scope() -> Result<()> {
    let mut s = State::default();
    s.policy.asns.clear();
    s.policy.drop_feed = false;
    let x = render(&s, false, None)?;
    assert!(!x.contains("hook forward"));
    assert!(!x.contains("flush ruleset"));
    s.policy.mode = "ssh".into();
    let ssh = render(&s, false, None)?;
    assert!(ssh.contains("tcp dport 22 goto sources"));
    assert!(!ssh.contains("\ngoto sources"));
    assert!(!ssh.contains("hook forward"));
    assert!(render(&s, false, Some(2222))?.contains("tcp dport { 2222, 22 } goto sources"));
    s.policy.mode = "docker".into();
    s.policy.ports = vec![443];
    s.policy.profile = "custom".into();
    s.policy.guard = true;
    s.policy.observe = true;
    let x = render(&s, false, None)?;
    assert!(x.contains("ct original proto-dst { 443 }"));
    assert!(x.contains("counter name observed return"));
    assert!(x.contains("goto forward_sources"));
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
// Validate only the address queried by the caller. The monitor continues
// to audit every member, including entries unrelated to this address.
pub fn ip_status(s: &State, ip: IpAddr) -> Result<&'static str> {
    let st = structure(&db::Head::from_state(s))?;
    if !matches!(st, "observe" | "enforce") {
        return Ok(st);
    }
    let v = if ip.is_ipv4() { 4 } else { 6 };
    for (name, entries) in groups(s) {
        let expected = entries.iter().any(|n| {
            n.contains(&ip)
                && (name.ends_with('_') || name.ends_with("ip") == (*n == IpNet::from(n.addr())))
        });
        let key = format!("{name}{v}");
        let i = s
            .partitions
            .get(&key)
            .map_or(0, |b| b.partition_point(|a| *a <= ip));
        if netlink::contains(&physical(&key, i), ip)? != expected {
            return Ok("static drift");
        }
    }
    Ok(st)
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
// A source is materialized once, even when referenced by many services.
// Set identifiers depend on canonical ordering only, never on user strings.
fn groups(s: &State) -> Vec<(String, &Vec<IpNet>)> {
    let mut groups: Vec<(String, &Vec<IpNet>)> = vec![
        ("block".into(), &s.policy.block),
        ("blockip".into(), &s.policy.block),
        ("allow".into(), &s.policy.allow),
        ("allowip".into(), &s.policy.allow),
    ];
    for (i, f) in s.feeds.values().enumerate() {
        groups.push((format!("feed{i}_"), &f.nets))
    }
    for (i, r) in s.policy.services.iter().enumerate() {
        groups.push((format!("permit{i}_"), &r.allow));
        groups.push((format!("deny{i}_"), &r.block));
    }
    groups
}
fn members(name: &str, entries: &Vec<IpNet>) -> Vec<IpNet> {
    let mut out = raw_members(name, entries);
    if !out.is_sorted_by_key(IpNet::addr) {
        out.sort_unstable_by_key(IpNet::addr);
    }
    out
}
fn raw_members(name: &str, entries: &Vec<IpNet>) -> Vec<IpNet> {
    if name.ends_with('_') {
        return IpNet::aggregate(entries);
    }
    let exact = name.ends_with("ip");
    let out = entries
        .iter()
        .filter(|n| exact == (n.network() == n.broadcast()))
        .copied()
        .collect::<Vec<_>>();
    if exact { out } else { IpNet::aggregate(&out) }
}
fn static_matches(s: &State) -> Result<bool> {
    for (name, entries) in groups(s) {
        let nets = members(&name, entries);
        for v in [4, 6] {
            for (set, part) in partitions(s, &format!("{name}{v}"), &nets, v) {
                if name.ends_with("ip") {
                    let mut expected = part
                        .iter()
                        .filter(|n| n.addr().is_ipv4() == (v == 4))
                        .map(|n| scalar(n.network()))
                        .collect::<Vec<_>>();
                    let mut actual = netlink::dump(&set, |v: &mut Vec<_>, e| v.push(e.addr))?;
                    expected.sort_unstable();
                    actual.sort_unstable();
                    if expected != actual {
                        let duplicates =
                            actual.windows(2).filter(|pair| pair[0] == pair[1]).count();
                        eprintln!(
                            "核验 {name}{v} 时内容不一致，预期 {} 项，读取 {} 项，其中重复 {duplicates} 项",
                            expected.len(),
                            actual.len()
                        );
                        return Ok(false);
                    }
                    continue;
                }
                let expect = ranges(part, v == 4);
                let mut at = 0;
                let mut valid = true;
                // nft may keep adjacent segments independent. Compare the union.
                let mut current: Option<(u128, u128)> = None;
                let mut check = |p| {
                    valid &= expect.get(at) == Some(&p);
                    at += 1;
                };
                intervals(&set, v == 4, |lo, hi, _| {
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
    }
    Ok(true)
}
// Called under the policy writer lock. Recheck an inconsistent read against
// one fixed DB snapshot before diagnosing drift or replaying a timed set.
pub fn stable_timed(bans: &[Ban]) -> Result<bool> {
    consistent_members(|| timed_matches(bans))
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
            valid &= matches!((until, ttl), (Some(i64::MAX), None))
                || matches!((until,ttl),(Some(t),Some(ms)) if (t-now()).abs_diff((ms/1000) as i64)<=2);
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
    let prior = groups(old);
    let updated = groups(next);
    ensure!(prior.len() == updated.len(), "group layout changed");
    for ((name, x), (target, y)) in prior.into_iter().zip(updated) {
        ensure!(name == target, "set layout changed");
        let name = name.as_str();
        if x == y {
            continue;
        }
        let mut a = members(name, x);
        let mut b = members(name, y);
        a.sort_unstable();
        b.sort_unstable();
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
