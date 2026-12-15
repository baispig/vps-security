use crate::*;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, net::IpAddr};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    pub language: String,
    pub profile: String,
    pub mode: String,
    pub ports: Vec<u16>,
    pub services: Vec<ingress::Rule>,
    pub ssh_port: u16,
    pub admin: Option<IpAddr>,
    pub allow: Vec<IpNet>,
    pub block: Vec<IpNet>,
    pub asns: Vec<u32>,
    pub drop_feed: bool,
    pub dshield: bool,
    pub observe: bool,
    pub heal: bool,
    pub rate: bool,
    pub guard: bool,
    pub harden: bool,
    pub ipv6_prefix: u8,
    pub defense: defense::Settings,
    pub watch_sources: Vec<String>,
    pub disabled_drop: Vec<String>,
    pub ssh_allow: Vec<IpNet>,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            language: "zh".into(),
            profile: "light".into(),
            mode: "host".into(),
            ports: vec![],
            services: vec![],
            ssh_port: 22,
            admin: None,
            allow: vec![],
            block: vec![],
            asns: vec![31898],
            drop_feed: true,
            dshield: false,
            observe: false,
            heal: false,
            rate: false,
            guard: false,
            harden: false,
            ipv6_prefix: 128,
            defense: Default::default(),
            watch_sources: vec![],
            disabled_drop: vec![],
            ssh_allow: vec![],
        }
    }
}
pub fn net(s: &str) -> Result<IpNet> {
    let n = if s.contains('/') {
        s.parse()?
    } else {
        IpNet::from(s.parse::<IpAddr>()?)
    };
    ensure!(
        n.prefix_len() > 0 && n == n.trunc(),
        "use a canonical network, not /0"
    );
    Ok(n)
}
pub fn duration(s: &str) -> Result<i64> {
    let (n, u) = s
        .split_at_checked(s.len().saturating_sub(1))
        .context("duration")?;
    let x = n
        .parse::<i64>()?
        .checked_mul(match u {
            "s" => 1,
            "m" => 60,
            "h" => 3600,
            "d" => 86400,
            _ => bail!("use 30m, 1h, 7d"),
        })
        .context("duration overflow")?;
    ensure!((1..=2592000).contains(&x), "valid range 1s..30d");
    Ok(x)
}
pub fn transport_env() -> Option<String> {
    std::env::var("SSH_CONNECTION").ok().or_else(|| {
        let mut pid = std::process::id();
        for _ in 0..40 {
            if let Ok(raw) = fs::read(format!("/proc/{pid}/environ")) {
                for part in raw.split(|b| *b == 0) {
                    if let Some(v) = part.strip_prefix(b"SSH_CONNECTION=") {
                        return String::from_utf8(v.to_vec()).ok();
                    }
                }
            }
            let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
            pid = stat
                .rsplit_once(')')?
                .1
                .split_whitespace()
                .nth(1)?
                .parse()
                .ok()?;
            if pid <= 1 {
                break;
            }
        }
        None
    })
}
pub fn peer() -> Option<(IpAddr, u16)> {
    let s = transport_env()?;
    let v: Vec<_> = s.split_whitespace().collect();
    if v.len() != 4 {
        return None;
    }
    Some((
        v[0].parse::<IpAddr>().ok()?.to_canonical(),
        v[3].parse().ok()?,
    ))
}
impl Policy {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            matches!(self.mode.as_str(), "ssh" | "host" | "docker" | "podman")
                && matches!(self.language.as_str(), "zh" | "en"),
            "invalid mode or language"
        );
        ensure!(
            matches!(
                self.profile.as_str(),
                "light" | "standard" | "strict" | "custom"
            ),
            "invalid profile"
        );
        if self.profile != "custom" {
            let mut declared = Policy::default();
            declared.preset(&self.profile)?;
            ensure!(
                self.switches() == declared.switches(),
                "inconsistent preset"
            );
        }
        ensure!(
            (64..=128).contains(&self.ipv6_prefix),
            "IPv6 scope must be /64 to /128"
        );
        ensure!(
            self.ssh_port > 0 && !self.ports.contains(&0) && self.ports.len() <= 128,
            "invalid ports"
        );
        ensure!(
            matches!(self.mode.as_str(), "host" | "ssh")
                == (self.ports.is_empty() && !self.services.iter().any(|r| r.entry.forward)),
            "SSH and host modes require zero forwarded ports, docker/podman require ports"
        );
        ensure!(
            self.mode != "ssh" || self.services.iter().all(|r| r.entry.ssh(self)),
            "SSH 模式只保护本机 SSH 入口，其他入口请切换保护范围"
        );
        ensure!(
            self.allow.len() + self.block.len() <= 1_000_000,
            "手工黑白名单合计上限 1,000,000 条"
        );
        for n in self.allow.iter().chain(&self.block) {
            ensure!(n.prefix_len() > 0 && n.trunc() == *n, "non-canonical CIDR");
        }
        ensure!(
            self.asns.len() <= 32 && !self.asns.iter().any(|a| *a == 0 || *a == u32::MAX),
            "invalid ASN list"
        );
        self.defense.validate()?;
        ensure!(
            self.ssh_allow.len() <= 128
                && self
                    .ssh_allow
                    .iter()
                    .all(|n| n.trunc() == *n && n.prefix_len() > 0),
            "SSH 来源最多 128 个规范地址或网段"
        );
        ensure!(
            self.disabled_drop
                .iter()
                .all(|s| matches!(s.as_str(), "DROP4" | "DROP6")),
            "invalid DROP selection"
        );
        let active = self.sources();
        ensure!(
            self.watch_sources.iter().all(|s| active.contains(s)),
            "观察来源必须已启用"
        );
        ingress::validate(self)?;
        Ok(())
    }
    // Keep the scalar metadata for the SSH index and change previews without
    // allocating copies of the large address lists.
    pub fn without_lists(&self) -> Self {
        Self {
            language: self.language.clone(),
            profile: self.profile.clone(),
            mode: self.mode.clone(),
            ports: self.ports.clone(),
            services: self.services.clone(),
            ssh_port: self.ssh_port,
            admin: self.admin,
            allow: vec![],
            block: vec![],
            asns: self.asns.clone(),
            drop_feed: self.drop_feed,
            dshield: self.dshield,
            observe: self.observe,
            heal: self.heal,
            rate: self.rate,
            guard: self.guard,
            harden: self.harden,
            ipv6_prefix: self.ipv6_prefix,
            defense: self.defense.clone(),
            watch_sources: self.watch_sources.clone(),
            disabled_drop: self.disabled_drop.clone(),
            ssh_allow: self.ssh_allow.clone(),
        }
    }
    pub fn normalize(&mut self) {
        self.services.sort_unstable_by_key(|r| r.entry);
        for r in &mut self.services {
            r.normalize()
        }

        self.allow.sort_unstable();
        self.allow.dedup();
        self.block.sort_unstable();
        self.block.dedup();
        self.ports.sort_unstable();
        self.ports.dedup();
        self.asns.sort_unstable();
        self.asns.dedup();
        for v in [&mut self.watch_sources, &mut self.disabled_drop] {
            v.sort();
            v.dedup();
        }
        self.ssh_allow = IpNet::aggregate(&self.ssh_allow);
    }
    pub fn switches(&self) -> [bool; 3] {
        [self.rate, self.guard, self.heal]
    }
    pub fn preset(&mut self, level: &str) -> Result<()> {
        ensure!(
            matches!(level, "light" | "standard" | "strict"),
            "light, standard or strict"
        );
        self.profile = level.into();
        self.rate = level != "light";
        self.guard = level == "strict";
        self.heal = level != "light";
        Ok(())
    }
    pub fn trusted(&self, ip: IpAddr) -> bool {
        ip.is_loopback() || self.admin == Some(ip) || self.allow.iter().any(|n| n.contains(&ip))
    }
    pub fn scope(&self, ip: IpAddr) -> IpNet {
        IpNet::new(ip, if ip.is_ipv4() { 32 } else { self.ipv6_prefix })
            .unwrap()
            .trunc()
    }
    pub fn sources(&self) -> Vec<String> {
        let mut names: Vec<_> = self.asns.iter().map(|n| format!("AS{n}")).collect();
        if self.drop_feed {
            names.extend(["DROP4".into(), "DROP6".into()]);
        }
        if self.dshield {
            names.push("DShield".into())
        }
        names.retain(|n| !self.disabled_drop.contains(n));
        names.sort();
        names.dedup();
        names
    }
}
#[derive(Clone, Serialize, Deserialize, Debug, PartialEq)]
pub struct Feed {
    pub fetched: i64,
    pub published: i64,
    pub nets: Vec<IpNet>,
    pub credit: String,
}
#[derive(Default, Clone, Serialize, Deserialize, Debug)]
pub struct State {
    pub policy: Policy,
    pub feeds: BTreeMap<String, Feed>,
    pub stale: Vec<String>,
    pub generation: u64,
    pub kernel: String,
    pub partitions: BTreeMap<String, Vec<IpAddr>>,
}
impl State {
    pub fn digest(&self, base: u64) -> Result<String> {
        let mut hasher = Sha256::new();
        let mut out = std::io::BufWriter::new(&mut hasher);
        serde_json::to_writer(&mut out, &(base, &self.policy, &self.feeds, &self.stale))?;
        out.flush()?;
        drop(out);
        Ok(format!("{:x}", hasher.finalize()))
    }

    pub fn valid(&self) -> Result<()> {
        self.policy.validate()?;
        ensure!(
            self.policy.sources() == self.feeds.keys().cloned().collect::<Vec<_>>(),
            "incomplete feed cache"
        );
        Ok(())
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Ban {
    pub kind: String,
    pub network: IpNet,
    pub until: i64,
}
impl Ban {
    pub fn permanent(&self) -> bool {
        self.kind == "auto" && self.until == i64::MAX
    }
    pub fn set(&self) -> Result<String> {
        ensure!(
            matches!(self.kind.as_str(), "manual" | "auto" | "trust"),
            "unknown ban kind"
        );
        Ok(format!(
            "{}{}",
            self.kind,
            if self.network.addr().is_ipv4() { 4 } else { 6 }
        ))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded() {
        assert!(net("0.0.0.0/0").is_err());
        assert!(net("192.0.2.1/24").is_err());
        assert_eq!(duration("30d").unwrap(), 2592000);
        for s in ["", "31d", "0h", "1", "-1m", "1年"] {
            assert!(duration(s).is_err());
        }
    }
    #[test]
    fn scope() {
        let mut p = Policy {
            ipv6_prefix: 64,
            ..Policy::default()
        };
        assert_eq!(
            p.scope("2001:db8::ff".parse().unwrap()).to_string(),
            "2001:db8::/64"
        );
        p.ports.push(80);
        assert!(p.validate().is_err())
    }
    #[test]
    fn precedence() {
        let mut s = State::default();
        let ip = "192.0.2.5".parse().unwrap();
        s.policy.admin = Some(ip);
        s.policy.block.push(net("192.0.2.0/24").unwrap());
        assert_eq!(
            ingress::explain(
                &s,
                &[],
                ip,
                ingress::Entry {
                    forward: false,
                    udp: false,
                    port: 22
                }
            )["decision"],
            "exempt"
        );
        assert_eq!(
            ingress::explain(
                &s,
                &[],
                ip,
                ingress::Entry {
                    forward: false,
                    udp: false,
                    port: 443
                }
            )["decision"],
            "block"
        );
        assert_eq!(
            ingress::explain(
                &s,
                &[],
                ip,
                ingress::Entry {
                    forward: true,
                    udp: false,
                    port: 443
                }
            )["decision"],
            "outside-scope"
        );
    }
}
