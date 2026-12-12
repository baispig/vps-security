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
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            language: "zh".into(),
            profile: "light".into(),
            mode: "host".into(),
            ports: vec![],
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
pub fn peer() -> Option<(IpAddr, u16)> {
    let s = std::env::var("SSH_CONNECTION").ok().or_else(|| {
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
    })?;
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
            matches!(self.mode.as_str(), "host" | "docker" | "podman")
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
            (self.mode == "host") == self.ports.is_empty(),
            "host mode requires zero forwarded ports, docker/podman require ports"
        );
        ensure!(
            self.allow.len() + self.block.len() <= 100000,
            "too many manual entries"
        );
        for n in self.allow.iter().chain(&self.block) {
            ensure!(n.prefix_len() > 0 && n.trunc() == *n, "non-canonical CIDR");
        }
        ensure!(
            self.asns.len() <= 32 && !self.asns.iter().any(|a| *a == 0 || *a == u32::MAX),
            "invalid ASN list"
        );
        ensure!(
            !self.observe || !self.harden,
            "disable hardening in observation mode"
        );
        Ok(())
    }
    pub fn normalize(&mut self) {
        self.allow.sort_unstable();
        self.allow.dedup();
        self.block.sort_unstable();
        self.block.dedup();
        self.ports.sort_unstable();
        self.ports.dedup();
        self.asns.sort_unstable();
        self.asns.dedup();
    }
    pub fn digest(&self, generation: u64) -> Result<String> {
        Ok(hash(&serde_json::to_vec(&(generation, self))?))
    }
    pub fn switches(&self) -> [bool; 5] {
        [self.rate, self.guard, self.harden, self.heal, self.observe]
    }
    pub fn preset(&mut self, level: &str) -> Result<()> {
        ensure!(
            matches!(level, "light" | "standard" | "strict"),
            "light, standard or strict"
        );
        self.profile = level.into();
        self.rate = level != "light";
        self.guard = level == "strict";
        self.harden = self.guard;
        self.heal = level != "light";
        self.observe = false;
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
}
impl State {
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
pub fn explain(s: &State, bans: &[Ban], ip: IpAddr, port: u16, forward: bool) -> Value {
    let p = &s.policy;
    let sources: Vec<_> = s
        .feeds
        .iter()
        .filter(|(_, f)| f.nets.iter().any(|n| n.contains(&ip)))
        .map(|(k, _)| k)
        .collect();
    let hit = |kind: &str| {
        bans.iter()
            .any(|b| b.kind == kind && b.network.contains(&ip) && b.until > now())
    };
    let ssh = !forward && port == p.ssh_port;
    let reason = if forward && !p.ports.contains(&port) {
        "outside-scope"
    } else if p.allow.iter().any(|n| n.contains(&ip)) || (ssh && p.admin == Some(ip)) {
        "exempt"
    } else if p.block.iter().any(|n| n.contains(&ip)) || !sources.is_empty() || hit("manual") {
        "block"
    } else if ssh && p.guard && !hit("trust") && hit("auto") {
        "ssh-ban"
    } else if ssh && p.rate {
        "rate-limited"
    } else {
        "no-match"
    };
    let matching = |nets: &[IpNet]| {
        nets.iter()
            .filter(|n| n.contains(&ip))
            .copied()
            .collect::<Vec<_>>()
    };
    let active = bans
        .iter()
        .filter(|b| b.network.contains(&ip) && b.until > now())
        .collect::<Vec<_>>();
    let matched = matches!(reason, "block" | "ssh-ban");
    let action = if matched && p.observe {
        "observe"
    } else if matched {
        "block"
    } else {
        reason
    };
    json!({"new_tcp":reason,"policy_action":action,"source":ip,"matching_feeds":sources,"observe":p.observe,
        "forward":forward,"port":port,"matching_block":matching(&p.block),"matching_allow":matching(&p.allow),
        "management_exemption":ssh && p.admin==Some(ip),"active_entries":active})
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
        assert_eq!(explain(&s, &[], ip, 22, false)["new_tcp"], "exempt");
        assert_eq!(explain(&s, &[], ip, 443, false)["new_tcp"], "block");
        assert_eq!(explain(&s, &[], ip, 443, true)["new_tcp"], "outside-scope");
    }
}
