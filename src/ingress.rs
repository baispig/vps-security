//! A service is an external transport endpoint, never a container or process name.
//! Compilation and explanation consume the same ordered tests.
use crate::*;
use serde::{Deserialize, Serialize};
use std::{fmt, str::FromStr};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Entry {
    pub forward: bool,
    pub udp: bool,
    pub port: u16,
}
impl Entry {
    pub fn proto(self) -> &'static str {
        if self.udp { "udp" } else { "tcp" }
    }
    pub fn covered(self, p: &Policy) -> bool {
        if p.mode == "ssh" {
            return self.ssh(p);
        }
        !self.forward
            || p.services.iter().any(|r| r.entry == self)
            || (!self.udp && p.ports.contains(&self.port))
    }
    pub fn ssh(self, p: &Policy) -> bool {
        !self.forward && !self.udp && self.port == p.ssh_port
    }
}
impl fmt::Display for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}/{}/{}",
            if self.forward { "dnat" } else { "host" },
            self.proto(),
            self.port
        )
    }
}
impl From<Entry> for String {
    fn from(e: Entry) -> Self {
        e.to_string()
    }
}
impl TryFrom<String> for Entry {
    type Error = anyhow::Error;
    fn try_from(s: String) -> Result<Self> {
        s.parse()
    }
}
impl FromStr for Entry {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        let mut fields = s.split('/');
        let forward = matches!(fields.next(), Some("dnat"));
        let udp = matches!(fields.next(), Some("udp"));
        let port = fields.next().and_then(|p| p.parse().ok()).unwrap_or(0);
        let entry = Self { forward, udp, port };
        ensure!(
            port != 0 && s == entry.to_string(),
            "入口格式 host/tcp/443 或 dnat/udp/53，端口 1–65535"
        );
        Ok(entry)
    }
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub entry: Entry,
    #[serde(default)]
    pub skip: Vec<String>,
    #[serde(default)]
    pub allow: Vec<IpNet>,
    #[serde(default)]
    pub block: Vec<IpNet>,
    #[serde(default)]
    pub observe: bool,
}
impl Rule {
    pub fn normalize(&mut self) {
        self.skip.sort_unstable();
        self.skip.dedup();
        for list in [&mut self.allow, &mut self.block] {
            list.sort_unstable();
            list.dedup()
        }
    }
}

pub fn rule_mut(p: &mut Policy, entry: Entry) -> &mut Rule {
    if let Some(i) = p.services.iter().position(|r| r.entry == entry) {
        return &mut p.services[i];
    }
    p.services.push(Rule {
        entry,
        skip: vec![],
        allow: vec![],
        block: vec![],
        observe: false,
    });
    p.services.last_mut().unwrap()
}
pub fn validate(p: &Policy) -> Result<()> {
    ensure!(p.services.len() <= 32, "最多 32 个独立入口");
    let sources = p.sources();
    let mut entries = std::collections::BTreeSet::new();
    let mut count = 0;
    for r in &p.services {
        ensure!(entries.insert(r.entry), "重复入口 {}", r.entry);
        ensure!(
            !r.entry.forward || !matches!(p.mode.as_str(), "host" | "ssh"),
            "请先启用 Docker 或 Podman 转发范围，或移除 {}",
            r.entry
        );
        ensure!(r.entry.port != 0, "invalid service port");
        for name in &r.skip {
            ensure!(
                sources.contains(name),
                "{} 未启用来源 {name}，请检查该入口例外",
                r.entry
            );
        }
        count += r.block.len() + r.allow.len();
        for n in r.block.iter().chain(&r.allow) {
            ensure!(
                n.prefix_len() > 0 && n.trunc() == *n,
                "invalid service CIDR"
            );
        }
        ensure!(
            !r.allow.iter().any(|n| r.block.contains(n)),
            "{} 的局部黑白名单冲突",
            r.entry
        );
    }
    ensure!(count <= 4096, "入口级手工名单总量上限 4096");
    Ok(())
}

#[derive(Clone, Copy)]
pub enum Test {
    Allow,
    LocalAllow(usize),
    Block,
    Manual,
    LocalBlock(usize),
    CountFeed(usize),
    Feed(usize),
    Guard,
    Rate,
}
pub struct PathPolicy {
    pub id: String,
    pub observe: bool,
    pub tests: Vec<Test>,
}
impl PathPolicy {
    pub fn compile(p: &Policy, custom: Option<usize>, forward: bool) -> Self {
        let rule = custom.map(|i| &p.services[i]);
        let id = custom.map(|i| format!("svc{i}")).unwrap_or_else(|| {
            if forward {
                "forward_sources"
            } else {
                "sources"
            }
            .to_string()
        });
        let mut tests = vec![Test::Allow];
        if let Some(i) = custom {
            tests.push(Test::LocalAllow(i));
        }
        tests.extend([Test::Block, Test::Manual]);
        if let Some(i) = custom {
            tests.push(Test::LocalBlock(i));
        }
        for (i, name) in p.sources().iter().enumerate() {
            if !rule.is_some_and(|r| r.skip.contains(name)) {
                tests.push(Test::CountFeed(i));
            }
        }
        for (i, name) in p.sources().iter().enumerate() {
            if !rule.is_some_and(|r| r.skip.contains(name)) && !p.watch_sources.contains(name) {
                tests.push(Test::Feed(i));
            }
        }
        if !forward && rule.is_none_or(|r| r.entry.ssh(p)) {
            // The guard switch controls new penalties. A pause must not
            // silently grant access to a source that is still banned.
            tests.push(Test::Guard);
            if p.rate {
                tests.push(Test::Rate)
            }
        }
        Self {
            id,
            observe: p.observe || rule.is_some_and(|r| r.observe),
            tests,
        }
    }
}
pub fn profiles(p: &Policy) -> Vec<(String, PathPolicy)> {
    let mut items = vec![(
        if p.mode == "ssh" {
            format!("host/tcp/{} (SSH)", p.ssh_port)
        } else {
            "host/default".into()
        },
        PathPolicy::compile(p, None, false),
    )];
    if !p.ports.is_empty() {
        items.push((
            "dnat/tcp/default".into(),
            PathPolicy::compile(p, None, true),
        ));
    }
    for (i, r) in p.services.iter().enumerate() {
        items.push((
            r.entry.to_string(),
            PathPolicy::compile(p, Some(i), r.entry.forward),
        ));
    }
    items
}
pub fn explain(s: &State, bans: &[Ban], ip: IpAddr, entry: Entry) -> Value {
    let p = &s.policy;
    let idx = p.services.iter().position(|r| r.entry == entry);
    let rule = idx.map(|i| &p.services[i]);
    let covered = entry.covered(p);
    let path = PathPolicy::compile(p, idx, entry.forward);
    let matches = |nets: &[IpNet]| {
        nets.iter()
            .filter(|n| n.contains(&ip))
            .copied()
            .collect::<Vec<_>>()
    };
    let allow = matches(&p.allow);
    let block = matches(&p.block);
    let local_allow = rule.map(|r| matches(&r.allow)).unwrap_or_default();
    let local_block = rule.map(|r| matches(&r.block)).unwrap_or_default();
    let at = now();
    let active = bans
        .iter()
        .filter(|b| b.network.contains(&ip) && b.until > at)
        .collect::<Vec<_>>();
    let hit = |kind: &str| active.iter().any(|b| b.kind == kind);
    let sources = p.sources();
    let (matched, excluded): (Vec<_>, Vec<_>) = sources
        .iter()
        .filter(|k| {
            s.feeds
                .get(*k)
                .is_some_and(|f| f.nets.iter().any(|n| n.contains(&ip)))
        })
        .partition(|name| !rule.is_some_and(|r| r.skip.contains(name)));
    let admin = entry.ssh(p) && p.admin == Some(ip);
    let watched = matched
        .iter()
        .copied()
        .filter(|k| p.watch_sources.contains(k))
        .collect::<Vec<_>>();
    let (decision, reason) = if !covered {
        ("outside-scope", "unmanaged")
    } else if admin {
        ("exempt", "ssh-admin")
    } else if entry.ssh(p)
        && !p.ssh_allow.is_empty()
        && !p.ssh_allow.iter().any(|n| n.contains(&ip))
    {
        ("block", "ssh-allow")
    } else {
        path.tests
            .iter()
            .find_map(|t| match *t {
                Test::Allow if !allow.is_empty() => Some(("exempt", "global-allow")),
                Test::LocalAllow(_) if !local_allow.is_empty() => Some(("exempt", "service-allow")),
                Test::Block if !block.is_empty() => Some(("block", "global-block")),
                Test::Manual if hit("manual") => Some(("block", "manual")),
                Test::LocalBlock(_) if !local_block.is_empty() => Some(("block", "service-block")),
                Test::Feed(i) if matched.contains(&&sources[i]) => {
                    Some(("block", sources[i].as_str()))
                }
                Test::Guard if entry.ssh(p) && hit("auto") && !hit("trust") => {
                    Some(("ssh-ban", "auto"))
                }
                Test::Rate if entry.ssh(p) => Some(("rate-limited", "conditional")),
                _ => None,
            })
            .unwrap_or_else(|| {
                watched
                    .first()
                    .map_or(("no-match", "none"), |name| ("observe", name.as_str()))
            })
    };
    let action = match decision {
        "block" | "ssh-ban" if path.observe => "observe",
        "ssh-ban" => "block",
        "rate-limited" if path.observe => "rate-observed",
        _ => decision,
    };
    json!({"decision":decision,"reason":reason,"policy_action":action,"source":ip,"entry":entry,
        "matching_feeds":matched,"observed_feeds":watched,"excluded_feeds":excluded,"observe":path.observe,"covered":covered,
        "forward":entry.forward,"port":entry.port,"protocol":entry.proto(),"matching_block":block,
        "matching_allow":allow,"service_allow":local_allow,"service_block":local_block,
        "management_exemption":admin,"active_entries":active,"generation":s.generation})
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn endpoint_is_canonical() {
        for s in ["host/tcp/22", "dnat/udp/65535"] {
            let e = s.parse::<Entry>().unwrap();
            assert_eq!(e.to_string(), s);
        }
        for s in [
            "host/udp/0",
            "dnat/tcp/65536",
            "bad/tcp/1",
            "host/ssh/22",
            "host/tcp/01",
            "host/tcp/8;",
            "host/tcp/42/",
        ] {
            assert!(s.parse::<Entry>().is_err());
        }
    }
    #[test]
    fn exemptions_are_local() -> Result<()> {
        let mut s = State::default();
        let ip = "192.0.2.5".parse()?;
        for k in s.policy.sources() {
            s.feeds.insert(
                k,
                Feed {
                    nets: vec![],
                    fetched: now(),
                    published: now(),
                    credit: String::new(),
                },
            );
        }
        s.feeds
            .get_mut("AS31898")
            .unwrap()
            .nets
            .push(net("192.0.2.0/24")?);
        s.policy.services.push(Rule {
            entry: "host/tcp/443".parse()?,
            skip: vec!["AS31898".into()],
            allow: vec![],
            block: vec![],
            observe: false,
        });
        s.valid()?;
        let why = |s: &State, key: &str| explain(s, &[], ip, key.parse().unwrap());
        assert_eq!(why(&s, "host/tcp/443")["decision"], "no-match");
        assert_eq!(why(&s, "host/udp/443")["reason"], "AS31898");
        assert_eq!(why(&s, "host/tcp/22")["policy_action"], "block");
        assert_eq!(why(&s, "dnat/tcp/443")["covered"], false);
        s.feeds
            .get_mut("DROP4")
            .unwrap()
            .nets
            .push(net("192.0.2.5")?);
        assert_eq!(why(&s, "host/tcp/443")["reason"], "DROP4");
        s.policy.services[0].observe = true;
        assert_eq!(why(&s, "host/tcp/443")["policy_action"], "observe");
        s.policy.services.push(s.policy.services[0].clone());
        assert!(s.valid().is_err());
        Ok(())
    }
}
