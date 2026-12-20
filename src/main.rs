use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    net::IpAddr,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    process::Command,
};
mod config;
mod containers;
mod credentials;
mod db;
mod firewall;
mod intel;
mod model;
mod netlink;
mod ssh_auth;
mod ssh_log;
mod web;
use db::Db;
use model::*;
const ROOT: &str = "/var/lib/vps-security-v6";
const TOKEN: &str = "/etc/vps-security-v6/telegram.json";
const SYSCTL: &str = "/etc/sysctl.d/94-vps-security-v6.conf";
fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}
fn hash(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}
fn atomic(path: &str, data: &[u8], mode: u32) -> Result<()> {
    let path = Path::new(path);
    let tmp = path.with_extension(format!("new.{}", std::process::id()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)?;
    let r = (|| -> Result<()> {
        file.write_all(data)?;
        file.sync_all()?;
        fs::rename(&tmp, path)?;
        fs::File::open(path.parent().unwrap())?.sync_all()?;
        Ok(())
    })();
    if r.is_err() {
        let _ = fs::remove_file(tmp);
    }
    r
}
fn capture(program: &str, args: &[&str]) -> Option<String> {
    let out = Command::new("timeout")
        .arg("20")
        .arg(program)
        .args(args)
        .env("LC_ALL", "C")
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).to_string())
}

#[cfg(test)]
mod kernel_tests {
    use super::*;
    #[test]
    #[ignore = "requires a fresh unshared Linux network namespace"]
    fn kernel() -> Result<()> {
        ensure!(
            std::env::var("VPS_ISOLATED").as_deref() == Ok("yes"),
            "isolated namespace only"
        );
        ensure!(!firewall::exists()?, "unexpected table");
        let mut s = State::default();
        s.policy.asns.clear();
        s.policy.drop_feed = false;
        s.policy.profile = "custom".into();
        s.policy.guard = true;
        s.policy.rate = true;
        s.policy.block = vec![net("192.0.2.0/28")?];
        s.policy.mode = "docker".into();
        s.policy.ports = vec![80, 443];
        firewall::apply(&mut s, &[])?;
        assert_eq!(firewall::counters()?, (0, 0));
        for addr in ["192.0.2.44", "2001:db8::42", "2001:db8:20::/64"] {
            let mut b = Ban {
                kind: if addr.ends_with("64") {
                    "auto"
                } else {
                    "manual"
                }
                .into(),
                network: net(addr)?,
                until: now() + 60,
            };
            firewall::timed(&b, false)?;
            let data = capture("nft", &["list", "table", "inet", "vps_guard6"]).unwrap();
            assert!(data.contains(addr), "{data}");
            assert_eq!(firewall::status(&s)?, "enforce");
            b.until += 300;
            firewall::timed(&b, true)?;
            b.until = 0;
            firewall::timed(&b, true)?;
        }
        let mut permanent = Ban {
            kind: "auto".into(),
            network: net("192.0.2.127")?,
            until: i64::MAX,
        };
        firewall::timed(&permanent, false)?;
        assert!(firewall::timed_matches(&[permanent.clone()])?);
        firewall::apply(&mut s, &[permanent.clone()])?;
        assert!(firewall::timed_matches(&[permanent.clone()])?);
        // Simulate a slow full commit. The relative kernel timeout is
        // longer than the deadline retained by the writer.
        let expires = Ban {
            kind: "manual".into(),
            network: net("192.0.2.88")?,
            until: now() + 1800,
        };
        let intended = [permanent.clone(), expires.clone()];
        let late = Ban {
            until: expires.until + 15,
            ..expires.clone()
        };
        firewall::timed(&late, false)?;
        assert!(!firewall::timed_matches(&intended)?);
        firewall::verify_applied_timers(&intended)?;
        assert!(firewall::timed_matches(&intended)?);
        assert_eq!(firewall::status(&s)?, "enforce");
        firewall::timed(
            &Ban {
                until: 0,
                ..expires
            },
            true,
        )?;
        permanent.until = 0;
        firewall::timed(&permanent, true)?;
        let old = s.clone();
        s.policy.allow = vec![net("192.0.2.6")?];
        firewall::patch(&old, &mut s)?;
        assert_eq!(firewall::status(&s)?, "enforce");
        let db = Db::prepare(rusqlite::Connection::open_in_memory()?)?;
        s.policy.ipv6_prefix = 64;
        for src in ["192.0.2.91", "2001:db8:feed::99"] {
            let ip: IpAddr = src.parse()?;
            let at = now();
            let scope = s.policy.scope(ip);
            for _ in 0..4 {
                db.event(at, "failed", &scope.to_string(), 0)?;
                assert!(defense::detect(&db, &s.policy, ip, at)?.is_none());
            }
            db.event(at, "failed", &scope.to_string(), 0)?;
            let ban = defense::detect(&db, &s.policy, ip, at)?
                .context("missing SSH ban")?
                .ban;
            assert_eq!(ban.network, scope);
            guard::change(&db, &ban)?;
            assert!(firewall::timed_matches(&db.bans()?)?);
            assert!(defense::detect(&db, &s.policy, ip, at)?.is_none());
            guard::change(&db, &Ban { until: 0, ..ban })?;
            assert!(firewall::timed_matches(&db.bans()?)?);
        }
        guard::test_journal_bans()?;
        firewall::remove()?;
        Ok(())
    }
}
mod defense;
mod feeds;
mod guard;
mod host;
mod incidents;
mod ingress;
mod integrity;
mod menu;
mod monitor;
mod policy;
mod service;
mod ssh_port;
mod ui;
mod update;
use clap::{Parser, Subcommand};
use monitor::day;
use std::os::unix::fs::PermissionsExt;
#[derive(Parser)]
#[command(
    version,
    about = "VPS Security • 主机与容器入站防护",
    disable_help_subcommand = true
)]
struct Cli {
    #[arg(long, global = true)]
    /// 输出机器可读 JSON
    json: bool,
    #[arg(long, global = true)]
    #[arg(value_parser=["zh","en"])]
    lang: Option<String>,
    #[command(subcommand)]
    action: Option<Action>,
}
#[derive(Subcommand)]
enum Action {
    /// 私有 Web 控制台，由 SSH 转发访问 / Private, temporary console
    Web {
        /// Local browser port on the administrator's computer
        #[arg(long,default_value_t=18769,value_parser=clap::value_parser!(u16).range(1024..))]
        port: u16,
        /// Permit previewed temporary IP changes from a verified SSH session
        #[arg(long)]
        manage: bool,
    },
    #[command(hide = true)]
    WebWorker { port: u16 },
    /// 安装程序及 systemd 服务 / Install services
    Install {
        #[arg(long, hide = true)]
        from_digest: Option<String>,
    },
    /// 首次启用防护 / Initialize protection
    Init {
        #[arg(long, default_value = "ssh")]
        mode: String,
        #[arg(long)]
        offline: bool,
        #[arg(long)]
        observe: bool,
        #[arg(long)]
        heal: bool,
        #[arg(long)]
        /// 不自动封禁 SSH 来源，保留限速
        no_auto_ban: bool,
        #[arg(long)]
        /// 强制开启 120 秒确认与回滚
        safe: bool,
        #[arg(long)]
        ssh_port: Option<u16>,
    },
    /// 输出默认策略 / Print default TOML
    Template,
    /// 预览 TOML 文件 / Preview policy
    Plan {
        file: String,
        #[arg(long)]
        accept_dshield: bool,
    },
    /// 导入策略，默认预览 / Apply reviewed TOML
    Apply {
        file: String,
        #[arg(long)]
        /// 应用已预览的变更
        commit: bool,
        #[arg(long)]
        /// 强制开启 120 秒确认与回滚
        safe: bool,
        #[arg(long)]
        accept_dshield: bool,
        #[arg(long)]
        digest: Option<String>,
    },
    /// 切换防护等级 / Choose a preset
    Profile {
        #[arg(value_parser=["light","standard","strict"])]
        level: String,
        #[arg(long)]
        /// 应用已预览的变更
        commit: bool,
        #[arg(long)]
        /// 强制开启 120 秒确认与回滚
        safe: bool,
        #[arg(long)]
        digest: Option<String>,
    },
    /// 批量修改黑白名单 / Edit address lists
    #[command(
        after_help = "示例  vps-security list block add 192.0.2.1 198.51.100.0/24 --preview\n      vps-security list allow del 192.0.2.1"
    )]
    List {
        #[arg(value_parser=["allow","block"])]
        kind: String,
        #[arg(value_parser=["add","del"])]
        op: String,
        #[arg(required = true, value_delimiter = ',')]
        /// 一个或多个 IP / CIDR，可用空格或逗号分隔
        cidr: Vec<String>,
        #[arg(long)]
        entry: Option<ingress::Entry>,
        #[arg(long, help = "仅预览，不应用")]
        preview: bool,
        #[arg(long)]
        digest: Option<String>,
        #[arg(long)]
        /// 强制开启 120 秒确认与回滚
        safe: bool,
    },
    /// 设置容器覆盖范围，默认预览，--commit 生效
    Scope {
        #[arg(value_parser=["ssh","host","docker","podman","auto"])]
        mode: String,
        #[arg(long, value_delimiter = ',')]
        ports: Vec<u16>,
        #[arg(long)]
        commit: bool,
        #[arg(long)]
        digest: Option<String>,
    },
    /// 在现有策略上启用 AS31898 和 DROP，--commit 生效
    Online {
        #[arg(long)]
        commit: bool,
        #[arg(long)]
        digest: Option<String>,
    },
    /// 管理内核加固 / Preview or apply host hardening
    Harden {
        #[arg(value_parser=["on","off"])]
        mode: String,
        #[arg(long)]
        /// 应用已预览的变更
        commit: bool,
        #[arg(long)]
        digest: Option<String>,
    },
    /// 观察开关，off 开始拦截 / Toggle observation
    Observe {
        #[arg(value_parser=["on","off"])]
        mode: String,
        #[arg(long)]
        commit: bool,
        #[arg(long)]
        digest: Option<String>,
    },
    /// 更新 SSH 管理地址 / Rotate SSH exemption
    Rotate,
    /// 双端口切换 OpenSSH / Move SSH after testing a second listener
    SshPort {
        port: u16,
        #[arg(long)]
        commit: bool,
        #[arg(long, requires = "commit")]
        digest: Option<String>,
    },
    /// 导出当前策略 / Export policy
    Export,
    /// 刷新在线名单 / Refresh feeds
    Refresh {
        #[arg(long, hide = true)]
        scheduled: bool,
        #[arg(long)]
        approve: Option<String>,
    },
    /// 查看名单变化 / Inspect a feed change
    Candidate { source: String },
    /// 在新连接确认变更 / Confirm a pending change
    Confirm { code: String },
    /// 撤销待确认变更 / Cancel a pending change
    Cancel,
    /// 查看策略历史 / List policy revisions
    History,
    /// 恢复历史策略 / Restore a revision
    Revert {
        id: i64,
        #[arg(long)]
        accept_dshield: bool,
        #[arg(long)]
        /// 应用已预览的变更
        commit: bool,
        #[arg(long)]
        digest: Option<String>,
    },
    /// 限时封禁 IP / Temporarily block an IP
    Ban {
        ip: IpAddr,
        #[arg(long = "for")]
        duration: String,
        #[arg(long)]
        dry_run: bool,
    },
    /// 解除临时封禁并复核 / Remove a ban and recheck
    Unban {
        ip: IpAddr,
        #[arg(long)]
        auto: bool,
    },
    /// 临时豁免 SSH 自动封禁 / Manage SSH trust
    Trust {
        ip: IpAddr,
        #[arg(long = "for", conflicts_with = "revoke")]
        duration: Option<String>,
        #[arg(long)]
        revoke: bool,
    },
    /// 查看临时规则及自动封禁 / List timed rules and automatic bans
    Bans,
    /// 筛选、审阅或导出安全事件 / Filter, review or export incidents
    Events(incidents::Filter),
    /// 查看容器映射或预览保护 / Inspect published ports or preview DNAT coverage
    Containers {
        #[arg(value_parser=["docker","podman"])]
        engine: Option<String>,
        #[arg(long, requires = "engine")]
        protect: bool,
        #[arg(long,requires_all=["protect","digest"])]
        commit: bool,
        #[arg(long, requires = "commit")]
        digest: Option<String>,
    },
    /// 管理在线来源 / Show feeds or select off, observe, block
    Sources {
        name: Option<String>,
        #[arg(requires = "name")]
        mode: Option<String>,
        #[arg(long,requires_all=["mode","digest"])]
        commit: bool,
        #[arg(long, requires = "commit")]
        digest: Option<String>,
        #[arg(long)]
        accept_dshield: bool,
    },
    /// 查看 SSH 授权公钥指纹 / Inspect authorized SSH keys
    Keys,
    /// SSH 设备与密码 / Manage SSH credentials
    Credentials {
        #[arg(default_value = "status", value_parser=["status","add","migrate","rotate","revoke","password","generate","remind"])]
        action: String,
        #[arg(long)]
        public_key: Option<String>,
        #[arg(long)]
        device: Option<String>,
        #[arg(long)]
        fingerprint: Option<String>,
        #[arg(long)]
        days: Option<u16>,
        #[arg(long)]
        commit: bool,
        #[arg(long, requires = "commit")]
        digest: Option<String>,
    },
    /// 查看分类统计和近期认证 / SSH authentication signals and recent logins
    Logins {
        #[arg(long,default_value_t=20,value_parser=clap::value_parser!(i64).range(1..=500))]
        limit: i64,
    },
    /// 登录加固 / SSH access settings
    SshAccess {
        #[arg(default_value = "status",value_parser=["status","keys","no-root","idle","verbose","log-default","restore","reset"])]
        action: String,
        minutes: Option<u16>,
        #[arg(long)]
        commit: bool,
        #[arg(long, requires = "commit")]
        digest: Option<String>,
    },
    /// 管理 SSH 来源 / List, set CSV networks, or clear with none
    SshAllow {
        networks: Option<String>,
        #[arg(long)]
        commit: bool,
        #[arg(long, requires = "commit")]
        digest: Option<String>,
    },
    /// SSH 自动防御 / recommended | limited | pause | resume | fast | slow | custom
    Defense {
        key: Option<String>,
        value: Option<String>,
        #[arg(long)]
        commit: bool,
        #[arg(long)]
        digest: Option<String>,
    },
    /// Telegram severity threshold
    Notify { level: String },

    /// 按入口设置来源和局部名单，默认预览。无参数列出全部入口
    Service {
        /// host/tcp/443 或 dnat/udp/53
        entry: Option<ingress::Entry>,
        #[arg(
            long,
            value_delimiter = ',',
            requires = "entry",
            conflicts_with = "remove"
        )]
        skip: Option<Vec<String>>,
        #[arg(long,requires="entry",conflicts_with="remove",value_parser=["on","off"])]
        observe: Option<String>,
        #[arg(long, requires = "entry")]
        remove: bool,
        #[arg(long, requires = "entry")]
        commit: bool,
        #[arg(long, requires = "commit")]
        digest: Option<String>,
    },
    /// 诊断可见来源、端口和协议 / Explain an ingress decision
    Check {
        ip: IpAddr,
        #[arg(long, default_value_t = 443)]
        port: u16,
        #[arg(long)]
        dnat: bool,
        #[arg(long)]
        udp: bool,
        #[arg(long)]
        compare: bool,
    },
    /// 快速查看状态 / Show status
    Status,
    /// 核验实际规则及来源 / Verify deployed protection
    Health {
        #[arg(long)]
        repair: bool,
    },
    /// 查看安全评分 / Show assessment
    Score,
    /// 巡检系统 / Audit host
    Audit {
        #[arg(long)]
        record: bool,
        #[arg(long, requires = "record")]
        digest: Option<String>,
    },
    /// 审核、导出、校验文件基线
    Baseline {
        #[arg(long, conflicts_with = "verify")]
        export: Option<String>,
        #[arg(long, requires = "sha256")]
        verify: Option<String>,
        #[arg(long, requires = "verify")]
        sha256: Option<String>,
    },
    /// 查看统计日报 / Show daily report
    Report {
        #[arg(long)]
        date: Option<String>,
    },
    /// 管理 Telegram 通知 / Configure notifications
    Telegram { action: String },
    /// 打开交互菜单 / Open dashboard
    Menu,
    /// 免登录检查或升级稳定版 / Update to stable v6
    Update {
        version: Option<String>,
        #[arg(long, help = "只检查是否有更新")]
        check: bool,
    },
    /// 恢复上一版程序 / Restore previous binary
    Rollback,
    /// 卸载并恢复受管设置 / Remove managed protection
    Uninstall {
        #[arg(long)]
        confirm: bool,
        #[arg(long)]
        purge: bool,
    },
    #[command(hide = true)]
    Worker { source: String },
    #[command(hide = true)]
    VerifyBuild { tag: String, commit: String },
    #[command(hide = true)]
    Boot,
    #[command(hide = true)]
    Tick,
    #[command(hide = true)]
    Listen,
    #[command(hide = true)]
    Monitor,
}
fn detect_mode(mode: &str) -> String {
    if mode != "auto" {
        return mode.into();
    }
    if Path::new("/run/docker.sock").exists() {
        "docker"
    } else if Path::new("/run/podman/podman.sock").exists() {
        "podman"
    } else {
        "host"
    }
    .into()
}
fn edit_policy(
    db: &Db,
    old: State,
    p: Policy,
    commit: bool,
    safe: bool,
    digest: Option<String>,
) -> Result<Value> {
    policy_change(db, Some(old), p, commit, safe, false, digest)
}
fn preview_change(db: &Db, old: Option<&State>, state: &State, safe: bool) -> Result<Value> {
    let mut doc = policy::preview(old, state)?;
    if safe {
        doc["remote_confirmation"] = json!(true);
    }
    if let Some((ip, port)) = peer() {
        let path = ingress::Entry {
            forward: false,
            udp: false,
            port,
        };
        let effect = ingress::explain(state, &db.bans()?, ip, path);
        doc["management"] =
            json!({"entry":path,"action":effect["policy_action"],"reason":effect["reason"]});
    }
    if old.is_some_and(|s| s.policy.harden) != state.policy.harden {
        let previous: host::Baseline = db.get("sysctl")?.unwrap_or_default();
        let target = host::plan(&previous, state.policy.harden)?;
        doc["sysctl"] = if state.policy.harden {
            json!(target.after)
        } else {
            json!(previous.before)
        };
    }
    Ok(doc)
}
fn policy_change(
    db: &Db,
    old: Option<State>,
    mut p: Policy,
    commit: bool,
    safe: bool,
    accept: bool,
    digest: Option<String>,
) -> Result<Value> {
    policy::ready(db)?;
    let base = old.as_ref().map_or(0, |s| s.generation);
    p.normalize();
    p.validate()?;
    if p.dshield && !accept && !old.as_ref().is_some_and(|s| s.policy.dshield) {
        bail!("review DShield noncommercial terms; add --accept-dshield")
    }
    let state = if let Some(prev) = old.as_ref().filter(|s| s.policy.sources() == p.sources()) {
        p.validate()?;
        State {
            policy: p,
            ..prev.clone()
        }
    } else {
        let _guard = db::named_lock("feeds")?;
        feeds::build(db, p, old.as_ref(), None)?
    };
    if !commit {
        return preview_change(db, old.as_ref(), &state, safe);
    }
    if let Some(d) = digest {
        ensure!(d == state.digest(base)?, "策略或名单快照已变化，请重新预览");
    }
    policy::stage(db, state, base, false, safe)
}
fn summary(db: &Db) -> Result<Value> {
    let pending = policy::pending_summary(db)?;
    let h = if let Some(p) = &pending {
        db::Head::from_state(&p.next)
    } else if db.has("active")? {
        db.head()?
    } else {
        ensure!(
            !db.has("head")? && db.generation()? == 0,
            "inconsistent active state, run health --repair"
        );
        return Ok(
            json!({"configured":false,"sampled_at":now(),"verification":"unconfigured",
            "retry":feeds::soonest(db)?,"source_errors":feeds::retries(db)?,"prefetched":db.has("prefetched")?}),
        );
    };
    let s = &h.policy;
    let firewall = firewall::structure(&h)?;
    let mut counts = serde_json::Map::new();
    let mut source_hits = json!({});
    let (drops, obs) = if matches!(firewall, "enforce" | "observe") {
        let map = netlink::packet_counts()?;
        for (i, name) in s.sources().iter().enumerate() {
            source_hits[name] = json!(map.get(&format!("feed_hits_{i}")));
        }
        for (entry, path) in ingress::profiles(s) {
            let n = map
                .get(&format!("count_{}", path.id))
                .context("missing service counter")?;
            counts.insert(
                entry,
                json!({"packets":n,"action":if path.observe{"observe"}else{"drop"}}),
            );
        }
        (
            *map.get("dropped").context("missing drop counter")?,
            *map.get("observed").context("missing observation counter")?,
        )
    } else {
        (0, 0)
    };
    let last = db.get::<Value>("last-check")?.unwrap_or(Value::Null);
    let verification = if !matches!(firewall, "observe" | "enforce") {
        "fault"
    } else if pending.is_some() {
        "pending"
    } else if last["generation"] != h.generation || last["boot_id"] != policy::boot()? {
        "unchecked"
    } else if last["ok"] == false {
        "fault"
    } else if last["ok"] == true
        && last["at"]
            .as_i64()
            .is_some_and(|t| (0..=125).contains(&(now() - t)))
    {
        "verified"
    } else {
        "unchecked"
    };
    let (active_entries, auto_bans, permanent_auto) = db.ban_counts()?;
    let mut view = json!({"configured":true,"firewall":firewall,"sampled_at":now(),"boot_id":policy::boot()?,
    "confirmation_code":pending.as_ref().map(|p|&p.confirmation),"pending_until":pending.as_ref().map(|p|p.deadline),"confirmed_generation":db.generation()?,"ssh_move":pending.as_ref().and_then(|p|p.ssh_move.as_ref()),
    "generation":h.generation,"mode":s.mode,"profile":s.profile,"guard":s.guard,"rate":s.rate,"harden":s.harden,"heal":s.heal,"ssh":s.ssh_port,
    "ssh_pipeline":guard::status(db)?, "ssh_defense":defense::mode(s),"today_failed_utc":db.today_failed()?,
    "auto_bans":auto_bans,"permanent_auto":permanent_auto,"active_entries":active_entries,"drops_since_reload":drops,"observed_since_reload":obs,
    "feed_count":h.feeds,"stale_count":h.stale,"telegram":Path::new(TOKEN).exists(),"last_deep_check":last,"verification":verification,
    "ports":s.ports,"entry_count":s.services.len(),"entry_counters":counts,"sources":s.sources(),"retry":feeds::soonest(db)?,"source_errors":feeds::retries(db)?,
    "next_refresh":db.get::<i64>("next-refresh")?,
    "receipt":db.get::<Value>("receipt")?});
    if pending.is_some() {
        view["phase"] = json!("candidate; collecting events, affected actions on hold")
    }
    view["source_hits"] = source_hits;
    view["watch_sources"] = json!(s.watch_sources);
    view["open_24h"] = json!(incidents::totals(db)?);
    Ok(view)
}
fn diagnose(db: &Db, ip: IpAddr, entry: ingress::Entry, compare: bool) -> Result<Value> {
    let candidate = db.get::<policy::Pending>("pending")?;
    let pending = candidate.is_some();
    let secondary = candidate
        .as_ref()
        .and_then(|p| p.ssh_move.as_ref())
        .map(|m| ingress::Entry {
            forward: false,
            udp: false,
            port: m.from,
        });
    let s = if let Some(p) = candidate {
        p.next
    } else {
        db.for_ip(ip)?
    };
    let bans = db.bans()?;
    // Both listeners share the new SSH path while the move is pending.
    let explain = |path: ingress::Entry| {
        if Some(path) == secondary {
            let mut row = ingress::explain(
                &s,
                &bans,
                ip,
                ingress::Entry {
                    port: s.policy.ssh_port,
                    ..path
                },
            );
            row["entry"] = json!(path);
            row["port"] = json!(path.port);
            row
        } else {
            ingress::explain(&s, &bans, ip, path)
        }
    };
    let mut result = explain(entry);
    if compare {
        use ingress::Entry;
        let mut entries = std::collections::BTreeSet::from([
            entry,
            Entry {
                forward: false,
                udp: false,
                port: s.policy.ssh_port,
            },
            Entry {
                forward: false,
                udp: false,
                port: 443,
            },
        ]);
        entries.extend(secondary);
        entries.extend(s.policy.services.iter().map(|r| r.entry));
        entries.extend(s.policy.ports.iter().map(|port| Entry {
            forward: true,
            udp: false,
            port: *port,
        }));
        result["comparison"] = Value::Array(entries.into_iter().map(explain).collect());
    }
    let actual = if pending {
        firewall::status(&s)
    } else {
        firewall::ip_status(&s, ip)
    };
    result["verification_scope"] = json!(if pending { "full" } else { "address" });
    let ok = matches!(&actual, Ok("observe" | "enforce"))
        && firewall::timed_matches(&bans).unwrap_or(false)
        && !db.has("dirty")?
        && (if pending {
            db.get::<policy::Pending>("pending")?.is_some_and(|p| {
                p.next.generation == s.generation
                    && p.digest == s.digest(s.generation.saturating_sub(1)).unwrap_or_default()
            })
        } else {
            !db.has("pending")? && db.generation()? == s.generation
        });
    result["checked_at"] = json!(now());
    result["kernel"] = json!(actual.unwrap_or("unknown"));
    result["verified"] = json!(ok);
    if !ok && !pending && db.generation()? == s.generation {
        db.set("last-check",&json!({"boot_id":policy::boot()?,"at":now(),"generation":s.generation,"ok":false,"issues":["rule mismatch"]}))?;
    }
    Ok(result)
}
fn execute(db: &Db, act: Action, language: &str) -> Result<Value> {
    use Action::*;
    match act {
        Credentials {
            action,
            public_key,
            device,
            fingerprint,
            days,
            commit,
            digest,
        } => credentials::run(
            db,
            credentials::Request {
                action,
                public_key,
                device,
                fingerprint,
                days,
                commit,
                digest,
            },
        ),
        Web { port, manage } => {
            web::serve(db, port, manage)?;
            Ok(Value::Null)
        }
        WebWorker { .. } => unreachable!(),
        Install { from_digest } => service::install(db, false, from_digest.as_deref()),
        Rollback => service::install(db, true, None),
        Update { version, check } => update::run(db, version.as_deref(), check),
        Uninstall { confirm, purge } => {
            ensure!(confirm, "uninstall requires --confirm");
            service::uninstall(db, purge)
        }
        Init {
            mut mode,
            offline,
            observe,
            heal,
            no_auto_ban,
            safe,
            ssh_port,
        } => {
            ensure!(
                db.active()?.is_none(),
                "already initialized; use apply or profile"
            );
            mode = detect_mode(&mode);
            let mut p = Policy {
                mode,
                observe,
                heal,
                language: language.into(),
                guard: !no_auto_ban,
                ..defense::fresh()
            };
            if !matches!(p.mode.as_str(), "host" | "ssh") {
                p.ports = vec![80, 443];
            }
            if offline {
                p.asns.clear();
                p.drop_feed = false;
            }
            if let Some((ip, port)) = peer() {
                p.admin = Some(ip);
                p.ssh_port = port;
            }
            if let Some(n) = ssh_port {
                ensure!(
                    peer().is_none_or(|(_, port)| port == n),
                    "指定 SSH 端口与当前连接不符，请从目标入口登录"
                );
                p.ssh_port = n;
            }
            if p.mode == "ssh" {
                if p.asns.contains(&31898) {
                    p.watch_sources.push("AS31898".into());
                }
                if peer().is_none() && ssh_port.is_none() {
                    p.observe = true;
                    eprintln!("未识别实际 SSH 端口，暂时只观察。请通过管理连接核实受管入口。");
                }
            }
            policy_change(db, None, p, true, safe, false, None)
        }
        Plan {
            file,
            accept_dshield,
        } => execute(
            db,
            Apply {
                file,
                commit: false,
                safe: false,
                accept_dshield,
                digest: None,
            },
            language,
        ),
        Apply {
            file,
            commit,
            safe,
            accept_dshield,
            digest,
        } => {
            let (mut p, base) = config::load(&file)?;
            let old = db.active()?;
            ensure!(
                old.as_ref().map_or(0, |s| s.generation) == base,
                "stale plan; export and review again"
            );
            if let Some((ip, port)) = peer() {
                p.admin = Some(ip);
                if let Some(active) = &old {
                    ssh_port::current_endpoint(&active.policy, port)?;
                }
                ssh_port::rebind(&mut p, port)?;
            } else {
                p.admin = old.as_ref().and_then(|s| s.policy.admin);
            }
            p.normalize();
            ensure!(!commit || digest.is_some(), "请先预览，提交时指定 --digest");
            policy_change(db, old, p, commit, safe, accept_dshield, digest)
        }
        Profile {
            digest,
            level,
            commit,
            safe,
        } => {
            let old = db.state()?;
            let mut p = old.policy.clone();
            p.preset(&level)?;
            policy_change(db, Some(old), p, commit, safe, false, digest)
        }
        SshPort {
            port,
            digest,
            commit,
        } => ssh_port::run(db, port, digest, commit),
        Rotate => {
            let (ip, port) = peer().context("use an SSH login")?;
            let old = db.state()?;
            let mut p = old.policy.clone();
            p.admin = Some(ip);
            ssh_port::current_endpoint(&old.policy, port)?;
            ssh_port::rebind(&mut p, port)?;
            policy_change(db, Some(old), p, true, true, false, None)
        }
        Harden {
            mode,
            commit,
            digest,
        } => {
            let old = db.state()?;
            let mut p = old.policy.clone();
            p.harden = mode == "on";
            policy_change(db, Some(old), p, commit, false, false, digest)
        }
        Observe {
            mode,
            commit,
            digest,
        } => {
            let old = db.state()?;
            let mut p = old.policy.clone();
            p.observe = mode == "on";
            policy_change(db, Some(old), p, commit, false, false, digest)
        }
        Scope {
            mode,
            ports,
            commit,
            digest,
        } => {
            let old = db.state()?;
            let mut p = old.policy.clone();
            p.mode = detect_mode(&mode);
            p.ports = if !ports.is_empty() {
                ports
            } else if matches!(p.mode.as_str(), "host" | "ssh") {
                vec![]
            } else if p.ports.is_empty() {
                vec![80, 443]
            } else {
                p.ports.clone()
            };
            edit_policy(db, old, p, commit, false, digest)
        }
        Online { commit, digest } => {
            let old = db.state()?;
            let mut p = old.policy.clone();
            if p.mode == "ssh" && !p.asns.contains(&31898) {
                p.watch_sources.push("AS31898".into());
            }
            p.asns.push(31898);
            p.drop_feed = true;
            p.disabled_drop.clear();
            edit_policy(db, old, p, commit, false, digest)
        }
        List {
            kind,
            op,
            cidr,
            entry,
            safe,
            preview,
            digest,
        } => {
            if entry.is_none()
                && cidr.len() == 1
                && let Some(doc) = policy::point_edit(
                    db,
                    &kind,
                    &op,
                    net(&cidr[0])?,
                    preview,
                    safe,
                    digest.as_deref(),
                )?
            {
                return Ok(doc);
            }
            let old = db.state()?;
            let mut p = old.policy.clone();
            let (allow, block) = if let Some(key) = entry {
                let rule = ingress::rule_mut(&mut p, key);
                (&mut rule.allow, &mut rule.block)
            } else {
                (&mut p.allow, &mut p.block)
            };
            let list = match kind.as_str() {
                "allow" => allow,
                "block" => block,
                _ => bail!("allow 或 block"),
            };
            let entries = cidr
                .iter()
                .map(|s| net(s))
                .collect::<Result<std::collections::BTreeSet<_>>>()?;
            match op.as_str() {
                "add" => list.extend(entries),
                "del" => {
                    ensure!(
                        entries.iter().all(|ip| list.binary_search(ip).is_ok()),
                        "有条目不在名单中，整批未改动"
                    );
                    list.retain(|ip| !entries.contains(ip));
                }
                _ => bail!("add 或 del"),
            }
            edit_policy(db, old, p, !preview, safe, digest)
        }
        Export => {
            let s = db.state()?;
            println!("{}", config::export(&s.policy, s.generation)?);
            Ok(Value::Null)
        }
        Refresh { approve, scheduled } => feeds::refresh(db, scheduled, approve.as_deref()),
        Candidate { source } => feeds::inspect(db, &source),
        Confirm { code } => policy::finish(db, "confirm", Some(&code)),
        Cancel => policy::finish(db, "cancel", None),
        History => db.history(),
        Revert {
            digest,
            id,
            commit,
            accept_dshield,
        } => {
            let mut s = db.revision(id)?;
            let old = db.state()?;
            // A policy revision reuses current verified sources whenever possible.
            for (name, current) in &old.feeds {
                if s.feeds.contains_key(name) {
                    s.feeds.insert(name.clone(), current.clone());
                }
            }
            for (name, f) in &s.feeds {
                feeds::validate(name, f, None)?;
            }
            ensure!(
                !commit || !s.policy.dshield || old.policy.dshield || accept_dshield,
                "review DShield terms; use --accept-dshield"
            );
            if let Some((ip, port)) = peer() {
                s.policy.admin = Some(ip);
                ssh_port::current_endpoint(&old.policy, port)?;
                ssh_port::rebind(&mut s.policy, port)?;
            } else {
                ssh_port::rebind(&mut s.policy, old.policy.ssh_port)?;
            }
            if !commit {
                return preview_change(db, Some(&old), &s, true);
            }
            if let Some(d) = digest {
                ensure!(
                    s.digest(old.generation)? == d,
                    "策略或名单快照已变化，请重新预览"
                );
            }
            policy::stage(db, s, old.generation, false, true)
        }
        Ban {
            ip,
            duration: ttl,
            dry_run,
        } => {
            let seconds = duration(&ttl)?;
            guard::manual(db, "manual", ip.to_canonical(), Some(seconds), dry_run)?;
            Ok(json!({"address":ip,"seconds":seconds,"dry_run":dry_run}))
        }
        Unban { ip, auto } => {
            guard::manual(
                db,
                if auto { "auto" } else { "manual" },
                ip.to_canonical(),
                None,
                false,
            )?;
            let mut doc = diagnose(
                db,
                ip.to_canonical(),
                ingress::Entry {
                    port: db.head()?.policy.ssh_port,
                    forward: false,
                    udp: false,
                },
                false,
            )?;
            doc["removed"] = json!(if auto { "auto" } else { "manual" });
            Ok(doc)
        }
        Trust {
            ip,
            duration: ttl,
            revoke,
        } => {
            let secs = if revoke {
                None
            } else {
                Some(duration(&ttl.context("--for or --revoke")?)?)
            };
            guard::manual(db, "trust", ip.to_canonical(), secs, false)?;
            let mut doc = diagnose(
                db,
                ip.to_canonical(),
                ingress::Entry {
                    port: db.head()?.policy.ssh_port,
                    forward: false,
                    udp: false,
                },
                false,
            )?;
            doc["ssh_exception"] = json!(ip);
            doc["seconds"] = json!(secs);
            Ok(doc)
        }
        Bans => Ok(json!(db.bans()?)),
        Events(filter) => incidents::query(db, filter),
        Containers {
            engine,
            protect,
            commit,
            digest,
        } => containers::run(db, engine, protect, commit, digest),
        Sources {
            name,
            mode,
            commit,
            digest,
            accept_dshield,
        } => intel::run(db, name, mode, commit, digest, accept_dshield),
        Logins { limit } => ssh_log::recent(db, limit),
        Keys => integrity::key_review(db),
        SshAccess {
            action,
            minutes,
            commit,
            digest,
        } => ssh_auth::run(db, action, minutes, commit, digest),
        SshAllow {
            networks,
            commit,
            digest,
        } => {
            let old = db.state()?;
            let mut p = old.policy.clone();
            let Some(raw) = networks else {
                return Ok(json!({"ssh_allow":p.ssh_allow,"management":p.admin}));
            };
            p.ssh_allow = if raw == "none" {
                vec![]
            } else {
                raw.split(',')
                    .map(|n| net(n.trim()))
                    .collect::<Result<Vec<_>>>()?
            };
            edit_policy(db, old, p, commit, false, digest)
        }
        Defense {
            key,
            value,
            commit,
            digest,
        } => {
            let Some(key) = key else {
                let pending = db.get::<policy::Pending>("pending")?;
                let p = if let Some(change) = &pending {
                    change.next.policy.without_lists()
                } else {
                    db.head()?.policy
                };
                let (_, auto, permanent) = db.ban_counts()?;
                return Ok(json!({"defense":p.defense,"guard":p.guard,"rate":p.rate,
                "ssh":p.ssh_port,"ssh_defense":defense::mode(&p),"global_observe":p.observe,
                "ssh_observe":defense::observed(&p),"ssh_logging":ssh_auth::logging(),
                "ssh_today":ssh_log::stats(db,&day(now()))?,"journal_active":defense::journal_active(),
                "pending_defense":pending.is_some(),"today_failed_utc":db.today_failed()?,
                "auto_bans":auto,"permanent_auto":permanent,"ipv6_prefix":p.ipv6_prefix}));
            };
            let old = db.state()?;
            let mut p = old.policy.clone();
            defense::configured(&mut p, &key, value.as_deref().unwrap_or(""))?;
            edit_policy(db, old, p, commit, false, digest)
        }
        Notify { level } => {
            let n = incidents::severity(&level)?;
            let _lock = db::named_lock("notifications")?;
            db.set("notify-minimum", &n)?;
            Ok(json!({"notification_level":level}))
        }
        Check {
            ip,
            port,
            dnat,
            udp,
            compare,
        } => {
            ensure!(port > 0, "端口必须大于 0");
            diagnose(
                db,
                ip.to_canonical(),
                ingress::Entry {
                    forward: dnat,
                    udp,
                    port,
                },
                compare,
            )
        }
        Service {
            entry,
            skip,
            observe,
            remove,
            commit,
            digest,
        } => {
            let old = db.state()?;
            let mut p = old.policy.clone();
            let Some(key) = entry else {
                return Ok(
                    json!({"services":p.services,"sources":p.sources(),"ports":p.ports,"mode":p.mode,"observe":p.observe,"generation":old.generation}),
                );
            };
            if remove {
                let i = p
                    .services
                    .iter()
                    .position(|r| r.entry == key)
                    .context("没有该独立入口")?;
                p.services.remove(i);
            } else {
                let r = ingress::rule_mut(&mut p, key);
                if let Some(names) = skip {
                    r.skip = if names == ["none"] { vec![] } else { names };
                }
                if let Some(flag) = observe {
                    r.observe = flag == "on";
                }
            }
            edit_policy(db, old, p, commit, false, digest)
        }
        Status => {
            let mut s = summary(db)?;
            if db.has("install-staged")? {
                s["interrupted_install"] = json!(true);
            }
            Ok(s)
        }
        Health { repair } => {
            if db.has("install-staged")? {
                ensure!(
                    repair,
                    "安装未完成，请运行 health --repair 或重新运行安装程序"
                );
                service::recover_install(db)?;
            }
            policy::health(db, repair, false)
        }
        Score => host::score(db),
        Audit { record, digest } => host::audit(db, record, digest),
        Baseline {
            export,
            verify,
            sha256,
        } => integrity::baseline(db, export, verify, sha256),
        Report { date } => {
            if date.is_none() {
                let _l = db::lock()?;
                monitor::sample(db)?;
            }
            monitor::report(db, &date.unwrap_or_else(|| day(now())))
        }
        Telegram { action } => monitor::telegram(db, &action),
        Menu => {
            menu::menu(db, language)?;
            Ok(Value::Null)
        }
        Boot => policy::finish(db, "boot", None),
        Tick => {
            // Started by recovery.path only while a candidate is outstanding.
            loop {
                let result = policy::finish(db, "tick", None)?;
                if !result.is_null() || !db.has("pending")? {
                    return Ok(result);
                }
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
        }
        Listen => {
            guard::listen(db)?;
            Ok(Value::Null)
        }
        Monitor => {
            let v = monitor::run(db)?;
            if db.has("maintenance")? {
                return Ok(Value::Null);
            }
            if let Ok(mut s) = summary(db) {
                if let Some(fields) = s.as_object_mut() {
                    fields.remove("confirmation_code");
                }
                fs::DirBuilder::new()
                    .recursive(true)
                    .create("/run/vps-security-v6")?;
                atomic(
                    "/run/vps-security-v6/status.json",
                    &serde_json::to_vec(&s)?,
                    0o644,
                )?;
                fs::set_permissions(
                    "/run/vps-security-v6/status.json",
                    fs::Permissions::from_mode(0o644),
                )?;
            }
            Ok(v)
        }
        Template | Worker { .. } | VerifyBuild { .. } => unreachable!(),
    }
}
fn entry() -> Result<()> {
    let cli = Cli::parse();
    let act = cli.action.unwrap_or(Action::Menu);
    if let Action::Credentials { action, .. } = &act
        && matches!(action.as_str(), "generate" | "password")
    {
        ensure!(!cli.json, "密码操作仅支持交互终端");
    }
    if let Action::WebWorker { port } = act {
        return web::worker(port);
    }
    if let Action::VerifyBuild { tag, commit } = act {
        return update::verify_build(&tag, &commit);
    }
    if let Action::Worker { source } = act {
        return feeds::worker(&source);
    }
    if matches!(act, Action::Template) {
        let mut p = defense::fresh();
        p.mode = "ssh".into();
        p.watch_sources.push("AS31898".into());
        println!("{}", config::export(&p, 0)?);
        return Ok(());
    }
    if unsafe { libc::geteuid() } != 0 {
        if matches!(act, Action::Status) {
            let mut summary: Value = serde_json::from_slice(
                &fs::read("/run/vps-security-v6/status.json").context("no status snapshot yet")?,
            )?;
            let stale = summary["boot_id"] != policy::boot()?
                || !summary["sampled_at"]
                    .as_i64()
                    .is_some_and(|t| (0..=125).contains(&now().saturating_sub(t)));
            summary["expired"] = json!(stale);
            if stale {
                summary["firewall"] = json!("unknown");
                summary["verification"] = json!("expired");
            }
            if cli.json {
                println!("{summary}");
            } else {
                ui::display(&summary, cli.lang.as_deref().unwrap_or("zh"));
            }
            ensure!(!stale, "stale status");
            return Ok(());
        }
        bail!("use sudo --preserve-env=SSH_CONNECTION vps-security ...")
    }
    // This is before any threads are created. Use trusted tool search directories.
    unsafe {
        std::env::set_var(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        );
        libc::umask(0o077);
    }
    fs::create_dir_all(ROOT)?;
    let info = fs::symlink_metadata(ROOT)?;
    ensure!(
        info.is_dir() && info.uid() == 0 && info.mode() & 0o077 == 0,
        "unsafe state directory"
    );
    let db = Db::open()?;
    if matches!(act, Action::Monitor)
        && !db.has("active")?
        && !db.has("head")?
        && db.generation()? == 0
    {
        return Ok(());
    }
    if matches!(act, Action::Tick) && !db.has("pending")? {
        let _l = db::lock()?;
        if !db.has("pending")? {
            let _ = fs::remove_file(format!("{ROOT}/recover"));
        }
        return Ok(());
    }
    let language = cli
        .lang
        .or_else(|| db.head().ok().map(|h| h.policy.language))
        .unwrap_or_else(|| "zh".into());
    let health = matches!(act, Action::Health { .. });
    let out = execute(&db, act, &language)?;
    if !out.is_null() {
        if cli.json {
            println!("{}", out)
        } else {
            ui::display(&out, &language)
        }
    }
    if (health && out["ok"] == false) || out.get("skipped").is_some() {
        std::process::exit(2)
    }
    Ok(())
}
fn main() {
    if let Err(e) = entry() {
        eprintln!("vps-security: {e:#}");
        std::process::exit(1)
    }
}
