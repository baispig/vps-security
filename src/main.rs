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
mod db;
mod firewall;
mod model;
mod netlink;
use db::Db;
use model::*;
const ROOT: &str = "/var/lib/vps-security-v3";
const TOKEN: &str = "/etc/vps-security-v3/telegram.json";
const SYSCTL: &str = "/etc/sysctl.d/94-vps-security-v3.conf";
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
            let data = capture("nft", &["list", "table", "inet", "vps_guard3"]).unwrap();
            assert!(data.contains(addr), "{data}");
            assert_eq!(firewall::status(&s)?, "enforce");
            b.until += 300;
            firewall::timed(&b, true)?;
            b.until = 0;
            firewall::timed(&b, true)?;
        }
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
            }
            assert!(guard::decide(&db, &s.policy, ip, at)?.is_none());
            db.event(at, "failed", &scope.to_string(), 0)?;
            let ban = guard::decide(&db, &s.policy, ip, at)?.context("missing SSH ban")?;
            assert_eq!(ban.network, scope);
            guard::change(&db, &ban)?;
            assert!(firewall::timed_matches(&db.bans()?)?);
            assert!(guard::decide(&db, &s.policy, ip, at)?.is_none());
            guard::change(&db, &Ban { until: 0, ..ban })?;
            assert!(firewall::timed_matches(&db.bans()?)?);
        }
        firewall::remove()?;
        Ok(())
    }
}
mod feeds;
mod guard;
mod host;
mod monitor;
mod policy;
mod service;
mod ui;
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
    json: bool,
    #[arg(long, global = true)]
    lang: Option<String>,
    #[command(subcommand)]
    action: Option<Action>,
}
#[derive(Subcommand)]
enum Action {
    /// Install binary & services only. Use init for first policy.
    Install,
    /// Create initial policy (host/docker/podman/auto)
    Init {
        #[arg(long, default_value = "host")]
        mode: String,
        #[arg(long)]
        offline: bool,
        #[arg(long)]
        observe: bool,
        #[arg(long)]
        heal: bool,
        #[arg(long)]
        safe: bool,
        #[arg(long)]
        ssh_port: Option<u16>,
    },
    /// Print default TOML
    Template,
    /// Inspect a TOML policy without applying
    Plan {
        file: String,
    },
    /// Replace policy using a TOML file (preview unless --commit)
    Apply {
        file: String,
        #[arg(long)]
        commit: bool,
        #[arg(long)]
        safe: bool,
        #[arg(long)]
        accept_dshield: bool,
        #[arg(long)]
        digest: Option<String>,
    },
    Profile {
        level: String,
        #[arg(long)]
        commit: bool,
        #[arg(long)]
        safe: bool,
    },
    /// Modify a manual allow or block list
    List {
        kind: String,
        op: String,
        cidr: String,
        #[arg(long)]
        safe: bool,
    },
    /// Preview reversible host baseline changes, use --commit to stage
    Harden {
        #[arg(value_parser=["on","off"])]
        mode: String,
        #[arg(long)]
        commit: bool,
    },
    Observe {
        #[arg(value_parser=["on","off"])]
        mode: String,
    },
    /// Rotate SSH management exemption to the current login
    Rotate,
    Export,
    Refresh {
        #[arg(long)]
        approve: Option<String>,
    },
    /// Show exact cached CIDR additions and removals before approval
    Candidate {
        source: String,
    },
    Confirm {
        code: String,
    },
    Cancel,
    History,
    Revert {
        id: i64,
        #[arg(long)]
        accept_dshield: bool,
        #[arg(long)]
        commit: bool,
    },
    Ban {
        ip: IpAddr,
        #[arg(long = "for")]
        duration: String,
        #[arg(long)]
        dry_run: bool,
    },
    Unban {
        ip: IpAddr,
        #[arg(long)]
        auto: bool,
    },
    Trust {
        ip: IpAddr,
        #[arg(long = "for", conflicts_with = "revoke")]
        duration: Option<String>,
        #[arg(long)]
        revoke: bool,
    },
    Bans,
    Events,
    Check {
        ip: IpAddr,
        #[arg(long)]
        port: u16,
        #[arg(long)]
        dnat: bool,
    },
    Status,
    Health {
        #[arg(long)]
        repair: bool,
    },
    Score,
    Audit {
        #[arg(long)]
        record: bool,
    },
    Report {
        #[arg(long)]
        date: Option<String>,
    },
    Telegram {
        action: String,
    },
    Menu,
    Update {
        version: String,
    },
    Rollback,
    Uninstall {
        #[arg(long)]
        confirm: bool,
        #[arg(long)]
        purge: bool,
    },
    #[command(hide = true)]
    Worker {
        source: String,
    },
    #[command(hide = true)]
    Boot,
    #[command(hide = true)]
    Tick,
    #[command(hide = true)]
    Listen,
    #[command(hide = true)]
    Monitor,
}
fn policy_change(
    db: &Db,
    old: Option<State>,
    mut p: Policy,
    commit: bool,
    safe: bool,
    accept: bool,
) -> Result<Value> {
    policy::ready(db)?;
    let base = old.as_ref().map_or(0, |s| s.generation);
    p.normalize();
    if !commit {
        return policy::preview(old.as_ref(), &p);
    }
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
        feeds::build(db, p, old.as_ref(), None)?
    };
    policy::stage(db, state, base, false, safe)
}
fn summary(db: &Db) -> Result<Value> {
    let pending = db.get::<policy::Pending>("pending")?;
    let h = if let Some(p) = &pending {
        db::Head::from_state(&p.next)
    } else if db.has("active")? {
        db.head()?
    } else {
        ensure!(
            !db.has("head")? && db.generation()? == 0,
            "inconsistent active state, run health --repair"
        );
        return Ok(json!({"configured":false,"sampled_at":now()}));
    };
    let s = &h.policy;
    let firewall = firewall::structure(&h)?;
    let (drops, obs) = match firewall {
        "enforce" | "observe" => firewall::counters()?,
        _ => (0, 0),
    };
    let mut view = json!({"configured":true,"firewall":firewall,"sampled_at":now(),"boot_id":policy::boot()?,
    "confirmation_code":pending.as_ref().map(|p|&p.confirmation),"pending_until":pending.as_ref().map(|p|p.deadline),"confirmed_generation":db.generation()?,
    "generation":h.generation,"mode":s.mode,"profile":s.profile,"guard":s.guard,"rate":s.rate,"harden":s.harden,"heal":s.heal,"ssh":s.ssh_port,
    "active_entries":db.count_bans()?,"drops_since_reload":drops,"observed_since_reload":obs,
    "feed_count":h.feeds,"stale_count":h.stale,"telegram":Path::new(TOKEN).exists(),"last_deep_check":db.get::<Value>("last-check")?,
    "receipt":db.get::<Value>("receipt")?});
    if pending.is_some() {
        view["phase"] = json!("candidate; SSH decisions queued until confirmation")
    }
    Ok(view)
}
fn execute(db: &Db, act: Action, language: &str) -> Result<Value> {
    use Action::*;
    match act {
        Install => service::install(db, false),
        Rollback => service::install(db, true),
        Update { version } => service::update(&version),
        Uninstall { confirm, purge } => {
            ensure!(confirm, "uninstall requires --confirm");
            service::uninstall(db, purge)
        }
        Init {
            mut mode,
            offline,
            observe,
            heal,
            safe,
            ssh_port,
        } => {
            ensure!(
                db.get::<State>("active")?.is_none(),
                "already initialized; use apply or profile"
            );
            if mode == "auto" {
                mode = if Path::new("/run/docker.sock").exists() {
                    "docker"
                } else if Path::new("/run/podman/podman.sock").exists() {
                    "podman"
                } else {
                    "host"
                }
                .into()
            }
            let mut p = Policy {
                mode,
                observe,
                heal,
                language: language.into(),
                ..Policy::default()
            };
            if observe || heal {
                p.profile = "custom".into();
            }
            if p.mode != "host" {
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
                p.ssh_port = n;
            }
            policy_change(db, None, p, true, safe, false)
        }
        Plan { file } => execute(
            db,
            Apply {
                file,
                commit: false,
                safe: false,
                accept_dshield: false,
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
            let old = db.get::<State>("active")?;
            ensure!(
                old.as_ref().map_or(0, |s| s.generation) == base,
                "stale plan; export and review again"
            );
            if let Some((ip, port)) = peer() {
                p.admin = Some(ip);
                p.ssh_port = port;
            }
            p.normalize();
            if commit {
                ensure!(
                    digest.as_deref() == Some(p.digest(base)?.as_str()),
                    "use plan first; missing or mismatched --digest"
                )
            }
            policy_change(db, old, p, commit, safe, accept_dshield)
        }
        Profile {
            level,
            commit,
            safe,
        } => {
            let old = db.state()?;
            let mut p = old.policy.clone();
            p.preset(&level)?;
            policy_change(db, Some(old), p, commit, safe, false)
        }
        Rotate => {
            let (ip, port) = peer().context("use an SSH login")?;
            let old = db.state()?;
            let mut p = old.policy.clone();
            p.admin = Some(ip);
            p.ssh_port = port;
            policy_change(db, Some(old), p, true, true, false)
        }
        Harden { mode, commit } => {
            let old = db.state()?;
            let mut p = old.policy.clone();
            p.harden = mode == "on";
            p.profile = "custom".into();
            policy_change(db, Some(old), p, commit, false, false)
        }
        Observe { mode } => {
            let old = db.state()?;
            let mut p = old.policy.clone();
            p.observe = mode == "on";
            p.profile = "custom".into();
            policy_change(db, Some(old), p, true, false, false)
        }
        List {
            kind,
            op,
            cidr,
            safe,
        } => {
            let old = db.state()?;
            let mut p = old.policy.clone();
            let entry = net(&cidr)?;
            let list = match kind.as_str() {
                "allow" => &mut p.allow,
                "block" => &mut p.block,
                _ => bail!("allow or block"),
            };
            match op.as_str() {
                "add" => list.push(entry),
                "del" => {
                    ensure!(list.contains(&entry), "no such entry");
                    list.retain(|n| *n != entry)
                }
                _ => bail!("add or del"),
            }
            policy_change(db, Some(old), p, true, safe, false)
        }
        Export => {
            let s = db.state()?;
            println!("{}", config::export(&s.policy, s.generation)?);
            Ok(Value::Null)
        }
        Refresh { approve } => {
            policy::ready(db)?;
            let old = db.state()?;
            let result = feeds::build(db, old.policy.clone(), Some(&old), approve.as_deref())
                .and_then(|s| policy::stage(db, s, old.generation, true, false));
            if result.is_err() {
                db.alert("refresh", "Feed refresh failed; inspect local logs")?;
            }
            result
        }
        Candidate { source } => feeds::inspect(db, &source),
        Confirm { code } => policy::finish(db, "confirm", Some(&code)),
        Cancel => policy::finish(db, "cancel", None),
        History => db.history(),
        Revert {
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
                s.policy.ssh_port = port;
            }
            if !commit {
                return policy::preview(Some(&old), &s.policy);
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
            Ok(json!({"unbanned":ip}))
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
            Ok(json!({"ssh_exception":ip,"seconds":secs}))
        }
        Bans => Ok(json!(db.bans()?)),
        Events => db.events(),
        Check { ip, port, dnat } => {
            let s = if let Some(p) = db.get::<policy::Pending>("pending")? {
                p.next
            } else {
                db.state()?
            };
            Ok(explain(&s, &db.bans()?, ip.to_canonical(), port, dnat))
        }
        Status => summary(db),
        Health { repair } => policy::health(db, repair, false),
        Score => host::score(db),
        Audit { record } => host::audit(db, record),
        Report { date } => {
            if date.is_none() {
                let _l = db::lock()?;
                monitor::sample(db)?;
            }
            monitor::report(db, &date.unwrap_or_else(|| day(now())))
        }
        Telegram { action } => monitor::telegram(db, &action),
        Menu => {
            ui::menu(db, language)?;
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
            if let Ok(mut s) = summary(db) {
                if let Some(fields) = s.as_object_mut() {
                    fields.remove("confirmation_code");
                }
                fs::DirBuilder::new()
                    .recursive(true)
                    .create("/run/vps-security-v3")?;
                atomic(
                    "/run/vps-security-v3/status.json",
                    &serde_json::to_vec(&s)?,
                    0o644,
                )?;
                fs::set_permissions(
                    "/run/vps-security-v3/status.json",
                    fs::Permissions::from_mode(0o644),
                )?;
            }
            Ok(v)
        }
        Template | Worker { .. } => unreachable!(),
    }
}
fn entry() -> Result<()> {
    let cli = Cli::parse();
    let act = cli.action.unwrap_or(Action::Menu);
    if let Action::Worker { source } = act {
        return feeds::worker(&source);
    }
    if matches!(act, Action::Template) {
        println!("{}", config::export(&Policy::default(), 0)?);
        return Ok(());
    }
    if unsafe { libc::geteuid() } != 0 {
        if matches!(act, Action::Status) {
            let mut summary: Value = serde_json::from_slice(
                &fs::read("/run/vps-security-v3/status.json").context("no status snapshot yet")?,
            )?;
            let stale = summary["boot_id"] != policy::boot()?
                || !summary["sampled_at"]
                    .as_i64()
                    .is_some_and(|t| (0..=125).contains(&now().saturating_sub(t)));
            summary["expired"] = json!(stale);
            if stale {
                summary["firewall"] = json!("unknown")
            }
            println!("{summary}");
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
    ensure!(
        !Path::new("/var/lib/vps-guard/state.db").exists()
            && !Path::new("/etc/sysctl.d/94-vps-security.conf").exists(),
        "conflicting existing installation; no automatic migration"
    );
    fs::create_dir_all(ROOT)?;
    let info = fs::symlink_metadata(ROOT)?;
    ensure!(
        info.is_dir() && info.uid() == 0 && info.mode() & 0o077 == 0,
        "unsafe state directory"
    );
    let db = Db::open()?;
    if matches!(act, Action::Monitor | Action::Refresh { .. })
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
    if health && out["ok"] == false {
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
