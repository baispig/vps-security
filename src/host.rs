use crate::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
const BASE: [(&str, i64); 9] = [
    ("fs.protected_hardlinks", 1),
    ("fs.protected_symlinks", 1),
    ("fs.protected_regular", 1),
    ("fs.protected_fifos", 1),
    ("kernel.randomize_va_space", 2),
    ("kernel.kptr_restrict", 2),
    ("kernel.dmesg_restrict", 1),
    ("net.ipv4.tcp_syncookies", 1),
    ("net.ipv4.icmp_echo_ignore_broadcasts", 1),
];
fn key(k: &str) -> String {
    format!("/proc/sys/{}", k.replace('.', "/"))
}
type Settings = BTreeMap<String, i64>;
fn kernel() -> Settings {
    BASE.into_iter()
        .filter_map(|(k, _)| {
            Some((
                k.to_owned(),
                fs::read_to_string(key(k)).ok()?.trim().parse().ok()?,
            ))
        })
        .collect()
}
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Baseline {
    pub before: Settings,
    pub after: Settings,
}
fn render(data: &Settings) -> String {
    let mut out = String::from("# VPS Security managed sysctl\n");
    for (k, v) in data {
        out += &format!("{k} = {v}\n")
    }
    out
}
pub fn plan(old: &Baseline, enable: bool) -> Result<Baseline> {
    let current = kernel();
    let path = Path::new(SYSCTL);
    if path.exists() {
        ensure!(
            !path.is_symlink()
                && !old.after.is_empty()
                && fs::read_to_string(path)? == render(&old.after),
            "sysctl file conflict"
        )
    }
    ensure!(!path.is_symlink(), "unsafe symlink");
    for (k, v) in &old.after {
        ensure!(
            current.get(k) == Some(v) || current.get(k) == old.before.get(k),
            "externally modified sysctl {k}"
        )
    }
    let mut next = Baseline::default();
    if enable {
        ensure!(!current.is_empty(), "no kernel settings available");
        for (k, min) in BASE {
            if let Some(value) = current.get(k)
                && (*value < min || old.after.contains_key(k))
            {
                next.before
                    .insert(k.into(), *old.before.get(k).unwrap_or(value));
                next.after.insert(k.into(), min.max(*value));
            }
        }
    }
    Ok(next)
}
pub fn matches(target: &Baseline) -> bool {
    let current = kernel();
    target.after.iter().all(|(k, v)| current.get(k) == Some(v))
        && (target.after.is_empty()
            || fs::read_to_string(SYSCTL).ok() == Some(render(&target.after)))
}
pub fn transition(old: &Baseline, next: &Baseline) -> Result<()> {
    let current = kernel();
    let path = Path::new(SYSCTL);
    ensure!(!path.is_symlink(), "unsafe sysctl link");
    if path.exists() {
        let existing = fs::read_to_string(path)?;
        ensure!(
            (!old.after.is_empty() && existing == render(&old.after))
                || (!next.after.is_empty() && existing == render(&next.after)),
            "sysctl conflict"
        )
    }
    let changes = if next.after.is_empty() {
        &old.before
    } else {
        &next.after
    };
    for (k, v) in changes {
        let orig = old.after.get(k).or_else(|| next.before.get(k));
        ensure!(
            current.get(k) == Some(v) || current.get(k) == orig,
            "sysctl changed outside transaction: {k}"
        );
    }
    let mut touched = vec![];
    let run = (|| -> Result<()> {
        for (k, v) in changes {
            ensure!(BASE.iter().any(|(x, _)| x == k), "unknown sysctl");
            if current.get(k) != Some(v) {
                fs::write(key(k), format!("{v}\n"))?;
                touched.push(k);
                ensure!(
                    fs::read_to_string(key(k))?.trim() == v.to_string(),
                    "sysctl refused {k}"
                );
            }
        }
        if !next.after.is_empty() {
            atomic(SYSCTL, render(&next.after).as_bytes(), 0o644)?
        } else if path.exists() {
            fs::remove_file(path)?;
        }
        Ok(())
    })();
    if let Err(err) = run {
        for k in touched {
            let _ = fs::write(key(k), format!("{}\n", current[k]));
        }
        return Err(err);
    }
    Ok(())
}
pub fn services() -> Vec<String> {
    [
        "docker",
        "podman",
        "firewalld",
        "nftables",
        "fail2ban",
        "ufw",
    ]
    .iter()
    .filter(|name| {
        if **name == "ufw" {
            return fs::read_to_string("/etc/ufw/ufw.conf")
                .map(|v| v.lines().any(|s| s.trim() == "ENABLED=yes"))
                .unwrap_or_else(|_| {
                    capture("ufw", &["status"]).is_some_and(|s| s.starts_with("Status: active"))
                });
        }
        capture("systemctl", &["is-active", "--quiet", name]).is_some()
    })
    .map(|s| s.to_string())
    .collect()
}
pub fn listeners() -> Option<BTreeSet<String>> {
    capture("ss", &["-H", "-lntu"]).map(|raw| parse_listeners(&raw))
}
pub fn exposure(raw: &str) -> &'static str {
    let addr = raw
        .trim_matches(['[', ']'])
        .split('%')
        .next()
        .unwrap_or_default();
    if addr == "*" {
        return "wildcard";
    }
    match addr.parse::<IpAddr>().map(|ip| ip.to_canonical()) {
        Ok(ip) if ip.is_loopback() => "local",
        Ok(ip) if ip.is_unspecified() => "wildcard",
        Ok(IpAddr::V4(ip)) if ip.is_private() || ip.is_link_local() => "private",
        Ok(IpAddr::V6(ip)) if ip.is_unique_local() || ip.is_unicast_link_local() => "private",
        Ok(_) => "external",
        Err(_) => "unknown",
    }
}
fn parse_listeners(raw: &str) -> BTreeSet<String> {
    raw.lines()
        .filter_map(|l| {
            let mut fields = l.split_whitespace();
            let proto = fields.next()?;
            let (addr, port) = fields.nth(3)?.rsplit_once(':')?;
            let port = port.parse::<u16>().ok()?;
            Some(format!("{proto}/{port} {} {addr}", exposure(addr)))
        })
        .collect()
}
fn updates() -> Value {
    if Path::new("/usr/bin/apt-get").exists() {
        let lists = fs::read_dir("/var/lib/apt/lists").ok().is_some_and(|it| {
            it.flatten()
                .any(|e| e.file_name().to_string_lossy().contains("Packages"))
        });
        if lists
            && let Some(text) = capture(
                "apt-get",
                &["-s", "-o", "Debug::NoLocking=true", "dist-upgrade"],
            )
        {
            let entries = text
                .lines()
                .filter(|l| l.starts_with("Inst "))
                .collect::<Vec<_>>();
            return json!({"available":entries.len(),"security_estimate":entries.iter().filter(|x|x.to_lowercase().contains("security")).count()});
        }
    } else if let Some(out) = capture(
        "zypper",
        &[
            "--non-interactive",
            "--no-refresh",
            "--xmlout",
            "list-updates",
        ],
    ) && out.contains("update-list")
    {
        return json!({"available":out.matches("<update ").count(),"security_estimate":capture("zypper",&["--non-interactive","--no-refresh","--xmlout","list-patches","--category","security"]).map(|s|s.matches("<update ").count())});
    }
    Value::Null
}
pub fn score(db: &Db) -> Result<Value> {
    let mut checks = BTreeMap::new();
    let sys = kernel();
    for (k, min) in BASE {
        checks.insert(k, sys.get(k).map(|v| *v >= min));
    }
    let ssh = capture("sshd", &["-T"]);
    for k in [
        "permitrootlogin",
        "passwordauthentication",
        "kbdinteractiveauthentication",
    ] {
        checks.insert(
            k,
            ssh.as_ref().and_then(|s| {
                s.lines()
                    .find_map(|l| l.strip_prefix(&format!("{k} ")).map(|v| v == "no"))
            }),
        );
    }
    let ports = listeners();
    checks.insert(
        "sensitive_ports",
        ports.as_ref().map(|p| {
            ![23, 2375, 2376, 3306, 5432, 6379, 27017].iter().any(|n| {
                p.iter()
                    .any(|s| s.starts_with(&format!("tcp/{n} ")) && !s.contains(" local "))
            })
        }),
    );
    if let Ok(h) = db.head() {
        checks.insert(
            "ssh_guard",
            Some(defense::mode(&h.policy) == "enabled" && defense::journal_active()),
        );
        checks.insert("ssh_rate_limit", Some(h.policy.rate));
    }
    checks.insert("integrity_baseline", Some(db.has("baseline")?));
    checks.insert(
        "untracked_root",
        fs::read_to_string("/etc/passwd").ok().map(|s| {
            !s.lines()
                .any(|l| l.split(':').nth(2) == Some("0") && !l.starts_with("root:"))
        }),
    );
    checks.insert(
        "failed_units",
        capture(
            "systemctl",
            &["list-units", "--state=failed", "--no-legend", "--plain"],
        )
        .map(|s| s.trim().is_empty()),
    );
    let pending = updates();
    checks.insert(
        "cached_updates",
        pending["available"].as_u64().map(|n| n == 0),
    );
    checks.insert(
        "enforcement",
        db.state()
            .ok()
            .and_then(|s| firewall::status(&s).ok())
            .map(|x| x == "enforce"),
    );
    let policy = db.head().ok().map(|h| h.policy);
    if detect_mode("auto") != "host" {
        checks.insert("container_scope", policy.as_ref().map(|p| p.mode != "host"));
    }
    let findings=checks.iter().filter(|(_,v)|**v!=Some(true)).map(|(name,v)|{
        let (level,action)=match *name{
            "container_scope"=>("warning","18 查看发布端口，核对实际 DNAT 路径"),
            "untracked_root"=>("critical","26 核对 UID 0 账号与账号基线"),
            "sensitive_ports"=>("high","查看监听地址及容器发布范围，限制管理入口"),
            "permitrootlogin"|"passwordauthentication"|"kbdinteractiveauthentication"=>("high","核对 SSH 有效配置及公钥登录，再选择加固"),
            "cached_updates"=>("warning","刷新系统软件包索引并核对安全更新"),
            "failed_units"=>("warning","核对失败的 systemd 单元和服务日志"),
            "integrity_baseline"=>("warning","核对文件和公钥后建立可信基线"),
            "enforcement"=>("high","运行健康检查，核对观察状态和防火墙"),
            "ssh_guard"|"ssh_rate_limit"=>("warning","核对 SSH 登录情况与防护等级"),
            _=>("warning","核对当前内核参数与加固预览")
        };
        let (group,evidence,recovery)=match *name{
            "container_scope"=>("容器",json!(policy.as_ref().map(|p|&p.mode)),"16 恢复转发范围"),
            "untracked_root"=>("账号",json!("UID 0"),"控制台核对账号备份和 sudo 权限"),
            "sensitive_ports"=>("网络",json!(ports),"恢复服务监听配置或入口规则"),
            "permitrootlogin"|"passwordauthentication"|"kbdinteractiveauthentication"=>("SSH",json!(ssh.as_ref().and_then(|s|s.lines().find(|l|l.starts_with(&format!("{name} "))))),"12 恢复上次托管配置"),
            "cached_updates"=>("更新",pending.clone(),"升级前准备系统快照"),
            "failed_units"=>("服务",json!(v),"检查 systemctl --failed 并恢复单元配置"),
            "integrity_baseline"=>("完整性",json!(v),"27 比对独立保存的基线"),
            "enforcement"|"ssh_guard"|"ssh_rate_limit"=>("防护策略",json!(v),"33 恢复已核验的策略"),
            _=>("内核",json!(sys.get(*name)),"28 撤销本工具的内核参数")
        };
        json!({"group":group,"recovery":recovery,"check":name,"level":if v.is_none(){"unknown"}else{level},"evidence":evidence,"action":action})
    }).collect::<Vec<_>>();
    let count = checks.values().flatten().count();
    let good = checks.values().filter(|x| **x == Some(true)).count();
    Ok(
        json!({"score":(good*100).checked_div(count),"assessed":count,"total":checks.len(),"checks":checks,"findings":findings,"ports":ports,"cached_updates":pending}),
    )
}
pub fn open_checked(path: &Path) -> Result<Option<fs::File>> {
    use std::{
        os::fd::{AsRawFd, FromRawFd},
        path::Component,
    };
    let mut dir = fs::File::open("/")?;
    let mut parts = path.components().peekable();
    ensure!(parts.next() == Some(Component::RootDir), "nonabsolute");
    while let Some(part) = parts.next() {
        let Component::Normal(name) = part else {
            bail!("invalid path")
        };
        let c = std::ffi::CString::new(name.as_encoded_bytes())?;
        let final_part = parts.peek().is_none();
        let flags = if final_part {
            libc::O_RDONLY | libc::O_NOCTTY | libc::O_NONBLOCK
        } else {
            libc::O_PATH | libc::O_DIRECTORY
        };
        // SAFETY: the parent fd stays open and the component is NUL terminated.
        let fd = unsafe {
            libc::openat(
                dir.as_raw_fd(),
                c.as_ptr(),
                flags | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if fd < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(e.into());
        }
        // SAFETY: take ownership of the new descriptor exactly once.
        dir = unsafe { fs::File::from_raw_fd(fd) };
    }
    let info = dir.metadata()?;
    if info.is_dir() {
        return Ok(None);
    }
    ensure!(
        info.is_file() && info.len() <= 2097152,
        "unsupported or oversized file"
    );
    Ok(Some(dir))
}
fn file_hash(path: &Path, prior: Option<&Value>) -> Result<Option<Value>> {
    use std::io::Read;
    let Some(dir) = open_checked(path)? else {
        return Ok(None);
    };
    let info = dir.metadata()?;
    let signature = json!([
        info.dev(),
        info.ino(),
        info.len(),
        info.ctime(),
        info.ctime_nsec(),
        info.mtime(),
        info.mtime_nsec()
    ]);
    if let Some(cache) = prior.filter(|v| v["stat"] == signature) {
        return Ok(Some(cache.clone()));
    }
    let mut data = Vec::new();
    dir.take(2097153).read_to_end(&mut data)?;
    ensure!(data.len() <= 2097152, "file grew during inspection");
    let mut row = json!({"stat":signature,"mode":format!("{:o}",info.mode()&0o7777),"uid":info.uid(),"gid":info.gid(),"sha256":hash(&data)});
    if path.ends_with("authorized_keys") {
        row["keys"] = json!(key_ids(&data));
    }
    Ok(Some(row))
}
fn key_ids(bytes: &[u8]) -> Vec<String> {
    use base64::{
        Engine,
        engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
    };
    String::from_utf8_lossy(bytes)
        .lines()
        .filter(|s| !s.trim_start().starts_with('#'))
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let kind = fields.find(|f| {
                f.starts_with("ssh-") || f.starts_with("ecdsa-") || f.starts_with("sk-")
            })?;
            let data = STANDARD.decode(fields.next()?).ok()?;
            Some(format!(
                "{kind} SHA256:{}",
                STANDARD_NO_PAD.encode(Sha256::digest(&data))
            ))
        })
        .take(1024)
        .collect()
}
pub fn inventory(cache: Option<&Value>) -> Value {
    let mut paths: Vec<_> = [
        "/etc/passwd",
        "/etc/group",
        "/etc/sudoers",
        "/etc/ssh/sshd_config",
        "/etc/docker/daemon.json",
        "/etc/crontab",
        "/etc/ld.so.preload",
        SYSCTL,
    ]
    .iter()
    .map(std::path::PathBuf::from)
    .collect();
    for dir in [
        "/etc/ssh/sshd_config.d",
        "/etc/sudoers.d",
        "/etc/cron.d",
        "/etc/systemd/system",
        "/var/spool/cron/crontabs",
        "/usr/lib/systemd/system",
    ] {
        if let Ok(entries) = fs::read_dir(dir) {
            for f in entries.flatten() {
                let path = f.path();
                if path.is_dir()
                    && !path.is_symlink()
                    && let Ok(sub) = fs::read_dir(&path)
                {
                    paths.extend(sub.flatten().map(|x| x.path()));
                }
                paths.push(path)
            }
        }
    }
    let mut permissions = vec![];
    let mut uid_zero = vec![];
    for line in fs::read_to_string("/etc/passwd")
        .unwrap_or_default()
        .lines()
    {
        let v: Vec<_> = line.split(':').collect();
        if v.len() < 7 {
            continue;
        }
        let uid = v[2].parse::<u32>().unwrap_or(u32::MAX);
        if uid == 0 {
            uid_zero.push(v[0].to_string());
        }
        if uid != 0 && !(1000..65534).contains(&uid) {
            continue;
        }
        let home = Path::new(v[5]);
        if credentials::valid_name(v[0]) {
            paths.push(credentials::file(v[0]).into());
        }
        if !home.is_absolute() || home.is_symlink() {
            continue;
        }
        let dir = home.join(".ssh");
        if dir.is_symlink() {
            permissions.push(dir);
            continue;
        }
        paths.push(dir.join("authorized_keys"));
        if let Ok(entries) = fs::read_dir(&dir) {
            for path in std::iter::once(dir).chain(entries.flatten().map(|e| e.path())) {
                if path.extension().is_some_and(|e| e == "pub") {
                    continue;
                }
                if let Ok(m) = path.symlink_metadata()
                    && (m.mode() & 0o077 != 0 || m.uid() != uid || m.is_symlink())
                {
                    permissions.push(path)
                }
            }
        }
    }
    if let Ok(entries) = fs::read_dir("/etc/ssh") {
        for path in entries.flatten().map(|e| e.path()) {
            if let Ok(m) = path.symlink_metadata()
                && path.to_string_lossy().ends_with("_key")
                && (m.mode() & 0o077 != 0 || m.uid() != 0)
            {
                permissions.push(path)
            }
        }
    }
    let mut skipped = BTreeMap::new();
    let files: BTreeMap<_, _> = paths
        .into_iter()
        .filter_map(|p| {
            if let Ok(target) = fs::read_link(&p) {
                return Some((p, json!({"symlink":target.display().to_string()})));
            }
            if p.starts_with("/etc/ssh")
                && p.symlink_metadata()
                    .is_ok_and(|m| m.uid() != 0 || m.mode() & 0o022 != 0)
            {
                permissions.push(p.clone())
            }
            let h = match file_hash(&p, cache.and_then(|c| c["files"].get(p.to_str()?))) {
                Ok(x) => x?,
                Err(e) => {
                    skipped.insert(p, e.to_string());
                    return None;
                }
            };
            Some((p, h))
        })
        .collect();
    permissions.sort();
    permissions.dedup();
    json!({"schema":6,"unreadable":skipped,"files":files,"listeners":listeners(),"uid_zero":uid_zero,"permission_review":permissions})
}
pub fn audit(db: &Db, record: bool, digest: Option<String>) -> Result<Value> {
    let current = inventory(None);
    let previous = db.get::<Value>("baseline")?;
    let changes = previous.as_ref().map(|a| integrity::diff(a, &current));
    let token = integrity::review_token(&previous, &current)?;
    if record {
        let _l = db::lock()?;
        policy::ready(db)?;
        ensure!(
            digest.as_deref() == Some(token.as_str()) && previous == db.get("baseline")?,
            "先审阅 audit 的结果，再带 --digest 提交，期间基线和文件不能变动"
        );
        ensure!(
            current["listeners"].is_array()
                && !current["uid_zero"].as_array().is_none_or(|a| a.is_empty()),
            "无法核对端口或账号，未保存基线"
        );
        db.tx(|| {
            db.set("baseline", &current)?;
            db.del("drift-key")?;
            incidents::emit(db, 1, "baseline", "host", "已核验并保存完整基线")
        })?;
    }
    Ok(
        json!({"authorized_keys":integrity::keys(&current)["authorized_keys"],"baseline_digest":token,"assessment":score(db)?,"services":services(),"changes":changes,"baseline_recorded":record,
 "unreadable":current["unreadable"],"uid_zero":current["uid_zero"],"permissions":current["permission_review"],
 "disk":capture("df",&["-h","/","/var/log"]),"journal":capture("journalctl",&["--disk-usage"]),
 "load":fs::read_to_string("/proc/loadavg").ok(),"free":capture("free",&["-m"]),
 "ssh_recent":capture("journalctl",&["-q","--no-pager","-o","short-iso","-n","10","-g","^Accepted ","_COMM=sshd","_COMM=sshd-session","_COMM=sshd-auth","_UID=0"]),
 "backend":capture("iptables",&["-V"]), "nftables":capture("nft",&["--version"]),"ipv6":Path::new("/proc/net/if_inet6").exists()}),
    )
}

pub fn hardened() -> bool {
    let sys = kernel();
    BASE.iter()
        .all(|(k, min)| sys.get(*k).is_none_or(|v| v >= min))
}

#[test]
fn listener_addresses_are_part_of_the_identity() {
    let fixture = |addr: &str| parse_listeners(&format!("tcp LISTEN 0 128 {addr}:5432 0.0.0.0:*"));
    for addr in ["0.0.0.0", "[::]", "*", "127.0.0.1"] {
        assert_ne!(fixture(addr), fixture("10.1.2.3"))
    }
    assert_ne!(fixture("[::]"), fixture("0.0.0.0"));
    assert_eq!(exposure("[::1]"), "local");
}
