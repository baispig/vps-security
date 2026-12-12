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
    let s = capture("ss", &["-H", "-lntu"])?;
    let mut ports = BTreeSet::new();
    for l in s.lines() {
        let items: Vec<_> = l.split_whitespace().collect();
        if items.len() < 5 {
            continue;
        }
        if let Some((addr, port)) = items[4].rsplit_once(':')
            && !addr.starts_with("127.")
            && addr != "[::1]"
            && port.parse::<u16>().is_ok()
        {
            ports.insert(format!("{}/{port}", items[0]));
        }
    }
    Some(ports)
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
            ![23, 2375, 2376, 3306, 5432, 6379, 27017]
                .iter()
                .any(|n| p.contains(&format!("tcp/{n}")))
        }),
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
    let count = checks.values().flatten().count();
    let good = checks.values().filter(|x| **x == Some(true)).count();
    Ok(
        json!({"score":(good*100).checked_div(count),"assessed":count,"total":checks.len(),"checks":checks,"ports":ports,"cached_updates":pending}),
    )
}
fn file_hash(path: &Path) -> Result<Option<String>> {
    use std::{
        io::Read,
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
    let mut data = Vec::new();
    dir.take(2097153).read_to_end(&mut data)?;
    ensure!(data.len() <= 2097152, "file grew during inspection");
    Ok(Some(format!(
        "{:o}:{}:{}",
        info.mode(),
        info.uid(),
        hash(&data)
    )))
}
pub fn inventory() -> Value {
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
                return Some((p, format!("link:{}", target.display())));
            }
            if p.starts_with("/etc/ssh")
                && p.symlink_metadata()
                    .is_ok_and(|m| m.uid() != 0 || m.mode() & 0o022 != 0)
            {
                permissions.push(p.clone())
            }
            let h = match file_hash(&p) {
                Ok(x) => x?,
                Err(e) => {
                    skipped.insert(p, e.to_string());
                    return None;
                }
            };
            Some((p, h))
        })
        .collect();
    json!({"unreadable":skipped,"files":files,"listeners":listeners(),"uid_zero":uid_zero,"permission_review":permissions})
}
pub fn drift(before: &Value, current: &Value) -> Vec<String> {
    let mut changes = vec![];
    for key in ["listeners", "uid_zero", "permission_review", "unreadable"] {
        if before[key] != current[key] {
            changes.push(key.to_owned());
        }
    }
    if let (Some(a), Some(b)) = (before["files"].as_object(), current["files"].as_object()) {
        for k in a.keys().chain(b.keys()).collect::<BTreeSet<_>>() {
            if a.get(k) != b.get(k) {
                changes.push(k.to_string())
            }
        }
    }
    changes
}
pub fn audit(db: &Db, record: bool) -> Result<Value> {
    let current = inventory();
    let changes = db.get::<Value>("baseline")?.map(|a| drift(&a, &current));
    if record {
        db.set("baseline", &current)?;
    }
    Ok(
        json!({"assessment":score(db)?,"services":services(),"changes":changes,"baseline_recorded":record,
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
