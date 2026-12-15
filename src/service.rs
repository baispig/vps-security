use crate::*;
const BIN: &str = "/usr/local/sbin/vps-security";
const OLD: &str = "/usr/local/sbin/.vps-security.previous";
const UNIT: &str = "/etc/systemd/system";
const MARK: &str = "# VPS Security 6 managed unit\n";
const ENABLED: [&str; 5] = [
    "boot.service",
    "recovery.path",
    "monitor.timer",
    "refresh.timer",
    "journal.service",
];
fn units() -> Vec<(String, String)> {
    let mut files = vec![];
    for (name, cmd) in [
        ("boot", "boot"),
        ("recovery", "tick"),
        ("refresh", "refresh --scheduled"),
        ("monitor", "monitor"),
        ("journal", "listen"),
    ] {
        let kind = if name == "journal" {
            "simple\nRestart=always\nRestartSec=5s\nMemoryMax=96M"
        } else if name == "recovery" {
            "oneshot\nTimeoutStartSec=infinity\nSuccessExitStatus=SIGTERM\nRestart=on-failure\nRestartSec=5s"
        } else {
            "oneshot\nTimeoutStartSec=20min"
        };
        let boot = name == "boot";
        let after = if boot {
            "local-fs.target systemd-sysctl.service soft-reboot-cleanup.service nftables.service ufw.service firewalld.service"
        } else {
            "vps-security-v6-boot.service network.target"
        };
        let ordering = if boot {
            "DefaultDependencies=no\nWants=network-pre.target\nBefore=network-pre.target shutdown.target\nConflicts=shutdown.target\n"
        } else if name == "recovery" {
            "StartLimitIntervalSec=0\nConditionPathExists=/var/lib/vps-security-v6/recover\n"
        } else {
            ""
        };
        let writable = if matches!(name, "recovery" | "boot") {
            " /etc/sysctl.d -/etc/ssh/sshd_config.d"
        } else {
            ""
        };
        let install = if boot || name == "journal" {
            "[Install]\nWantedBy=multi-user.target\n"
        } else {
            ""
        };
        let network = if matches!(name, "refresh" | "monitor") {
            " AF_INET AF_INET6"
        } else {
            ""
        };
        let caps = if name == "monitor" {
            "CAP_NET_ADMIN CAP_SETUID CAP_SETGID CAP_DAC_READ_SEARCH"
        } else if network.is_empty() {
            "CAP_NET_ADMIN"
        } else {
            "CAP_NET_ADMIN CAP_SETUID CAP_SETGID"
        };
        let protect = if name == "monitor" {
            "read-only"
        } else {
            "yes"
        };
        let runtime = if name == "monitor" {
            "RuntimeDirectory=vps-security-v6\nRuntimeDirectoryMode=0755\nRuntimeDirectoryPreserve=yes\n"
        } else {
            ""
        };
        let cmdline = format!("{BIN} {cmd}");
        let service = format!(
            "{MARK}[Unit]\nDescription=VPS Security {name}\n{ordering}After={after}\nOnFailure=vps-security-v6-failure.service\nConditionPathExists={BIN}\n[Service]\nType={kind}\nExecStart={cmdline}\nNoNewPrivileges=yes\nPrivateTmp=yes\nProtectHome={protect}\nProtectSystem=strict\nReadWritePaths={ROOT}{writable}\nProtectClock=yes\nProtectKernelModules=yes\nProtectKernelLogs=yes\nProtectControlGroups=yes\nRestrictSUIDSGID=yes\nRestrictRealtime=yes\nLockPersonality=yes\nRestrictAddressFamilies=AF_UNIX AF_NETLINK{network}\nCapabilityBoundingSet={caps}\nUMask=0077\n{runtime}{install}"
        );
        files.push((format!("{name}.service"), service));
    }
    files.push(("failure.service".into(),format!("{MARK}[Unit]\nDescription=VPS Security independent failure log\n[Service]\nType=oneshot\nDynamicUser=yes\nNoNewPrivileges=yes\nProtectSystem=strict\nExecStart=/usr/bin/echo VPS Security unit failed. Inspect the system log and recovery status.\n")));
    files.push(("recovery.path".into(),format!("{MARK}[Unit]\nDescription=Watch for staged VPS Security changes\n[Path]\nPathExists={ROOT}/recover\n[Install]\nWantedBy=multi-user.target\n")));
    for (name, spec) in [
        (
            "monitor",
            "OnBootSec=1min\nOnUnitActiveSec=1min\nAccuracySec=3s",
        ),
        (
            "refresh",
            "OnBootSec=2min\nOnUnitActiveSec=5min\nRandomizedDelaySec=30s",
        ),
    ] {
        files.push((format!("{name}.timer"),format!("{MARK}[Unit]\nDescription=VPS Security {name}\n[Timer]\n{spec}\n[Install]\nWantedBy=timers.target\n")));
    }
    files
}
fn ctl(args: &[&str]) -> Result<()> {
    ensure!(
        Command::new("systemctl").args(args).status()?.success(),
        "systemctl failed: {args:?}"
    );
    Ok(())
}
fn unit(name: &str) -> String {
    format!("vps-security-v6-{name}")
}
fn validate_units() -> Result<()> {
    for (name, _) in units() {
        let file = format!("{UNIT}/{}", unit(&name));
        let p = Path::new(&file);
        ensure!(
            !p.is_symlink() && (!p.exists() || fs::read_to_string(p)?.starts_with(MARK)),
            "unmanaged systemd unit {file}"
        );
    }
    Ok(())
}
type Units = Vec<(String, String)>;
fn deployed(db: &Db) -> Result<Units> {
    let manifest: Units = db.get("units")?.context("missing installation manifest")?;
    for (name, expected) in &manifest {
        ensure!(
            !name.contains('/') && expected.starts_with(MARK),
            "invalid unit manifest"
        );
        let path = format!("{UNIT}/{}", unit(name));
        ensure!(
            fs::read_to_string(&path)? == *expected,
            "modified systemd unit {path}"
        );
    }
    Ok(manifest)
}
fn deploy(bytes: &[u8], defs: &Units) -> Result<()> {
    fs::create_dir_all("/usr/local/sbin")?;
    atomic(BIN, bytes, 0o755)?;
    fs::set_permissions(BIN, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
    for (name, data) in defs {
        ensure!(
            !name.contains('/') && data.starts_with(MARK),
            "invalid service definition"
        );
        let path = format!("{UNIT}/{}", unit(name));
        atomic(&path, data.as_bytes(), 0o644)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
    }
    ctl(&["daemon-reload"])?;
    for f in ENABLED {
        let u = unit(f);
        ctl(&["enable", &u])?;
        if f != "boot.service" {
            // A failed deployment may need immediate recovery even if repeated
            // admin-initiated switches reached the unit's start limit. Only
            // reset our own unit during an explicit deployment.
            ctl(&["reset-failed", &u])?;
            ctl(&["restart", &u])?;
            ctl(&["is-active", "--quiet", &u])?
        }
    }
    Ok(())
}
// Keep both preimages until the new manifest has been committed. A deployment
// interrupted after a rename must be recoverable without a working network.
const STAGED: &str = "install-staged";
const BACKUPS: [&str; 2] = ["install-current.bin", "install-previous.bin"];
#[derive(serde::Serialize, serde::Deserialize)]
struct Deployment {
    target: String,
    next: Units,
}

fn discard_backups() {
    for file in BACKUPS {
        let _ = fs::remove_file(format!("{ROOT}/{file}"));
    }
}
fn restore(db: &Db) -> Result<()> {
    let Some(stage) = db.get::<Deployment>(STAGED)? else {
        return Ok(());
    };
    let before: Units = db.get("units")?.unwrap_or_default();
    let previous: Option<String> = db.get("binary")?;
    let rollback: Option<String> = db.get("previous")?;
    validate_units()?;
    for (name, _) in units() {
        let path = format!("{UNIT}/{}", unit(&name));
        if Path::new(&path).try_exists()? {
            let content = fs::read_to_string(&path)?;
            ensure!(
                stage
                    .next
                    .iter()
                    .chain(&before)
                    .any(|(key, text)| key == &name && text == &content),
                "服务文件已被其他管理者更改，未覆盖 {path}"
            );
        }
    }
    for (path, allowed) in [
        (BIN, [Some(&stage.target), previous.as_ref()]),
        (OLD, [previous.as_ref(), rollback.as_ref()]),
    ] {
        ensure!(!Path::new(path).is_symlink(), "unexpected symlink");
        if Path::new(path).try_exists()? {
            ensure!(
                allowed.contains(&Some(&hash(&fs::read(path)?))),
                "文件归属改变，拒绝回写 {path}"
            );
        }
    }
    let backup = |i: usize, sha: &str| -> Result<Vec<u8>> {
        let data = fs::read(format!("{ROOT}/{}", BACKUPS[i]))?;
        ensure!(hash(&data) == sha, "安装恢复副本校验失败");
        Ok(data)
    };
    if let Some(sha) = previous {
        let old = backup(0, &sha)?;
        if let Some(sha) = rollback {
            atomic(OLD, &backup(1, &sha)?, 0o600)?;
        } else if Path::new(OLD).try_exists()? {
            fs::remove_file(OLD)?;
        }
        deploy(&old, &before)?;
    } else {
        for f in ENABLED {
            if Path::new(&format!("{UNIT}/{}", unit(f))).exists() {
                ctl(&["disable", "--now", &unit(f)])?;
            }
        }
        remove_files()?;
    }
    db.del(STAGED)?;
    discard_backups();
    Ok(())
}
pub fn recover_install(db: &Db) -> Result<()> {
    let _lock = db::lock()?;
    restore(db)
}
pub fn install(db: &Db, rollback: bool, expected: Option<&str>) -> Result<Value> {
    ensure!(
        Path::new("/run/systemd/system").exists(),
        "systemd required for installation"
    );
    ensure!(
        capture("nft", &["--version"]).is_some(),
        "install nftables first"
    );
    let _lock = db::lock()?;
    restore(db)?;
    policy::ready(db)?;
    validate_units()?;
    let dest = Path::new(BIN);
    if !dest.exists() {
        ensure!(
            !db.has("units")? && !db.has("active")? && !db.has("head")? && !db.has("binary")?,
            "目标状态与安装清单冲突，未接管"
        );
        for (name, _) in units() {
            let file = format!("{UNIT}/{}", unit(&name));
            ensure!(
                fs::symlink_metadata(&file)
                    .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
                "服务文件已存在 {file}，未覆盖"
            );
        }
        for file in [SYSCTL, TOKEN, OLD] {
            ensure!(
                fs::symlink_metadata(file).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
                "安装路径已占用 {file}"
            );
        }
        ensure!(!firewall::exists()?, "同名防火墙表已存在，未接管");
    }
    ensure!(!dest.is_symlink(), "unexpected symlink");
    let bytes = if rollback {
        fs::read(OLD)?
    } else {
        fs::read("/proc/self/exe")?
    };
    let old = if dest.exists() {
        let data = fs::read(dest)?;
        ensure!(
            db.get::<String>("binary")?.as_ref() == Some(&hash(&data)),
            "unmanaged or modified executable"
        );
        Some(data)
    } else {
        None
    };
    if let Some(expected) = expected {
        ensure!(
            old.as_ref().is_some_and(|b| hash(b) == expected),
            "升级期间版本已改变，未替换"
        );
    }
    if rollback {
        ensure!(
            db.get::<String>("previous")?.as_ref() == Some(&hash(&bytes)),
            "unverified rollback binary"
        )
    }
    let current = if old.is_some() { deployed(db)? } else { vec![] };
    let target = if rollback {
        db.get::<Units>("previous-units")?
            .context("missing rollback units")?
    } else {
        units()
    };
    if let Some(data) = &old {
        atomic(&format!("{ROOT}/{}", BACKUPS[0]), data, 0o600)?;
    }
    if let Some(sha) = db.get::<String>("previous")? {
        ensure!(!Path::new(OLD).is_symlink(), "unexpected symlink");
        let data = fs::read(OLD)?;
        ensure!(hash(&data) == sha, "回退副本已变更，未覆盖");
        atomic(&format!("{ROOT}/{}", BACKUPS[1]), &data, 0o600)?;
    } else {
        ensure!(
            !Path::new(OLD).try_exists()? && !Path::new(OLD).is_symlink(),
            "未知回退文件"
        )
    }
    db.set(
        STAGED,
        &Deployment {
            target: hash(&bytes),
            next: target.clone(),
        },
    )?;
    let result = (|| -> Result<()> {
        deploy(&bytes, &target)?;
        let changed = old.as_ref().is_some_and(|d| d != &bytes);
        if changed && db.has("active")? && !rollback {
            // Already under the writer lock. Check the deployed program before
            // committing its identity. A failure redeploys the old units below.
            let s = db.state()?;
            ensure!(
                matches!(firewall::status(&s)?, "observe" | "enforce")
                    && firewall::timed_matches(&db.bans()?)?
                    && db.index_matches(&s)?
                    && db.mirror_data()? == serde_json::to_vec(&s)?,
                "升级后核验失败，恢复原程序和服务"
            );
        }
        if changed {
            atomic(OLD, old.as_deref().context("missing predecessor")?, 0o600)?;
        }
        db.tx(|| {
            if changed {
                db.set(
                    "previous",
                    &hash(old.as_deref().context("missing predecessor")?),
                )?;
                db.set("previous-units", &current)?;
            }
            db.set("units", &target)?;
            db.del(STAGED)?;
            db.set("binary", &hash(&bytes))
        })
    })();
    if let Err(e) = result {
        restore(db)?;
        return Err(e);
    }
    discard_backups();
    Ok(json!({"installed":BIN,"configured":db.active()?.is_some(),"sha256":hash(&bytes)}))
}
fn remove_files() -> Result<()> {
    for (name, _) in units() {
        let path = format!("{UNIT}/{}", unit(&name));
        if Path::new(&path).exists() {
            fs::remove_file(path)?;
        }
    }
    ctl(&["daemon-reload"])?;
    if Path::new(BIN).exists() {
        fs::remove_file(BIN)?;
    }
    Ok(())
}
pub fn uninstall(db: &Db, purge: bool) -> Result<Value> {
    validate_units()?;
    if Path::new(BIN).exists() {
        ensure!(
            db.get::<String>("binary")?.as_ref() == Some(&hash(&fs::read(BIN)?)),
            "binary not managed"
        )
    }
    let _lock = db::lock()?;
    ensure!(!db.has("pending")?, "pending change");
    ensure!(!db.has(STAGED)?, "安装事务未完成，请先恢复");
    discard_backups();
    let resuming = db.has("maintenance")?;
    if !resuming {
        deployed(db)?;
        if let Some(s) = db.active()? {
            ensure!(
                matches!(firewall::status(&s)?, "enforce" | "observe" | "missing"),
                "unexpected firewall state"
            );
        }
    }
    let baseline = db.get::<host::Baseline>("sysctl")?.unwrap_or_default();
    host::plan(&baseline, false)?;
    db.set("maintenance", &"uninstall")?;
    // Preflight is complete. Keep the recovery watcher until every other unit
    // has stopped. If interrupted, repeating uninstall resumes the journal.
    // Stop timer triggers and their workers in one transaction. In
    // particular, don't let another monitor start between daemon reloads.
    let control_managed = |args: &[&str], names: &[&str]| -> Result<()> {
        let present = names
            .iter()
            .map(|f| unit(f))
            .filter(|name| Path::new(&format!("{UNIT}/{name}")).exists())
            .collect::<Vec<_>>();
        if !present.is_empty() {
            let mut command = args.to_vec();
            command.extend(present.iter().map(String::as_str));
            ctl(&command)?;
        }
        Ok(())
    };
    control_managed(
        &["stop"],
        &[
            "monitor.timer",
            "refresh.timer",
            "monitor.service",
            "refresh.service",
        ],
    )?;
    control_managed(
        &["disable", "--now"],
        &[
            "monitor.timer",
            "refresh.timer",
            "journal.service",
            "boot.service",
        ],
    )?;
    host::transition(&baseline, &host::Baseline::default())?;
    if db.has("active")? {
        firewall::remove()?;
    }
    if Path::new(&format!("{UNIT}/{}", unit("recovery.path"))).exists() {
        ctl(&["disable", "--now", &unit("recovery.path")])?;
        ctl(&["stop", &unit("recovery.service")])?;
    }
    db.del("sysctl")?;
    if Path::new(TOKEN).exists() {
        fs::remove_file(TOKEN)?;
    }
    if Path::new(OLD).is_file()
        && db.get::<String>("previous")?.as_ref() == Some(&hash(&fs::read(OLD)?))
    {
        fs::remove_file(OLD)?;
    }
    for i in 0..2 {
        let mirror = db::slot(i);
        if Path::new(&mirror).exists() {
            fs::remove_file(mirror)?;
        }
    }
    if !purge {
        db.detach()?;
    }
    remove_files()?;
    db.del("units")?;
    db.del("previous-units")?;
    db.del("previous")?;
    db.del("maintenance")?;
    db.del("binary")?;
    let _ = fs::remove_file("/run/vps-security-v6/status.json");
    if purge {
        for name in [
            "state.db",
            "state.db-shm",
            "state.db-wal",
            "notifications.lock",
            "feeds.lock",
            "netlink.lock",
            "writer.lock",
        ] {
            let path = format!("{ROOT}/{name}");
            if Path::new(&path).exists() {
                fs::remove_file(path)?;
            }
        }
    }
    Ok(json!({"removed":true,"data_retained":!purge}))
}
#[test]
fn service_scope() {
    for (name, s) in units() {
        if name.ends_with(".service") {
            assert!(s.contains("NoNewPrivileges=yes"));
            assert!(s.contains("ProtectSystem=strict"));
        }
    }
}
