use crate::*;
const BIN: &str = "/usr/local/sbin/vps-security";
const OLD: &str = "/usr/local/sbin/.vps-security.previous";
const UNIT: &str = "/etc/systemd/system";
const MARK: &str = "# VPS Security 3 managed unit\n";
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
        ("refresh", "refresh"),
        ("monitor", "monitor"),
        ("journal", "listen"),
    ] {
        let kind = if name == "journal" {
            "simple\nRestart=always\nRestartSec=5s\nMemoryMax=96M"
        } else if name == "recovery" {
            "oneshot\nTimeoutStartSec=infinity\nRestart=on-failure\nRestartSec=5s"
        } else {
            "oneshot\nTimeoutStartSec=20min"
        };
        let boot = name == "boot";
        let after = if boot {
            "local-fs.target systemd-sysctl.service soft-reboot-cleanup.service nftables.service ufw.service firewalld.service"
        } else {
            "vps-security-boot.service network.target"
        };
        let ordering = if boot {
            "DefaultDependencies=no\nWants=network-pre.target\nBefore=network-pre.target shutdown.target\nConflicts=shutdown.target\n"
        } else if name == "recovery" {
            "StartLimitIntervalSec=0\nConditionPathExists=/var/lib/vps-security-v3/recover\n"
        } else {
            ""
        };
        let writable = if matches!(name, "recovery" | "boot") {
            " /etc/sysctl.d"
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
        let caps = if network.is_empty() {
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
            "RuntimeDirectory=vps-security-v3\nRuntimeDirectoryMode=0755\nRuntimeDirectoryPreserve=yes\n"
        } else {
            ""
        };
        let cmdline = format!("{BIN} {cmd}");
        let service = format!(
            "{MARK}[Unit]\nDescription=VPS Security {name}\n{ordering}After={after}\nOnFailure=vps-security-failure.service\nConditionPathExists={BIN}\n[Service]\nType={kind}\nExecStart={cmdline}\nNoNewPrivileges=yes\nPrivateTmp=yes\nProtectHome={protect}\nProtectSystem=strict\nReadWritePaths={ROOT}{writable}\nProtectClock=yes\nProtectKernelModules=yes\nProtectKernelLogs=yes\nProtectControlGroups=yes\nRestrictSUIDSGID=yes\nRestrictRealtime=yes\nLockPersonality=yes\nRestrictAddressFamilies=AF_UNIX AF_NETLINK{network}\nCapabilityBoundingSet={caps}\nUMask=0077\n{runtime}{install}"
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
            "OnCalendar=daily\nPersistent=true\nRandomizedDelaySec=10min",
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
    format!("vps-security-{name}")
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
            ctl(&["restart", &u])?;
            ctl(&["is-active", "--quiet", &u])?
        }
    }
    Ok(())
}
pub fn install(db: &Db, rollback: bool) -> Result<Value> {
    ensure!(
        Path::new("/run/systemd/system").exists(),
        "systemd required for installation"
    );
    ensure!(
        capture("nft", &["--version"]).is_some(),
        "install nftables first"
    );
    let _lock = db::lock()?;
    policy::ready(db)?;
    validate_units()?;
    let dest = Path::new(BIN);
    ensure!(!dest.is_symlink(), "unexpected symlink");
    let bytes = if rollback {
        fs::read(OLD)?
    } else {
        fs::read(std::env::current_exe()?)?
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
    let result = (|| -> Result<()> {
        deploy(&bytes, &target)?;
        let changed = old.as_ref().is_some_and(|d| d != &bytes);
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
            db.set("binary", &hash(&bytes))
        })
    })();
    if let Err(e) = result {
        if let Some(data) = &old {
            deploy(data, &current)?;
        } else {
            for f in ENABLED {
                let _ = ctl(&["disable", "--now", &unit(f)]);
            }
            remove_files()?;
        }
        return Err(e);
    }
    Ok(
        json!({"installed":BIN,"configured":db.get::<State>("active")?.is_some(),"sha256":hash(&bytes)}),
    )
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
    let resuming = db.has("maintenance")?;
    if !resuming {
        deployed(db)?;
        if let Some(s) = db.get::<State>("active")? {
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
    for f in [
        "refresh.timer",
        "monitor.timer",
        "journal.service",
        "boot.service",
    ] {
        if Path::new(&format!("{UNIT}/{}", unit(f))).exists() {
            ctl(&["disable", "--now", &unit(f)])?
        }
    }
    for f in ["monitor.service", "refresh.service"] {
        if Path::new(&format!("{UNIT}/{}", unit(f))).exists() {
            ctl(&["stop", &unit(f)])?
        }
    }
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
    db.del("maintenance")?;
    db.del("binary")?;
    let _ = fs::remove_file("/run/vps-security-v3/status.json");
    if purge {
        for name in ["state.db", "state.db-shm", "state.db-wal"] {
            let path = format!("{ROOT}/{name}");
            if Path::new(&path).exists() {
                fs::remove_file(path)?;
            }
        }
    }
    Ok(json!({"removed":true,"data_retained":!purge}))
}
pub fn update(tag: &str) -> Result<Value> {
    ensure!(
        regex::Regex::new(r"^v3\.[0-9]+\.[0-9]+$")?.is_match(tag),
        "expected v3.x.y"
    );
    let version = |s: &str| {
        s.split('.')
            .map(str::parse::<u64>)
            .collect::<std::result::Result<Vec<_>, _>>()
    };
    ensure!(
        version(&tag[1..])? > version(env!("CARGO_PKG_VERSION"))?,
        "update requires a newer release; use rollback for explicit reversal"
    );
    let arch = std::env::consts::ARCH;
    let asset = format!("vps-security-{arch}-linux-musl");
    // Keep each update private until the exact file verified by gh has run.
    // Parallel update commands must not replace one another's downloads.
    let staging = format!("{ROOT}/update-{}-{}", std::process::id(), now());
    let path = format!("{staging}/{asset}");
    let repo = "baispig/vps-security";
    let run = |args: &[&str]| -> Result<()> {
        ensure!(
            Command::new("gh").args(args).status()?.success(),
            "GitHub verification or download failed"
        );
        Ok(())
    };
    ensure!(
        capture(
            "gh",
            &[
                "api",
                &format!("repos/{repo}/releases/tags/{tag}"),
                "--jq",
                ".immutable and (.draft|not) and (.prerelease|not)"
            ]
        )
        .is_some_and(|s| s.trim() == "true"),
        "immutable stable release required"
    );
    let commit = capture(
        "gh",
        &[
            "api",
            &format!("repos/{repo}/commits/{tag}"),
            "--jq",
            ".sha",
        ],
    )
    .context("cannot resolve release commit")?;
    let commit = commit.trim();
    ensure!(
        commit.len() == 40 && commit.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid release commit"
    );
    fs::create_dir(&staging)?;
    let result = (|| -> Result<Value> {
        run(&[
            "release", "download", tag, "--repo", repo, "-p", &asset, "--dir", &staging,
        ])?;
        run(&[
            "attestation",
            "verify",
            &path,
            "--repo",
            repo,
            "--signer-workflow",
            "baispig/vps-security/.github/workflows/release.yml",
            "--source-digest",
            commit,
            "--source-ref",
            &format!("refs/tags/{tag}"),
        ])?;
        fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
        ensure!(
            capture(&path, &["--version"])
                .is_some_and(|s| s.trim() == format!("vps-security {}", &tag[1..])),
            "unexpected version"
        );
        let status = Command::new(&path).arg("install").status()?;
        ensure!(status.success(), "upgrade failed");
        Ok(json!({"updated":tag}))
    })();
    let _ = fs::remove_file(&path);
    let _ = fs::remove_dir(staging);
    result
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
