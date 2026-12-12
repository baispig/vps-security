use crate::*;
const BIN: &str = "/usr/local/sbin/vps-security";
const OLD: &str = "/usr/local/sbin/.vps-security.previous";
const UNIT: &str = "/etc/systemd/system";
const MARK: &str = "# VPS Security managed unit\n";
const ENABLED: [&str; 5] = [
    "boot.service",
    "recovery.timer",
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
        } else {
            "oneshot\nTimeoutStartSec=20min"
        };
        let boot = name == "boot";
        let after = if boot {
            "nftables.service ufw.service firewalld.service local-fs.target"
        } else {
            "vps-security-boot.service network.target"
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
            "RuntimeDirectory=vps-security\nRuntimeDirectoryMode=0755\nRuntimeDirectoryPreserve=yes\n"
        } else {
            ""
        };
        let cmdline = format!("{BIN} {cmd}");
        let service = format!(
            "{MARK}[Unit]\nDescription=VPS Security {name}\nAfter={after}\nConditionPathExists={BIN}\n[Service]\nType={kind}\nExecStart={cmdline}\nNoNewPrivileges=yes\nPrivateTmp=yes\nProtectHome={protect}\nProtectSystem=strict\nReadWritePaths={ROOT}\nRestrictAddressFamilies=AF_UNIX AF_NETLINK{network}\nCapabilityBoundingSet={caps}\nUMask=0077\n{runtime}{install}"
        );
        files.push((format!("{name}.service"), service));
    }
    for (name, spec) in [
        (
            "monitor",
            "OnBootSec=1min\nOnUnitActiveSec=1min\nAccuracySec=3s",
        ),
        (
            "recovery",
            "OnBootSec=3s\nOnUnitActiveSec=3s\nAccuracySec=1s",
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
fn deploy(bytes: &[u8]) -> Result<()> {
    fs::create_dir_all("/usr/local/sbin")?;
    atomic(BIN, bytes, 0o755)?;
    fs::set_permissions(BIN, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
    for (name, data) in units() {
        let path = format!("{UNIT}/{}", unit(&name));
        atomic(&path, data.as_bytes(), 0o644)?;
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
    if let Err(e) = deploy(&bytes) {
        if let Some(data) = &old {
            deploy(data)?;
        } else {
            for f in ENABLED {
                let _ = ctl(&["disable", "--now", &unit(f)]);
            }
            remove_files()?;
        }
        return Err(e);
    }
    if let Some(data) = old
        && data != bytes
    {
        atomic(OLD, &data, 0o600)?;
        db.set("previous", &hash(&data))?
    }
    db.set("binary", &hash(&bytes))?;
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
    policy::ready(db)?;
    for f in ENABLED {
        if Path::new(&format!("{UNIT}/{}", unit(f))).exists() {
            ctl(&["disable", "--now", &unit(f)])?
        }
    }
    for f in ["monitor.service", "refresh.service", "recovery.service"] {
        if Path::new(&format!("{UNIT}/{}", unit(f))).exists() {
            ctl(&["stop", &unit(f)])?
        }
    }
    let _lock = db::lock()?;
    policy::ready(db)?;
    if db.get::<State>("active")?.is_some() {
        firewall::remove()?;
    }
    if let Some(b) = db.get::<host::Baseline>("sysctl")? {
        host::transition(&b, false)?;
        db.del("sysctl")?;
    }
    if Path::new(TOKEN).exists() {
        fs::remove_file(TOKEN)?;
    }
    if Path::new(OLD).is_file()
        && db.get::<String>("previous")?.as_ref() == Some(&hash(&fs::read(OLD)?))
    {
        fs::remove_file(OLD)?;
    }
    let mirror = format!("{ROOT}/verified.json");
    if Path::new(&mirror).exists() {
        fs::remove_file(mirror)?;
    }
    if !purge {
        db.detach()?;
    }
    remove_files()?;
    db.del("binary")?;
    let _ = fs::remove_file("/run/vps-security/status.json");
    if purge {
        for name in ["state.db", "state.db-shm", "state.db-wal", "verified.json"] {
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
        regex::Regex::new(r"^v2\.[0-9]+\.[0-9]+$")?.is_match(tag),
        "expected v2.x.y"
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
