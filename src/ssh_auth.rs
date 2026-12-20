//! Only manage owned drop-ins. Preserve user keys, vendor config and sudoers.
use crate::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
const DIR: &str = "/etc/ssh/sshd_config.d";
const FILE: &str = "/etc/ssh/sshd_config.d/00-vps-security-access.conf";
#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Options {
    pub keys: bool,
    pub no_root: bool,
    pub idle_minutes: u16,
    pub verbose: bool,
}
impl Options {
    fn encode(&self) -> Result<String> {
        ensure!(
            self.idle_minutes == 0 || (5..=1440).contains(&self.idle_minutes),
            "空闲时限 5–1440 分钟"
        );
        if self == &Self::default() {
            return Ok(String::new());
        }
        let mut s = format!("# vps-security 6 {}\n", serde_json::to_string(self)?);
        if self.verbose {
            s.push_str("LogLevel VERBOSE\n");
        }
        if self.keys {
            s.push_str("PasswordAuthentication no\nKbdInteractiveAuthentication no\nAuthenticationMethods publickey\n")
        }
        if self.no_root {
            s.push_str("PermitRootLogin no\n")
        }
        if self.idle_minutes > 0 {
            s += &format!("ChannelTimeout session={}m\n", self.idle_minutes);
        }
        Ok(s)
    }
}
fn current() -> Result<Options> {
    let d = fs::symlink_metadata(DIR)?;
    ensure!(
        d.is_dir() && d.uid() == 0 && d.mode() & 0o022 == 0,
        "unsafe directory"
    );
    let info = match fs::symlink_metadata(FILE) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Options::default()),
        x => x?,
    };
    ensure!(
        info.is_file()
            && info.nlink() == 1
            && info.uid() == 0
            && info.mode() & 0o077 == 0
            && info.len() <= 1024,
        "unmanaged {FILE}"
    );
    let text = fs::read_to_string(FILE)?;
    let opts: Options = serde_json::from_str(
        text.lines()
            .next()
            .and_then(|l| l.strip_prefix("# vps-security 6 "))
            .context("foreign SSH configuration")?,
    )?;
    ensure!(text == opts.encode()?, "配置已被外部修改，未覆盖 {FILE}");
    Ok(opts)
}
fn write(o: &Options) -> Result<()> {
    let s = o.encode()?;
    if s.is_empty() {
        fs::remove_file(FILE)?;
        fs::File::open(DIR)?.sync_all()?;
        Ok(())
    } else {
        atomic(FILE, s.as_bytes(), 0o600)
    }
}
type Settings = BTreeMap<String, String>;
fn inspect(context: Option<&str>) -> Result<Settings> {
    let mut args = vec!["-T"];
    if let Some(c) = context {
        args.extend(["-C", c]);
    }
    let raw = capture("sshd", &args).context("无法读取 sshd 有效配置")?;
    Ok(raw
        .lines()
        .filter_map(|l| l.split_once(' '))
        .filter(|(k, _)| {
            matches!(
                *k,
                "loglevel"
                    | "fingerprinthash"
                    | "passwordauthentication"
                    | "permitrootlogin"
                    | "pubkeyauthentication"
                    | "kbdinteractiveauthentication"
                    | "authenticationmethods"
                    | "channeltimeout"
                    | "authorizedkeysfile"
                    | "revokedkeys"
                    | "maxauthtries"
                    | "allowusers"
                    | "allowgroups"
                    | "port"
            )
        })
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect())
}
fn describe(settings: &Settings) -> Value {
    let level = settings.get("loglevel").map(|v| v.to_ascii_uppercase());
    let coverage = match (
        settings.get("pubkeyauthentication").map(String::as_str),
        level.as_deref(),
    ) {
        (Some("no"), _) => "disabled",
        (_, Some("VERBOSE" | "DEBUG" | "DEBUG1" | "DEBUG2" | "DEBUG3")) => "detailed",
        (_, Some("INFO")) => "partial",
        (_, Some("ERROR" | "FATAL" | "QUIET")) => "minimal",
        _ => "unknown",
    };
    json!({"level":level,"publickey":coverage,"fingerprint_hash":settings.get("fingerprinthash")})
}
pub fn logging() -> Value {
    describe(&inspect(None).unwrap_or_default())
}
fn transport(require_key: bool) -> Result<(String, String, u16, Option<String>)> {
    let raw = transport_env().context("需要来自 SSH 的管理会话")?;
    let v = raw.split_whitespace().collect::<Vec<_>>();
    ensure!(v.len() == 4, "invalid SSH connection");
    let addr: IpAddr = v[0].parse()?;
    let remote: u16 = v[1].parse()?;
    let bind: IpAddr = v[2].parse()?;
    let port: u16 = v[3].parse()?;
    ssh_port::login_from(port, addr, remote)?;
    let user = std::env::var("SUDO_USER").unwrap_or_else(|_| "root".into());
    ensure!(
        !user.is_empty()
            && user
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c)),
        "请从独立管理用户的 sudo 会话操作"
    );
    let log = capture(
        "journalctl",
        &[
            "-q",
            "--no-pager",
            "-b",
            "-n",
            "300",
            "--reverse",
            "-g",
            "^Accepted ",
            "-o",
            "cat",
            "_COMM=sshd",
            "_COMM=sshd-session",
            "_COMM=sshd-auth",
            "_UID=0",
        ],
    )
    .context("缺少可核验的 SSH 日志")?;
    let prefix = format!("Accepted publickey for {user} from {addr} port {remote} ");
    let suffix = format!(" for {user} from {addr} port {remote} ");
    let last = log
        .lines()
        .find(|l| l.starts_with("Accepted ") && l.contains(&suffix));
    ensure!(
        last.is_some_and(
            |l| l.starts_with(&prefix) || (!require_key && l.starts_with("Accepted password for "))
        ),
        "请先使用公钥独立登录并通过 sudo 操作，无法核验时不修改认证配置"
    );
    Ok((
        user,
        format!("addr={addr},laddr={bind},lport={port},host={addr}"),
        port,
        last.filter(|s| s.starts_with(&prefix))
            .and_then(|l| l.split_whitespace().last())
            .map(str::to_owned),
    ))
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Plan {
    #[serde(default)]
    device: Option<credentials::Change>,
    pub before: Options,
    pub after: Options,
    unit: String,
    user: String,
    context: String,
    port: u16,
}
impl Plan {
    pub fn changes(&self) -> Value {
        json!({"before":self.before,"after":self.after,"device_change":self.device.as_ref().map(|d|d.summary())})
    }
    fn reload(&self, boot: bool) -> Result<()> {
        ensure!(
            matches!(self.unit.as_str(), "ssh.service" | "sshd.service"),
            "unknown SSH unit"
        );
        let args = if boot {
            vec!["--no-block", "try-reload-or-restart", &self.unit]
        } else {
            vec!["reload", &self.unit]
        };
        capture("systemctl", &args).context("SSH 服务重载失败")?;
        Ok(())
    }
    fn verify(&self) -> Result<()> {
        capture("sshd", &["-t"]).context("sshd -t rejected changes")?;
        if self.after.verbose {
            ensure!(
                inspect(None)?
                    .get("loglevel")
                    .is_some_and(|s| s.eq_ignore_ascii_case("VERBOSE")),
                "全局 LogLevel 未生效，检查 Include 顺序"
            );
        }
        for who in [&self.user[..], "root"] {
            let map = inspect(Some(&format!("user={who},{}", self.context)))?;
            let val = |k: &str| map.get(k).map(String::as_str).unwrap_or("");
            if self.after.verbose {
                ensure!(
                    val("loglevel").eq_ignore_ascii_case("VERBOSE"),
                    "当前连接的 LogLevel 未生效，检查 Match 规则"
                );
            }
            if self.after.keys {
                ensure!(
                    val("pubkeyauthentication") == "yes"
                        && val("authenticationmethods") == "publickey"
                        && val("passwordauthentication") == "no"
                        && val("kbdinteractiveauthentication") == "no",
                    "公钥策略没有生效，检查 Include 或 Match"
                );
            }
            if self.after.no_root && who == "root" {
                ensure!(val("permitrootlogin") == "no", "Root 限制未生效")
            }
            if self.after.idle_minutes > 0 {
                let m = self.after.idle_minutes;
                ensure!(
                    [
                        format!("session={m}m"),
                        format!("session={}", u32::from(m) * 60)
                    ]
                    .iter()
                    .any(|v| val("channeltimeout").split_whitespace().any(|x| x == v)),
                    "ChannelTimeout 未生效"
                );
            }
        }
        Ok(())
    }
    pub fn stage(&self) -> Result<()> {
        ensure!(current()? == self.before, "SSH 配置已变化");
        if let Some(d) = &self.device {
            d.stage(&self.user)?;
            self.validate_devices(d)?;
            return self.reload(false);
        }
        write(&self.after)?;
        self.verify()?;
        self.reload(false)
    }
    fn validate_devices(&self, d: &credentials::Change) -> Result<()> {
        capture("sshd", &["-t"]).context("sshd -t rejected changes")?;
        let m = inspect(Some(&format!("user={},{}", self.user, self.context)))?;
        d.verify(
            &self.user,
            m.get("authorizedkeysfile")
                .context("无法确认托管公钥路径")?,
        )
    }
    pub fn needs_key_only(&self) -> bool {
        self.device
            .as_ref()
            .is_some_and(|d| d.migrate && !d.testing_only)
    }
    pub fn require_keys(&mut self) -> Result<()> {
        self.device.as_mut().context("missing device")?.testing_only = true;
        ensure!(current()? == self.before, "SSH 配置已变化");
        write(&self.after)?;
        self.verify()?;
        self.reload(false)
    }
    pub fn finalize(&self) -> Result<()> {
        if let Some(d) = &self.device {
            d.finish(&self.user)?;
            if d.revokes() {
                capture("sshd", &["-t"]).context("sshd -t 拒绝吊销设置")?;
                let m = inspect(Some(&format!("user={},{}", self.user, self.context)))?;
                d.validate_revocation(&self.user, m.get("revokedkeys"), true)?;
                self.reload(false)?;
            }
        }
        Ok(())
    }
    pub fn changes_auth(&self) -> bool {
        self.before != self.after
    }
    pub fn confirm(&self) -> Result<()> {
        let (user, _, port, fp) = transport(true)?;
        ensure!(
            user == self.user
                && port == self.port
                && current()?
                    == if self.needs_key_only() {
                        self.before.clone()
                    } else {
                        self.after.clone()
                    },
            "请用相同管理用户从新 SSH 会话确认"
        );
        if let Some(d) = &self.device {
            d.proof(fp.as_deref().context("缺少成功登录的公钥指纹")?)?;
            self.validate_devices(d)?;
            if self.needs_key_only() {
                return Ok(());
            }
        }
        self.verify()
    }
    pub fn undo(&self, boot: bool) -> Result<()> {
        if let Some(d) = &self.device {
            d.undo(&self.user)?;
        }
        let o = current()?;
        if o != self.before {
            ensure!(
                o == self.after,
                "外部 SSH 修改冲突，请通过控制台检查 {FILE}"
            );
            write(&self.before)?;
        }
        self.reload(boot)
    }
}
pub fn enroll(db: &Db, r: credentials::Request) -> Result<Value> {
    let (user, context, port, _) = transport(false)?;
    let old = db.state()?;
    ensure!(
        port == old.policy.ssh_port && peer().is_some_and(|(ip, _)| Some(ip) == old.policy.admin),
        "请使用登记的 SSH 管理连接"
    );
    let before = current()?;
    let mut after = before.clone();
    let actual = inspect(Some(&format!("user={user},{context}")))?;
    let global = inspect(None)?;
    let base = global
        .get("authorizedkeysfile")
        .context("缺少 AuthorizedKeysFile")?;
    ensure!(
        actual.get("authorizedkeysfile") == Some(base),
        "保留自定义 Match 授权路径"
    );
    for m in [&global, &actual] {
        ensure!(
            m.get("pubkeyauthentication").is_some_and(|v| v == "yes")
                && m.get("authenticationmethods")
                    .is_some_and(|v| matches!(v.as_str(), "any" | "publickey")),
            "保留自定义认证或多因素策略"
        );
    }
    let change = credentials::Change::prepare(&user, &r, base)?;
    change.validate_revocation(&user, actual.get("revokedkeys"), false)?;
    if change.revokes() {
        ensure!(
            global.get("revokedkeys").is_none_or(|s| s == "none"),
            "请先核对系统全局 RevokedKeys"
        );
    }
    if change.migrate {
        ensure!(!before.keys, "已经启用仅密钥登录，请选择添加设备");
        after.keys = true;
    }
    let unit = ["ssh.service", "sshd.service"]
        .into_iter()
        .find(|u| capture("systemctl", &["is-active", "--quiet", u]).is_some())
        .context("SSH 服务未运行")?
        .to_owned();
    ensure!(
        capture("systemctl", &["show", "--value", "-p", "CanReload", &unit])
            .is_some_and(|s| s.trim() == "yes"),
        "SSH 服务不支持安全重载"
    );
    let plan = Plan {
        before,
        after,
        device: Some(change),
        user,
        context,
        port,
        unit,
    };
    let token = hash(&serde_json::to_vec(&(
        &plan,
        old.generation,
        actual,
        global,
    ))?);
    if !r.commit {
        return Ok(
            json!({"account":plan.user,"base_generation":old.generation,"changes":{"ssh_auth":plan.changes()},"policy_digest":token,"remote_confirmation":true}),
        );
    }
    ensure!(r.digest == Some(token), "请重新预览核对设备与指纹");
    policy::stage_auth(db, old, plan)
}
pub fn run(
    db: &Db,
    action: String,
    minutes: Option<u16>,
    apply: bool,
    digest: Option<String>,
) -> Result<Value> {
    if action == "status" {
        let actual = peer().and_then(|(ip, port)| {
            inspect(Some(&format!(
                "user={},addr={ip},lport={port},host={ip}",
                std::env::var("SUDO_USER").unwrap_or_else(|_| "root".into())
            )))
            .ok()
        });
        let global = inspect(None)?;
        return Ok(
            json!({"ssh_logging":describe(&global),"managed":current().ok(),"defaults":global,"connection":actual,"backup":db.get::<Options>("auth-backup")?,"keys":integrity::keys(&host::inventory(None))}),
        );
    }
    policy::ready(db)?;
    let (user, context, port, _) = transport(true)?;
    let old = db.state()?;
    ensure!(
        port == old.policy.ssh_port && peer().is_some_and(|(ip, _)| Some(ip) == old.policy.admin),
        "请从已登记的 SSH 管理连接操作"
    );
    let before = current()?;
    let mut after = before.clone();
    match action.as_str() {
        "keys" => after.keys = true,
        "verbose" => after.verbose = true,
        "log-default" => after.verbose = false,
        "no-root" => after.no_root = true,
        "idle" => after.idle_minutes = minutes.context("需要空闲时长（分钟）")?,
        "restore" => after = db.get("auth-backup")?.context("没有本工具的上次配置")?,
        "reset" => after = Options::default(),
        _ => bail!(
            "status | keys | no-root | idle MINUTES | verbose | log-default | restore | reset"
        ),
    }
    ensure!(before != after, "当前设置未变化");
    ensure!(
        !after.no_root || user != "root",
        "请先用具有 sudo 权限的非 root 用户通过公钥登录"
    );
    let settings = inspect(Some(&format!("user={user},{context}")))?;
    let global = inspect(None)?;
    if after.verbose && !before.verbose {
        for map in [&settings, &global] {
            ensure!(
                map.get("loglevel")
                    .is_some_and(|s| s.eq_ignore_ascii_case("INFO")),
                "仅支持从 INFO 增强到 VERBOSE。已是详细日志或存在自定义日志策略，请保留现有配置并核对 ssh-access"
            );
        }
    }
    if after.keys && !before.keys {
        ensure!(
            matches!(
                settings.get("authenticationmethods").map(String::as_str),
                Some("any" | "publickey")
            ),
            "保留现有多因素认证，请人工核对"
        );
        ensure!(
            matches!(
                global.get("authenticationmethods").map(String::as_str),
                Some("any" | "publickey")
            ),
            "保留全局认证要求"
        );
    }
    after.encode()?;
    if after.idle_minutes > 0 {
        capture("sshd", &["-T", "-o", "ChannelTimeout=session=5m"])
            .context("此 OpenSSH 不支持 ChannelTimeout，未修改其他选项")?;
    }
    let unit = ["ssh.service", "sshd.service"]
        .into_iter()
        .find(|unit| capture("systemctl", &["is-active", "--quiet", unit]).is_some())
        .context("SSH 服务未运行")?
        .to_string();
    ensure!(
        capture("systemctl", &["show", "--value", "-p", "CanReload", &unit])
            .is_some_and(|s| s.trim() == "yes"),
        "SSH 服务不支持安全重载"
    );
    let plan = Plan {
        device: None,
        before,
        after,
        unit,
        user,
        context,
        port,
    };
    let token = hash(&serde_json::to_vec(&(
        &plan,
        old.generation,
        settings,
        global,
    ))?);
    if !apply {
        return Ok(
            json!({"base_generation":old.generation,"changes":{"ssh_auth":plan.changes()},"policy_digest":token,"remote_confirmation":true}),
        );
    }
    ensure!(digest == Some(token), "请预览后使用本次 --digest");
    policy::stage_auth(db, old, plan)
}
#[test]
fn never_enable_authentication_methods() -> Result<()> {
    let mut o = Options::default();
    assert!(o.encode()?.is_empty());
    o.keys = true;
    o.no_root = true;
    let s = o.encode()?;
    assert!(
        s.contains("PermitRootLogin no")
            && s.contains("PasswordAuthentication no")
            && !s.contains(" yes")
    );
    o.idle_minutes = 1;
    assert!(o.encode().is_err());
    Ok(())
}

#[test]
fn verbose_is_independent_and_preserves_canonical_settings() -> Result<()> {
    let mut o = Options {
        keys: true,
        ..Options::default()
    };
    let before = o.encode()?;
    o.verbose = true;
    let new = o.encode()?;
    assert!(
        new.contains("LogLevel VERBOSE\n") && new.contains("AuthenticationMethods publickey\n")
    );
    o.verbose = false;
    assert_eq!(before, o.encode()?);
    let mut s = Settings::new();
    assert_eq!(describe(&s)["publickey"], "unknown");
    for (level, result) in [
        ("INFO", "partial"),
        ("VERBOSE", "detailed"),
        ("ERROR", "minimal"),
        ("debug1", "detailed"),
    ] {
        s.insert("loglevel".into(), level.into());
        assert_eq!(describe(&s)["publickey"], result);
    }
    s.insert("pubkeyauthentication".into(), "no".into());
    assert_eq!(describe(&s)["publickey"], "disabled");
    Ok(())
}
