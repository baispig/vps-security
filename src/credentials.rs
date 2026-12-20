//! Only locally registered administrators may enroll a device. A separate
//! root-owned AuthorizedKeysFile keeps provider and user keys untouched.
use crate::*;
use anyhow::Context;
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};
use serde::{Deserialize, Serialize};
use std::io::{IsTerminal, Read};
use std::os::unix::fs::PermissionsExt;
use std::process::Stdio;

const DIR: &str = "/etc/ssh/sshd_config.d/vps-security-keys";
const DROP: &str = "/etc/ssh/sshd_config.d/00-vps-security-devices.conf";
const BASE: &str = ".ssh/authorized_keys .ssh/authorized_keys2";
const EXT: &str = "/etc/ssh/sshd_config.d/vps-security-keys/%u/authorized_keys";

pub struct Request {
    pub action: String,
    pub public_key: Option<String>,
    pub device: Option<String>,
    pub fingerprint: Option<String>,
    pub days: Option<u16>,
    pub commit: bool,
    pub digest: Option<String>,
}
pub fn valid_name(user: &str) -> bool {
    !user.is_empty()
        && !user.starts_with(['-', '.'])
        && user.len() <= 64
        && user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
}
pub fn file(user: &str) -> String {
    format!("{DIR}/{user}/authorized_keys")
}
fn account() -> Result<String> {
    let user = std::env::var("SUDO_USER").unwrap_or_else(|_| "root".into());
    ensure!(
        valid_name(&user)
            && fs::read_to_string("/etc/passwd")?
                .lines()
                .any(|l| l.split(':').next() == Some(&user)),
        "仅支持当前本地管理账号"
    );
    Ok(user)
}
fn key(text: &str) -> Result<(String, String)> {
    ensure!(
        text.len() <= 1024 && !text.chars().any(char::is_control),
        "请粘贴单行 Ed25519 公钥"
    );
    let mut fields = text.split_whitespace();
    ensure!(
        fields.next() == Some("ssh-ed25519"),
        "只接受 ssh-ed25519 公钥，切勿粘贴私钥"
    );
    let data = fields.next().context("缺少公钥内容")?;
    let raw = STANDARD.decode(data)?;
    ensure!(
        raw.len() == 51
            && raw.starts_with(b"\0\0\0\x0bssh-ed25519\0\0\0\x20")
            && raw[19..].iter().any(|x| *x != 0),
        "无效的 Ed25519 公钥"
    );
    let id = format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(raw)));
    Ok((data.to_owned(), id))
}
fn label(s: &str) -> Result<()> {
    ensure!(
        (1..=40).contains(&s.chars().count())
            && s.chars().all(|c| c.is_alphanumeric() || "_-.".contains(c)),
        "设备名仅限中英文、数字、点、下划线和短横线"
    );
    Ok(())
}
#[derive(Serialize, Deserialize, Clone, PartialEq)]
struct Device {
    name: String,
    data: String,
    id: String,
}
impl Device {
    fn new(name: &str, text: &str) -> Result<Self> {
        label(name)?;
        let (data, id) = key(text)?;
        Ok(Self {
            name: name.into(),
            data,
            id,
        })
    }
    fn line(&self) -> String {
        format!("ssh-ed25519 {} vps-security:{}\n", self.data, self.name)
    }
}
fn render(devices: &[Device]) -> String {
    devices.iter().map(Device::line).collect()
}
fn read(path: &str) -> Result<Option<String>> {
    let m = match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        v => v?,
    };
    ensure!(
        m.is_file() && m.uid() == 0 && m.nlink() == 1 && m.mode() & 0o022 == 0 && m.len() <= 32768,
        "不安全的托管文件 {path}"
    );
    Ok(Some(fs::read_to_string(path)?))
}
fn directory(path: &str, create: bool) -> Result<bool> {
    if create && !Path::new(path).try_exists()? {
        fs::create_dir(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
        fs::File::open(Path::new(path).parent().context("missing parent")?)?.sync_all()?;
    }
    let m = match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        v => v?,
    };
    ensure!(
        m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0,
        "请检查目录归属或权限 {path}"
    );
    Ok(true)
}
fn devices(user: &str) -> Result<Vec<Device>> {
    ensure!(valid_name(user), "账号无效");
    if !directory(DIR, false)? || !directory(&format!("{DIR}/{user}"), false)? {
        return Ok(vec![]);
    }
    let raw = read(&file(user))?.unwrap_or_default();
    let mut items = vec![];
    for line in raw.lines() {
        let (_, name) = line
            .rsplit_once(" vps-security:")
            .context("外部公钥文件冲突")?;
        items.push(Device::new(name, line)?);
    }
    ensure!(raw == render(&items), "托管设备记录被外部修改");
    Ok(items)
}
fn replace(path: &str, body: String, mode: u32) -> Result<()> {
    if body.is_empty() {
        if read(path)?.is_some() {
            fs::remove_file(path)?;
            fs::File::open(Path::new(path).parent().context("parent")?)?.sync_all()?
        }
    } else {
        atomic(path, body.as_bytes(), mode)?;
        // The main process uses a private umask. sshd reads authorized keys as the target user.
        if mode == 0o644 {
            fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
            fs::File::open(path)?.sync_all()?;
        }
    }
    Ok(())
}
fn revoke_file(user: &str) -> String {
    format!("{DIR}/{user}/revoked")
}
fn revoke_conf(user: &str) -> String {
    format!("/etc/ssh/sshd_config.d/00-vps-security-revoke-{user}.conf")
}
fn revoke_body(user: &str) -> String {
    format!(
        "# VPS Security managed revocations\nMatch User {user}\n    RevokedKeys {}\n",
        revoke_file(user)
    )
}
fn revoked(user: &str) -> Result<String> {
    ensure!(valid_name(user), "无效用户名");
    let conf = read(&revoke_conf(user))?;
    let data = read(&revoke_file(user))?;
    ensure!(
        conf == data.as_ref().map(|_| revoke_body(user)),
        "吊销设置缺失或已被外部修改"
    );
    Ok(data.unwrap_or_default())
}
// Read only public material. Do not import options, comments or paths supplied by clients.
fn original(user: &str) -> Result<Vec<(String, String)>> {
    let passwd = fs::read_to_string("/etc/passwd")?;
    let home = passwd
        .lines()
        .find(|l| l.split(':').next() == Some(user))
        .and_then(|l| l.split(':').nth(5))
        .context("无本地用户")?;
    let mut items = vec![];
    for name in [".ssh/authorized_keys", ".ssh/authorized_keys2"] {
        let Some(f) = host::open_checked(&Path::new(home).join(name))? else {
            continue;
        };
        let mut buf = Vec::new();
        f.take(2097153).read_to_end(&mut buf)?;
        ensure!(buf.len() <= 2097152, "授权文件过大");
        for line in String::from_utf8_lossy(&buf).lines() {
            let mut words = line.split_whitespace();
            let Some(ty) = words.next() else { continue };
            if !matches!(
                ty,
                "ssh-ed25519"
                    | "ssh-rsa"
                    | "ecdsa-sha2-nistp256"
                    | "ecdsa-sha2-nistp384"
                    | "ecdsa-sha2-nistp521"
            ) {
                continue;
            }
            let Some(data) = words.next() else { continue };
            let Ok(raw) = STANDARD.decode(data) else {
                continue;
            };
            if raw.len() > 8192 || raw.get(4..4 + ty.len()) != Some(ty.as_bytes()) {
                continue;
            }
            let fp = format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(raw)));
            items.push((fp, format!("{ty} {data}\n")));
        }
    }
    Ok(items)
}
#[derive(Clone, Serialize, Deserialize)]
struct Revocation {
    before: String,
    after: String,
}
impl Revocation {
    fn install(&self, user: &str) -> Result<()> {
        ensure!(revoked(user)? == self.before, "吊销文件已变化");
        replace(&revoke_file(user), self.after.clone(), 0o644)?;
        if self.before.is_empty() {
            replace(&revoke_conf(user), revoke_body(user), 0o600)?;
        }
        Ok(())
    }
    fn undo(&self, user: &str) -> Result<()> {
        let body = read(&revoke_file(user))?.unwrap_or_default();
        if body == self.before {
            return Ok(());
        }
        ensure!(body == self.after, "外部吊销冲突");
        if self.before.is_empty()
            && let Some(s) = read(&revoke_conf(user))?
        {
            ensure!(s == revoke_body(user), "吊销配置冲突");
            replace(&revoke_conf(user), String::new(), 0o600)?;
        }
        replace(&revoke_file(user), self.before.clone(), 0o644)
    }
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Change {
    revocation: Option<Revocation>,
    old: Vec<Device>,
    staged: Vec<Device>,
    remove: Option<String>,
    expected: Option<String>,
    base: String,
    first: bool,
    pub migrate: bool,
    #[serde(default)]
    pub testing_only: bool,
}
fn config(base: &str) -> String {
    format!("# VPS Security managed devices\nAuthorizedKeysFile {base} {EXT}\n")
}
impl Change {
    pub fn summary(&self) -> Value {
        json!({"device":self.expected.as_ref().and_then(|id|self.staged.iter().find(|d|&d.id==id)).map(|d|&d.name),
        "new_fingerprint":self.expected,"remove_after_login":self.remove,"key_only_after_login":self.migrate,"testing_key_only":self.testing_only})
    }
    pub fn prepare(user: &str, req: &Request, setting: &str) -> Result<Self> {
        let first = read(DROP)?.is_none();
        let base = if first {
            setting
        } else {
            setting
                .strip_suffix(&format!(" {EXT}"))
                .context("托管路径未生效")?
        };
        ensure!(
            matches!(base, BASE | ".ssh/authorized_keys"),
            "检测到自定义 AuthorizedKeysFile，保留原配置"
        );
        ensure!(
            first || read(DROP)? == Some(config(base)),
            "公钥配置被外部修改"
        );
        let old = devices(user)?;
        ensure!(!first || old.is_empty(), "托管设备缺少配置，请先人工核对");
        let mut staged = old.clone();
        let remove = req.fingerprint.clone();
        let denied = revoked(user)?;
        let existing = original(user)?;
        let revocation = if let Some(id) = &remove {
            let line = old
                .iter()
                .find(|d| &d.id == id)
                .map(|d| format!("ssh-ed25519 {}\n", d.data))
                .or_else(|| {
                    existing
                        .iter()
                        .find(|(fp, _)| fp == id)
                        .map(|e| e.1.clone())
                })
                .context("请选择已授权指纹")?;
            ensure!(
                !denied.contains(&line) && denied.len() + line.len() <= 32768,
                "已吊销或吊销列表过大"
            );
            Some(Revocation {
                before: denied.clone(),
                after: format!("{denied}{line}"),
            })
        } else {
            None
        };
        let expected = if let Some(raw) = &req.public_key {
            let next = Device::new(req.device.as_deref().context("需要设备名")?, raw)?;
            ensure!(
                !existing.iter().any(|(fp, _)| fp == &next.id)
                    && !denied.contains(&format!("ssh-ed25519 {}\n", next.data)),
                "公钥已存在或已被吊销"
            );
            ensure!(
                old.len() < 128
                    && !old.iter().any(|d| d.id == next.id
                        || (d.name == next.name && Some(&d.id) != remove.as_ref())),
                "设备名或密钥重复，或已达到设备上限"
            );
            let id = next.id.clone();
            staged.push(next);
            ensure!(
                render(&staged).len() <= 32768,
                "设备列表过大，先清理闲置设备"
            );
            Some(id)
        } else {
            None
        };
        Ok(Self {
            revocation,
            old,
            staged,
            remove,
            expected,
            base: base.into(),
            first,
            migrate: req.action == "migrate",
            testing_only: false,
        })
    }
    pub fn revokes(&self) -> bool {
        self.revocation.is_some()
    }
    pub fn validate_revocation(
        &self,
        user: &str,
        active: Option<&String>,
        finished: bool,
    ) -> Result<()> {
        if let Some(r) = &self.revocation {
            let path = revoke_file(user);
            let current = active.map(String::as_str).unwrap_or("none");
            let needed = if finished || !r.before.is_empty() {
                path.as_str()
            } else {
                "none"
            };
            ensure!(
                current == needed,
                "保留现有 RevokedKeys 设置，或吊销配置未生效"
            );
        }
        Ok(())
    }
    fn final_keys(&self) -> Vec<Device> {
        self.staged
            .iter()
            .filter(|d| Some(&d.id) != self.remove.as_ref())
            .cloned()
            .collect()
    }
    pub fn stage(&self, user: &str) -> Result<()> {
        ensure!(
            devices(user)? == self.old && read(DROP)? == (!self.first).then(|| config(&self.base)),
            "待变更的设备或配置已变化"
        );
        directory(DIR, true)?;
        directory(&format!("{DIR}/{user}"), true)?;
        if self.staged != self.old {
            replace(&file(user), render(&self.staged), 0o644)?;
        }
        if self.first {
            replace(DROP, config(&self.base), 0o600)?;
        }
        Ok(())
    }
    pub fn verify(&self, user: &str, setting: &str) -> Result<()> {
        ensure!(
            read(DROP)? == Some(config(&self.base))
                && setting == format!("{} {EXT}", self.base)
                && devices(user)? == self.staged,
            "托管公钥未生效或内容变化"
        );
        Ok(())
    }
    pub fn proof(&self, fp: &str) -> Result<()> {
        ensure!(
            fp.starts_with("SHA256:")
                && fp.len() == 50
                && self.expected.as_deref().is_none_or(|id| id == fp)
                && self.remove.as_deref() != Some(fp),
            "必须使用新公钥或另一把保留的公钥登录确认"
        );
        Ok(())
    }
    pub fn finish(&self, user: &str) -> Result<()> {
        if let Some(r) = &self.revocation {
            r.install(user)?;
        }
        if self.remove.is_some() {
            ensure!(devices(user)? == self.staged, "设备已改变");
            replace(&file(user), render(&self.final_keys()), 0o644)?;
        }
        Ok(())
    }
    pub fn undo(&self, user: &str) -> Result<()> {
        if let Some(r) = &self.revocation {
            r.undo(user)?;
        }
        let actual = devices(user)?;
        if actual != self.old {
            ensure!(
                actual == self.staged || actual == self.final_keys(),
                "外部修改冲突，请检查托管公钥"
            );
            replace(&file(user), render(&self.old), 0o644)?;
        }
        if self.first
            && let Some(s) = read(DROP)?
        {
            ensure!(s == config(&self.base), "外部 SSH 配置冲突");
            replace(DROP, String::new(), 0o600)?;
        }
        Ok(())
    }
}

fn age(user: &str) -> Result<(bool, i64, Option<i64>)> {
    let name = std::ffi::CString::new(user)?;
    let mut buf = [0u8; 16384];
    let mut out = std::ptr::null_mut();
    let mut rec = std::mem::MaybeUninit::<libc::spwd>::uninit();
    // SAFETY: all pointers live through the call. No password hash is retained.
    unsafe {
        ensure!(
            libc::getspnam_r(
                name.as_ptr(),
                rec.as_mut_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut out
            ) == 0
                && !out.is_null(),
            "无法读取本地密码有效期"
        );
        let s = rec.assume_init();
        ensure!(!s.sp_pwdp.is_null(), "账户密码状态未知");
        let active = !matches!(*s.sp_pwdp as u8, b'!' | b'*' | 0);
        Ok((
            active,
            s.sp_lstchg,
            (s.sp_max > 0 && s.sp_max < 99999).then_some(s.sp_max),
        ))
    }
}
fn remaining(last: i64, max: Option<i64>, days: Option<u16>) -> Option<i64> {
    max.into_iter()
        .chain(days.map(i64::from))
        .min()
        .map(|d| last + d - now() / 86400)
}
pub fn reminders(db: &Db) -> Result<()> {
    let watches = db
        .get::<std::collections::BTreeMap<String, u16>>("password-reminders")?
        .unwrap_or_default();
    for (user, days) in watches {
        if let Ok((true, last, max)) = age(&user)
            && let Some(left) = remaining(last, max, Some(days))
            && left <= 7
            && db.get::<i64>(&format!("reminded-{user}"))? != Some(now() / 86400)
        {
            incidents::emit(
                db,
                2,
                "password_expiry",
                &user,
                &format!("密码轮换剩余 {left} 天，请在凭据中心核对"),
            )?;
            db.set(&format!("reminded-{user}"), &(now() / 86400))?;
        }
    }
    Ok(())
}
fn generate() -> Result<String> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@%+=_-";
    let mut rng = fs::File::open("/dev/urandom")?;
    loop {
        let mut buf = [0u8; 28];
        rng.read_exact(&mut buf)?;
        let s: String = buf
            .iter()
            .map(|b| ALPHABET[(b & 63) as usize] as char)
            .collect();
        if s.bytes().any(|b| b.is_ascii_uppercase())
            && s.bytes().any(|b| b.is_ascii_lowercase())
            && s.bytes().any(|b| b.is_ascii_digit())
            && s.bytes().any(|b| b.is_ascii_punctuation())
        {
            return Ok(s);
        }
    }
}
fn password(user: &str, random: bool) -> Result<Value> {
    ensure!(
        std::io::stdin().is_terminal() && std::io::stdout().is_terminal(),
        "仅支持交互终端"
    );
    ensure!(age(user)?.0, "账号密码已锁定或未设置，避免意外开启密码登录");
    let mut tty = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")?;
    writeln!(
        tty,
        "将立即修改本地账号 {user} 的系统密码，影响 sudo 等用途。此操作不回滚。请保留当前连接。"
    )?;
    if random {
        writeln!(
            tty,
            "成功后将显示一次新密码。请确认没有录屏、会话记录或共享屏幕。"
        )?;
    }
    write!(tty, "输入账号 {user} 确认，回车取消 > ")?;
    tty.flush()?;
    let mut input = String::new();
    std::io::stdin().read_line(&mut input)?;
    if input.trim() != user {
        return Ok(Value::Null);
    }
    if random {
        let secret = generate()?;
        let mut child = Command::new("chpasswd").stdin(Stdio::piped()).spawn()?;
        let sent = writeln!(
            child.stdin.take().context("password pipe")?,
            "{user}:{secret}"
        );
        let status = child.wait()?;
        sent?;
        ensure!(status.success(), "系统拒绝修改密码，请检查 PAM 策略");
        writeln!(
            tty,
            "\n已更新 {user} 的密码。请选中下一行复制到密码管理器，只显示这一次。\n{secret}\n"
        )?;
    } else {
        ensure!(
            Command::new("passwd").arg(user).status()?.success(),
            "系统密码修改未完成"
        );
    }
    writeln!(
        tty,
        "请保留原窗口，用新连接验证。复制后清除剪贴板和终端回滚记录。"
    )?;
    Ok(Value::Null)
}
pub fn run(db: &Db, r: Request) -> Result<Value> {
    let user = account()?;
    let act = r.action.as_str();
    let add = matches!(act, "add" | "migrate" | "rotate");
    let remove = matches!(act, "rotate" | "revoke");
    ensure!(
        r.public_key.is_some() == add
            && r.device.is_some() == add
            && r.fingerprint.is_some() == remove
            && r.days.is_some() == (act == "remind"),
        "添加需 --device 和 --public-key，轮换还需 --fingerprint，提醒需 --days"
    );
    if act == "status" {
        let watches = db
            .get::<std::collections::BTreeMap<String, u16>>("password-reminders")?
            .unwrap_or_default();
        let days = watches.get(&user).copied();
        let state = age(&user)
            .map(|(ok, last, max)| {
                let left = if ok { remaining(last, max, days) } else { None };
                json!({"password_active":ok,"reminder_days":days,"remaining_days":left})
            })
            .unwrap_or(Value::Null);
        let mut keys = devices(&user)?
            .into_iter()
            .map(|d| json!({"device":d.name,"fingerprint":d.id}))
            .collect::<Vec<_>>();
        let denied = revoked(&user)?;
        for (fp, line) in original(&user)? {
            if !denied.contains(&line) && !keys.iter().any(|d| d["fingerprint"] == fp) {
                keys.push(json!({"device":"authorized_keys","fingerprint":fp}));
            }
        }
        return Ok(json!({"account":user,"devices":keys,"password_status":state}));
    }
    policy::ready(db)?;
    if add || remove {
        return ssh_auth::enroll(db, r);
    }
    ensure!(!r.commit && r.digest.is_none(), "不支持 --commit");
    if act == "remind" {
        let days = r.days.context("缺少天数")?;
        ensure!(days <= 3650, "请输入 0–3650 天");
        let _l = db::lock()?;
        let mut watches = db
            .get::<std::collections::BTreeMap<String, u16>>("password-reminders")?
            .unwrap_or_default();
        if days == 0 {
            watches.remove(&user);
        } else {
            watches.insert(user.clone(), days);
        }
        db.set("password-reminders", &watches)?;
        return Ok(json!({"account":user,"reminder_days":days}));
    }
    ensure!(matches!(act, "generate" | "password"), "未知操作");
    password(&user, act == "generate")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn public_key_only_and_safe_labels() -> Result<()> {
        let raw = [&b"\0\0\0\x0bssh-ed25519\0\0\0\x20"[..], &[7u8; 32]].concat();
        let line = format!("ssh-ed25519 {} example", STANDARD.encode(&raw));
        let d = Device::new("电脑_1", &line)?;
        assert_eq!(d.id.len(), 50);
        assert!(!d.line().contains("example"));
        assert!(Device::new("../root", &line).is_err());
        assert!(key("-----BEGIN OPENSSH PRIVATE KEY-----").is_err());
        assert!(key("ssh-ed25519 AAAA").is_err());
        assert!(key(&format!("{line}\n{line}")).is_err());
        assert!(key(&format!("command=foo {line}")).is_err());
        assert!(!valid_name("../root") && !valid_name("-x") && valid_name("lab"));
        Ok(())
    }
    #[test]
    fn generator_and_expiry() -> Result<()> {
        let a = generate()?;
        assert_ne!(a, generate()?);
        assert_eq!(a.len(), 28);
        assert!(!a.contains([':', '\n', '\0']));
        let today = now() / 86400;
        assert_eq!(remaining(today - 25, Some(30), Some(90)), Some(5));
        assert_eq!(remaining(today, None, None), None);
        Ok(())
    }
}
