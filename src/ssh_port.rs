//! Move the default OpenSSH listener or one previously moved by this program.
//! Never rewrite the distributor's configuration. Reject ambiguous layouts.
use crate::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::io::{BufRead, BufReader};

const DIRECTORY: &str = "/etc/ssh/sshd_config.d";
const FILE: &str = "/etc/ssh/sshd_config.d/00-vps-security-port.conf";
const HEADER: &str = "# Managed by vps-security ssh-port\n";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Move {
    pub from: u16,
    pub to: u16,
    socket: bool,
    suse: bool,
}
fn content(ports: &[u16]) -> String {
    if ports == [22] {
        return String::new();
    }
    let mut s = HEADER.to_owned();
    for port in ports {
        s.push_str(&format!("Port {port}\n"));
    }
    s
}
fn current() -> Result<String> {
    let d = fs::symlink_metadata(DIRECTORY).context("OpenSSH drop-in directory unavailable")?;
    ensure!(
        d.is_dir() && d.uid() == 0 && d.mode() & 0o022 == 0,
        "unsafe OpenSSH configuration directory"
    );
    match fs::symlink_metadata(FILE) {
        Ok(f) => {
            ensure!(
                f.is_file()
                    && f.uid() == 0
                    && f.nlink() == 1
                    && f.mode() & 0o022 == 0
                    && f.len() < 256,
                "unmanaged SSH file: {FILE}"
            );
            let s = fs::read_to_string(FILE)?;
            ensure!(s.starts_with(HEADER), "unmanaged SSH file: {FILE}");
            Ok(s)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(e.into()),
    }
}
fn write(target: &str) -> Result<()> {
    if target.is_empty() {
        fs::remove_file(FILE)?;
        fs::File::open(DIRECTORY)?.sync_all()?;
        Ok(())
    } else {
        atomic(FILE, target.as_bytes(), 0o600)
    }
}
fn control(args: &[&str]) -> Result<String> {
    capture("systemctl", args).with_context(|| format!("systemctl {} failed", args.join(" ")))
}
fn active(unit: &str) -> bool {
    capture("systemctl", &["is-active", "--quiet", unit]).is_some()
}
fn check_config(list: &str, expected: &[u16]) -> Result<()> {
    let mut ports = vec![];
    let mut addresses = BTreeSet::new();
    for line in list.lines() {
        if let Some(v) = line.strip_prefix("port ") {
            ports.push(v.parse::<u16>()?);
        }
        if let Some(v) = line.strip_prefix("listenaddress ") {
            let addr = v
                .parse::<std::net::SocketAddr>()
                .context("custom ListenAddress")?;
            ensure!(
                addr.ip().is_unspecified(),
                "指定了 ListenAddress，请手动管理 SSH 端口"
            );
            addresses.insert(addr.port());
        }
    }
    ports.sort_unstable();
    let mut target = expected.to_vec();
    target.sort_unstable();
    ensure!(
        ports == target && addresses == target.into_iter().collect(),
        "OpenSSH 端口不一致，请检查 Port、ListenAddress 和 Include 配置"
    );
    Ok(())
}
fn labelled(table: &str, port: u16) -> bool {
    table.lines().any(|line|{
        let mut columns=line.split_ascii_whitespace();
        if columns.next()!=Some("ssh_port_t")||columns.next()!=Some("tcp"){return false}
        columns.flat_map(|s|s.split(',')).filter(|s|!s.is_empty()).any(|v|{
            if let Some((a,b))=v.split_once('-'){
                matches!((a.parse::<u16>(),b.parse::<u16>()),(Ok(lo),Ok(hi)) if (lo..=hi).contains(&port))
            }else{v.parse::<u16>().ok()==Some(port)}
        })
    })
}
fn check_selinux(port: u16) -> Result<()> {
    let enforcing = Path::new("/sys/fs/selinux/enforce");
    if !enforcing.try_exists()? || fs::read_to_string(enforcing)?.trim() != "1" || port == 22 {
        return Ok(());
    }
    let labels = capture("semanage", &["port", "-l", "-n"]).context(
        "SELinux 已启用。请先安装提供 semanage 的软件包，并核对 ssh_port_t。未修改 SSH 配置。",
    )?;
    ensure!(
        labelled(&labels, port),
        "SELinux 尚未允许 SSH 使用 TCP {port}。请先核对 semanage port -l 中的 ssh_port_t，未修改 SSH 配置。"
    );
    Ok(())
}
fn validate(expected: &[u16]) -> Result<()> {
    capture("sshd", &["-t"]).context("sshd -t failed")?;
    check_config(
        &capture("sshd", &["-T"]).context("sshd -T failed")?,
        expected,
    )
}
// Verify the actual kernel socket of an sshd ancestor, not just the caller's
// SSH_CONNECTION value. In particular an old-port login may not acknowledge.
fn sockets(state: &str, port: u16) -> Result<BTreeSet<String>> {
    matching_sockets(state, port, None)
}
fn socket_endpoint(raw: &str) -> Option<(IpAddr, u16)> {
    let (address, port) = raw.rsplit_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let addr = match address.len() {
        8 => IpAddr::from(u32::from_str_radix(address, 16).ok()?.to_ne_bytes()),
        32 => {
            let mut bytes = [0u8; 16];
            for (chunk, slot) in address
                .as_bytes()
                .chunks_exact(8)
                .zip(bytes.chunks_exact_mut(4))
            {
                slot.copy_from_slice(
                    &u32::from_str_radix(std::str::from_utf8(chunk).ok()?, 16)
                        .ok()?
                        .to_ne_bytes(),
                );
            }
            IpAddr::from(bytes).to_canonical()
        }
        _ => return None,
    };
    Some((addr, port))
}
fn matching_sockets(
    state: &str,
    port: u16,
    peer: Option<(IpAddr, u16)>,
) -> Result<BTreeSet<String>> {
    let mut ids = BTreeSet::new();
    for table in ["/proc/net/tcp", "/proc/net/tcp6"] {
        if table.ends_with('6') && !Path::new(table).try_exists()? {
            continue;
        }
        // Stream the kernel table even on hosts with many active clients.
        let mut input = BufReader::new(fs::File::open(table)?);
        let mut line = String::new();
        loop {
            line.clear();
            if input.read_line(&mut line)? == 0 {
                break;
            }
            let mut fields = line.split_ascii_whitespace();
            let local = fields.nth(1);
            let remote = fields.next();
            if fields.next() == Some(state)
                && peer.is_none_or(|p| remote.and_then(socket_endpoint) == Some(p))
                && local
                    .and_then(|s| s.rsplit_once(':'))
                    .and_then(|(_, s)| u16::from_str_radix(s, 16).ok())
                    == Some(port)
                && let Some(inode) = fields.nth(5)
            {
                ids.insert(format!("socket:[{inode}]"));
            }
        }
    }
    Ok(ids)
}
fn owns(pid: u32, ids: &BTreeSet<String>) -> bool {
    fs::read_dir(format!("/proc/{pid}/fd")).is_ok_and(|files| {
        files.flatten().any(|f| {
            fs::read_link(f.path()).is_ok_and(|s| s.to_str().is_some_and(|s| ids.contains(s)))
        })
    })
}
pub(crate) fn login_on(port: u16) -> Result<()> {
    let ids = sockets("01", port)?;
    verify_ancestor(ids, port)
}
pub fn login_from(port: u16, ip: IpAddr, remote: u16) -> Result<()> {
    verify_ancestor(
        matching_sockets("01", port, Some((ip.to_canonical(), remote)))?,
        port,
    )
}
fn verify_ancestor(ids: BTreeSet<String>, port: u16) -> Result<()> {
    let mut pid = std::process::id();
    for _ in 0..48 {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
        let (start, rest) = stat.rsplit_once(')').context("process status")?;
        if matches!(
            start.split_once('(').map(|x| x.1),
            Some("sshd" | "sshd-session" | "sshd-auth")
        ) && owns(pid, &ids)
        {
            return Ok(());
        }
        pid = rest
            .split_whitespace()
            .nth(1)
            .context("parent pid")?
            .parse()?;
        if pid <= 1 {
            break;
        }
    }
    bail!("请通过 SSH 端口 {port} 建立独立登录 / use a new connection on TCP {port}")
}
impl Move {
    fn unit(&self) -> &'static str {
        if self.suse {
            "sshd.service"
        } else {
            "ssh.service"
        }
    }
    fn verify(&self, ports: &[u16], closed: Option<u16>) -> Result<()> {
        for _ in 0..25 {
            let pid = control(&["show", "-p", "MainPID", "--value", self.unit()])?
                .trim()
                .parse::<u32>()?;
            if pid > 1
                && ports
                    .iter()
                    .all(|p| sockets("0A", *p).is_ok_and(|ids| owns(pid, &ids)))
                && closed.is_none_or(|p| sockets("0A", p).is_ok_and(|ids| ids.is_empty()))
            {
                return Ok(());
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        bail!("SSH 监听未按预期生效 / unexpected SSH listeners")
    }
    fn reload(&self, boot: bool) -> Result<()> {
        if self.socket {
            control(&["daemon-reload"])?;
            if boot {
                control(&["--no-block", "try-restart", "ssh.socket", "ssh.service"])?;
            } else {
                control(&["reset-failed", "ssh.socket", "ssh.service"])?;
                control(&["restart", "ssh.socket", "ssh.service"])?;
            }
        } else if boot {
            control(&["--no-block", "try-reload-or-restart", self.unit()])?;
        } else if active(self.unit()) {
            control(&["reload", self.unit()])?;
        } else {
            control(&["start", self.unit()])?;
        }
        Ok(())
    }
    pub fn stage(&self) -> Result<()> {
        ensure!(current()? == content(&[self.from]), "SSH 配置已变化");
        ensure!(sockets("0A", self.to)?.is_empty(), "TCP {} 已占用", self.to);
        write(&content(&[self.from, self.to]))?;
        validate(&[self.from, self.to])?;
        self.reload(false)?;
        self.verify(&[self.from, self.to], None)
    }
    pub fn check_login(&self) -> Result<()> {
        ensure!(
            peer().is_some_and(|(_, p)| p == self.to),
            "请通过新端口 {} 确认",
            self.to
        );
        login_on(self.to)
    }
    pub fn commit(&self) -> Result<()> {
        ensure!(
            current()? == content(&[self.from, self.to]),
            "SSH 配置已变化，请人工检查 {FILE}"
        );
        self.verify(&[self.from, self.to], None)?;
        write(&content(&[self.to]))?;
        validate(&[self.to])?;
        self.reload(false)?;
        self.verify(&[self.to], Some(self.from))
    }
    pub fn undo(&self, boot: bool) -> Result<()> {
        let actual = current()?;
        let old = content(&[self.from]);
        if actual != old {
            ensure!(
                actual == content(&[self.from, self.to]) || actual == content(&[self.to]),
                "SSH 配置被外部修改，未覆盖 {FILE}"
            );
            write(&old)?;
        }
        self.reload(boot)?;
        if !boot {
            // A HUP-based reload can finish before sshd has rebound its sockets.
            for _ in 0..50 {
                if !sockets("0A", self.from)?.is_empty() && active(self.unit()) {
                    return Ok(());
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            bail!("原 SSH 端口未恢复，请用控制台检查")
        }
        Ok(())
    }
}
fn prepare(p: &mut Policy, to: u16) -> Result<Move> {
    let from = p.ssh_port;
    ensure!(
        to != from && (to == 22 || to >= 1024),
        "请选择不同的端口 1024–65535，或 22"
    );
    ensure!(
        !p.ports.contains(&to)
            && !p
                .services
                .iter()
                .any(|r| !r.entry.udp && r.entry.port == to),
        "目标端口已有规则或转发"
    );
    let (ip, port) = peer().context("请从当前 SSH 会话发起")?;
    ensure!(
        port == from && p.admin == Some(ip),
        "请从已登记的管理地址和 SSH 端口发起，地址变动请先执行 rotate"
    );
    login_on(from)?;
    ensure!(
        current()? == content(&[from]),
        "只处理默认 22 或本工具管理的端口，未更改配置"
    );
    validate(&[from])?;
    check_selinux(to)?;
    let socket = active("ssh.socket");
    let suse = !active("ssh.service");
    let plan = Move {
        from,
        to,
        socket,
        suse,
    };
    ensure!(
        active(plan.unit()) && !(socket && suse) && !active("sshd.socket"),
        "不支持当前 SSH 单元布局"
    );
    if socket {
        ensure!(
            control(&["show", "-p", "KillMode", "--value", plan.unit()])?.trim() == "process",
            "SSH 单元可能中断现有会话"
        );
    } else {
        ensure!(
            control(&["show", "-p", "CanReload", "--value", plan.unit()])?.trim() == "yes",
            "SSH 服务不支持安全重载"
        );
    }
    ensure!(sockets("0A", to)?.is_empty(), "TCP {to} 已被占用");
    plan.verify(&[from], None)?;
    rebind(p, to)?;
    Ok(plan)
}
/// An already open session can outlive its listening port. Do not move the
/// guard back to a port which no longer accepts new logins.
pub fn current_endpoint(active: &Policy, port: u16) -> Result<()> {
    if active.ssh_port != port {
        ensure!(
            !sockets("0A", port)?.is_empty(),
            "该 SSH 会话使用已关闭的端口，请重新登录"
        );
        login_on(port)?;
        if Path::new(FILE).try_exists()? {
            ensure!(current()? == content(&[port]), "请从当前 SSH 端口重新登录");
        }
    }
    Ok(())
}
pub fn rebind(p: &mut Policy, to: u16) -> Result<()> {
    let from = p.ssh_port;
    if from == to {
        return Ok(());
    }
    for rule in &mut p.services {
        if !rule.entry.forward && !rule.entry.udp && rule.entry.port == from {
            rule.entry.port = to;
        }
    }
    p.ssh_port = to;
    p.normalize();
    ingress::validate(p)
}
pub fn run(db: &Db, to: u16, digest: Option<String>, apply: bool) -> Result<Value> {
    policy::ready(db)?;
    let old = db.state()?;
    let mut next = old.clone();
    let plan = prepare(&mut next.policy, to)?;
    let mut doc = policy::preview(Some(&old), &next)?;
    let token = hash(&serde_json::to_vec(&(&plan, next.digest(old.generation)?))?);
    if !apply {
        doc["policy_digest"] = json!(token);
        doc["ssh_move"] = json!(plan);
        return Ok(doc);
    }
    ensure!(
        digest.as_deref() == Some(token.as_str()),
        "请先预览端口变更，使用本次 --digest"
    );
    policy::stage_ssh(db, next, old.generation, plan)
}
#[test]
fn check_listeners() {
    let t = "port 22\nport 2244\nlistenaddress [::]:22\nlistenaddress 0.0.0.0:2244\n";
    assert!(check_config(t, &[2244, 22]).is_ok());
    assert!(check_config(t, &[2244]).is_err());
    assert!(check_config(&t.replace("0.0.0.0", "127.0.0.1"), &[22, 2244]).is_err());
    assert!(check_config(&format!("{t}port 22\n"), &[22, 2244]).is_err());
    assert!(content(&[22]).is_empty());
    assert!(content(&[2244, 22]).contains("Port 22\n"));
}

#[test]
fn move_only_ssh_override() -> Result<()> {
    let mut p = Policy::default();
    let ssh = "host/tcp/22".parse()?;
    let udp = "host/udp/22".parse()?;
    ingress::rule_mut(&mut p, ssh).block.push(net("192.0.2.9")?);
    ingress::rule_mut(&mut p, udp).observe = true;
    rebind(&mut p, 22022)?;
    assert!(
        p.services
            .iter()
            .any(|r| r.entry.ssh(&p) && r.block.len() == 1)
    );
    assert!(p.services.iter().any(|r| r.entry == udp && r.observe));
    ingress::rule_mut(&mut p, ssh).observe = true;
    assert!(rebind(&mut p, 22).is_err());
    Ok(())
}

#[test]
fn selinux_requires_matching_tcp_context() {
    let table =
        "http_port_t tcp 80, 22442\nssh_port_t udp 22442\nssh_port_t  tcp    22, 2200-2205, 2222\n";
    for port in [22, 2200, 2205, 2222] {
        assert!(labelled(table, port))
    }
    for port in [2, 80, 222, 2206, 22442] {
        assert!(!labelled(table, port))
    }
}
