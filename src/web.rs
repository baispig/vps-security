//! A foreground, one-user console. Only the unprivileged child parses HTTP.
//! The privileged broker authorizes every bounded RPC independently.
use crate::*;
use serde::Deserialize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::{
    io::{ErrorKind, Read},
    os::{
        fd::{FromRawFd, OwnedFd},
        unix::{
            net::{UnixListener, UnixStream},
            process::CommandExt,
        },
    },
    process::Stdio,
    time::{Duration, Instant},
};

const MAX_REQUEST: usize = 2048;
const MAX_REPLY: usize = 2 * 1024 * 1024;
const IDLE: u64 = 600;
static STOP: AtomicBool = AtomicBool::new(false);
extern "C" fn stop(_: i32) {
    STOP.store(true, Ordering::Relaxed);
}
fn nonce() -> Result<String> {
    let mut x = [0u8; 24];
    fs::File::open("/dev/urandom")?.read_exact(&mut x)?;
    Ok(hash(&x)[..32].to_string())
}
fn receive(s: &mut UnixStream, limit: usize) -> Result<Vec<u8>> {
    let mut n = [0; 4];
    s.read_exact(&mut n)?;
    let n = u32::from_be_bytes(n) as usize;
    ensure!((1..=limit).contains(&n), "invalid RPC size");
    let mut out = vec![0; n];
    s.read_exact(&mut out)?;
    Ok(out)
}
fn send(s: &mut UnixStream, data: &[u8]) -> Result<()> {
    ensure!(data.len() <= MAX_REPLY, "response too large");
    s.write_all(&(data.len() as u32).to_be_bytes())?;
    s.write_all(data)?;
    Ok(())
}
struct Endpoint(String);
impl Drop for Endpoint {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}
struct Child(std::process::Child);
impl Drop for Child {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn management_peer(p: &Policy) -> Result<IpAddr> {
    let (ip, port) = peer().context("写入需要通过实际 SSH 会话运行")?;
    ensure!(
        port == p.ssh_port && !ip.is_loopback(),
        "请使用受管 SSH 入口"
    );
    ssh_port::login_on(port)?;
    Ok(ip)
}
pub fn serve(db: &Db, port: u16, manage: bool) -> Result<()> {
    use std::io::IsTerminal;
    ensure!(
        std::io::stdout().is_terminal(),
        "请在交互式终端打开私有控制台"
    );
    let head = db.head()?;
    if manage {
        management_peer(&head.policy)?;
    }
    let uid = std::env::var("SUDO_UID").map_or(Ok(0u32), |s| s.parse())?;
    ensure!(uid != u32::MAX, "invalid user");
    let name = format!("/run/vps6-{}.sock", &nonce()?[..20]);
    let listener = UnixListener::bind(&name)?;
    let ep = Endpoint(name);
    std::os::unix::fs::chown(&ep.0, Some(uid), None)?;
    fs::set_permissions(&ep.0, fs::Permissions::from_mode(0o600))?;
    let (mut broker, client) = UnixStream::pair()?;
    let mut command = Command::new("/proc/self/exe");
    command
        .env_clear()
        .current_dir("/")
        .args(["web-worker", &port.to_string()])
        .stdin(Stdio::from(OwnedFd::from(client)))
        .stdout(Stdio::from(OwnedFd::from(listener)));
    // Pin this executable and drop all groups. The child drops UID/GID before
    // it reads any data, including when installed under a private directory.
    unsafe {
        command.pre_exec(|| {
            if libc::setgroups(0, std::ptr::null()) != 0
                || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                || libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let _child = Child(command.spawn()?);
    drop(command);
    broker.set_read_timeout(Some(Duration::from_secs(5)))?;
    broker.set_write_timeout(Some(Duration::from_secs(5)))?;
    ensure!(receive(&mut broker, 16)? == b"ready", "web worker startup");
    let mut session = Session::new(manage)?;
    let ssh = peer().map_or(head.policy.ssh_port, |p| p.1);
    println!(
        "VPS Security 6   ·   {}  /  空闲 10 分钟退出  /  Ctrl+C 关闭",
        if manage {
            "限时封禁管理"
        } else {
            "只读"
        }
    );
    println!("电脑终端执行以下命令，请将 USER@HOST 换成平时使用的 SSH 登录目标，按需调整外部端口");
    println!(
        "ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:{port}:{} -p {ssh} USER@HOST",
        ep.0
    );
    println!(
        "http://127.0.0.1:{port}/\n一次性配对码（2 分钟）  {}",
        session.pair
    );
    std::io::stdout().flush()?;
    unsafe {
        for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            libc::signal(sig, stop as *const () as libc::sighandler_t);
        }
    }
    while !STOP.load(Ordering::Relaxed) && !session.expired() {
        use std::os::fd::AsRawFd;
        let mut fd = libc::pollfd {
            fd: broker.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut fd, 1, 500) };
        if rc < 0 {
            if std::io::Error::last_os_error().kind() == ErrorKind::Interrupted {
                continue;
            }
            bail!("IPC failed")
        }
        if rc == 0 {
            continue;
        }
        let bytes = receive(&mut broker, MAX_REQUEST)?;
        let result = match serde_json::from_slice::<Request>(&bytes) {
            Ok(req) => session.call(db, req),
            Err(_) => Err(anyhow::anyhow!("无效请求")),
        };
        let reply = match result {
            Ok(data) => json!({"ok":true,"data":data}),
            Err(err) => {
                json!({"ok":false,"error":err.to_string().chars().take(180).collect::<String>()})
            }
        };
        let data = serde_json::to_vec(&reply)?;
        send(
            &mut broker,
            if data.len() > MAX_REPLY {
                br#"{"ok":false,"error":"Result too large"}"#
            } else {
                &data
            },
        )?;
        if session.closed {
            std::thread::sleep(Duration::from_millis(100));
            break;
        }
    }
    println!("Web 会话已关闭。");
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    op: String,
    #[serde(default)]
    token: String,
    #[serde(default)]
    ip: Option<IpAddr>,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    receipt: Option<String>,
    #[serde(default)]
    id: Option<u64>,
    #[serde(default)]
    entry: Option<ingress::Entry>,
}
struct Session {
    pair: String,
    key: Option<String>,
    start: Instant,
    last: Instant,
    failures: u8,
    closed: bool,
    manage: bool,
    staged: Option<(String, Instant, Proposal)>,
}
#[derive(PartialEq)]
struct Proposal {
    generation: u64,
    ip: IpAddr,
    op: String,
    id: Option<u64>,
    matching: Vec<Ban>,
}
impl Session {
    fn new(manage: bool) -> Result<Self> {
        Ok(Self {
            pair: nonce()?,
            key: None,
            start: Instant::now(),
            last: Instant::now(),
            failures: 0,
            closed: false,
            manage,
            staged: None,
        })
    }
    fn expired(&self) -> bool {
        self.closed
            || self.failures >= 5
            || self.start.elapsed().as_secs() >= 3600
            || self.last.elapsed().as_secs() >= if self.key.is_none() { 120 } else { IDLE }
    }
    fn call(&mut self, db: &Db, r: Request) -> Result<Value> {
        ensure!(!self.expired(), "会话已结束");
        if self.key.is_none() && r.op == "pair" && r.token == self.pair {
            self.pair.clear();
            self.key = Some(nonce()?);
            self.last = Instant::now();
            self.failures = 0;
            return Ok(json!({"token":self.key,"manage":self.manage}));
        }
        if self.key.as_ref() != Some(&r.token) {
            self.failures += 1;
            bail!("请核对配对码或重新打开控制台")
        }
        if r.op != "poll" {
            self.last = Instant::now();
        }
        match r.op.as_str() {
            "logout" => {
                self.closed = true;
                Ok(Value::Null)
            }
            "status" | "poll" => {
                let s = summary(db)?;
                let mut view = json!({});
                for k in [
                    "sampled_at",
                    "configured",
                    "firewall",
                    "verification",
                    "last_deep_check",
                    "pending_until",
                    "mode",
                    "generation",
                    "ssh",
                    "ssh_defense",
                    "ssh_pipeline",
                    "today_failed_utc",
                    "active_entries",
                    "auto_bans",
                    "drops_since_reload",
                    "observed_since_reload",
                    "entry_counters",
                    "open_24h",
                    "sources",
                    "stale_count",
                    "watch_sources",
                    "source_hits",
                    "ports",
                    "next_refresh",
                    "rate",
                    "guard",
                    "observe",
                ] {
                    if let Some(v) = s.get(k) {
                        view[k] = v.clone()
                    }
                }
                view["managed"] = json!(self.manage);
                view["journal"] = json!(defense::journal_active());
                let mut stmt = db.0.prepare(
                    "SELECT day,drops,observed,failed,accepted FROM days ORDER BY day DESC LIMIT 7",
                )?;
                view["days"] = Value::Array(
                    stmt.query_map([], |r| {
                        Ok(json!([
                            r.get::<_, String>(0)?,
                            r.get::<_, i64>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, i64>(3)?,
                            r.get::<_, i64>(4)?
                        ]))
                    })?
                    .collect::<rusqlite::Result<_>>()?,
                );
                Ok(view)
            }
            "events" => incidents::query(
                db,
                incidents::Filter {
                    limit: 80,
                    ..Default::default()
                },
            ),
            "logins" => ssh_log::recent(db, 60),
            "policy" => {
                let p = db.head()?.policy;
                Ok(
                    json!({"services":p.services,"sources":p.sources(),"ssh":p.ssh_port,"mode":p.mode,"defense":p.defense,"ports":p.ports,"observe":p.observe,"watch":p.watch_sources}),
                )
            }
            "check" => {
                let ip = r.ip.context("需要 IP")?.to_canonical();
                let entry = r.entry.unwrap_or(ingress::Entry {
                    forward: false,
                    udp: false,
                    port: db.head()?.policy.ssh_port,
                });
                let mut doc = diagnose(db, ip, entry, true)?;
                let mut actions = Vec::new();
                for b in db
                    .bans()?
                    .into_iter()
                    .filter(|b| b.network.contains(&ip) && b.kind != "trust")
                {
                    actions.push(json!({"entry":b,"id":guard::ban_id(db,&b)?}))
                }
                doc["actions"] = json!(actions);
                Ok(doc)
            }
            "preview" if self.manage => {
                self.staged = None;
                let _lock = db::lock()?;
                let p = Proposal::build(
                    db,
                    r.ip.context("需要 IP")?.to_canonical(),
                    r.action.context("缺少操作")?,
                    r.id,
                )?;
                let mut doc = p.impact(db)?;
                let token = nonce()?;
                doc["receipt"] = json!(token);
                self.staged = Some((token, Instant::now(), p));
                Ok(doc)
            }
            "apply" if self.manage => {
                let (key, when, p) = self.staged.take().context("请重新预览")?;
                ensure!(
                    when.elapsed().as_secs() < 45 && r.receipt.as_ref() == Some(&key),
                    "预览已过期"
                );
                let _lock = db::lock()?;
                ensure!(
                    p == Proposal::build(db, p.ip, p.op.clone(), p.id)?,
                    "策略或处罚已更新，请重新预览"
                );
                let (kind, ttl) = p.target();
                incidents::emit(
                    db,
                    1,
                    "web_request",
                    &p.ip.to_string(),
                    &format!(
                        "{} · ID {:?} · 管理来源 {}",
                        p.op,
                        p.id,
                        management_peer(&db.head()?.policy)?
                    ),
                )?;
                guard::manual_locked(db, kind, p.ip, ttl, false)?;
                Ok(json!({"ip":p.ip,"action":p.op}))
            }
            _ => bail!("此会话不允许该操作"),
        }
    }
}

impl Proposal {
    fn target(&self) -> (&str, Option<i64>) {
        match self.op.as_str() {
            "ban" => ("manual", Some(3600)),
            "remove_auto" => ("auto", None),
            _ => ("manual", None),
        }
    }
    fn build(db: &Db, ip: IpAddr, op: String, id: Option<u64>) -> Result<Self> {
        policy::ready(db)?;
        let h = db.head()?;
        let admin = management_peer(&h.policy)?;
        ensure!(
            !ip.is_loopback() && admin != ip && !ip.is_unspecified() && !ip.is_multicast(),
            "请在终端核对受保护地址"
        );
        let matching: Vec<_> = db
            .bans()?
            .into_iter()
            .filter(|b| b.network.contains(&ip))
            .collect();
        let p = Self {
            generation: h.generation,
            ip,
            op,
            id,
            matching,
        };
        let (kind, ttl) = p.target();
        match p.op.as_str() {
            "ban" => ensure!(
                p.id.is_none()
                    && h.policy.mode == "ssh"
                    && !h.policy.observe
                    && !p
                        .matching
                        .iter()
                        .any(|b| b.kind == "manual" || b.kind == "trust"),
                "新增限时封禁仅适用于 SSH 单独防护，已有规则或其他范围请在终端处理"
            ),
            "remove_auto" | "remove_manual" => {
                let b = p
                    .matching
                    .iter()
                    .find(|b| b.kind == kind)
                    .context("该条目不存在")?;
                ensure!(
                    !b.permanent()
                        && b.network == IpNet::from(ip)
                        && Some(guard::ban_id(db, b)?) == id,
                    "只允许按编号解除单 IP 限时封禁"
                )
            }
            _ => bail!("仅允许限时 IP 操作"),
        }
        guard::manual_locked(db, kind, ip, ttl, true)?;
        Ok(p)
    }
    fn impact(&self, db: &Db) -> Result<Value> {
        let s = db.for_ip(self.ip)?;
        let mut after = self.matching.clone();
        let (kind, ttl) = self.target();
        after.retain(|b| b.kind != kind);
        if let Some(t) = ttl {
            after.push(Ban {
                kind: kind.into(),
                network: self.ip.into(),
                until: now() + t,
            })
        }
        let entries = impact_entries(&s.policy);
        let rows:Vec<_>=entries.into_iter().map(|e|{
            let a=ingress::explain(&s,&self.matching,self.ip,e);
            let b=ingress::explain(&s,&after,self.ip,e);
            json!({"entry":e,"before":a["policy_action"],"after":b["policy_action"],"reason":b["reason"]})
        }).collect();
        Ok(json!({"ip":self.ip,"op":self.op,"id":self.id,"generation":self.generation,"rows":rows}))
    }
}

fn impact_entries(p: &Policy) -> std::collections::BTreeSet<ingress::Entry> {
    use ingress::Entry;
    let mut e = std::collections::BTreeSet::new();
    for port in [p.ssh_port, 80, 443] {
        e.insert(Entry {
            forward: false,
            udp: false,
            port,
        });
    }
    e.insert(Entry {
        forward: false,
        udp: true,
        port: 443,
    });
    e.extend(p.services.iter().map(|r| r.entry));
    e.extend(p.ports.iter().map(|port| Entry {
        forward: true,
        udp: false,
        port: *port,
    }));
    e
}

mod http;
pub use http::worker;
