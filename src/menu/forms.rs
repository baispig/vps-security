//! Task-specific prompts. Ordinary stdin and the terminal's line editor are
//! restored before asking for data or starting any child process.
use super::*;
use ingress::Entry;
use std::ffi::OsStr;
use std::os::unix::fs::OpenOptionsExt;

pub(super) enum After {
    Back,
    Pause,
    Exit,
}
#[derive(Clone, Copy)]
enum Removal {
    Manual,
    Auto,
    Permanent(Option<Entry>),
}
use After::*;
type Outcome = Result<After>;
macro_rules! field {
    ($e:expr) => {
        match $e? {
            Some(value) => value,
            None => return Ok(Back),
        }
    };
}
#[path = "center.rs"]
mod center;
impl Console<'_> {
    pub(super) fn input(&self, prompt: &str) -> Result<Option<String>> {
        print!("  {prompt} > ");
        io::stdout().flush()?;
        let mut line = String::new();
        if io::stdin().read_line(&mut line)? == 0 {
            return Ok(None);
        }
        Ok(Some(line.trim().into()))
    }
    fn ask<T>(
        &self,
        prompt: &str,
        validate: impl Fn(&str) -> Option<T>,
        hint: &str,
    ) -> Result<Option<T>> {
        loop {
            let Some(value) = self.input(prompt)? else {
                return Ok(None);
            };
            if value == "0" {
                return Ok(None);
            }
            if !value.chars().any(char::is_control)
                && let Some(parsed) = validate(&value)
            {
                return Ok(Some(parsed));
            }
            println!("  {}  {hint}", self.paint("33", "!"));
        }
    }
    fn pick(&self, prompt: &str, options: &[&str]) -> Result<Option<usize>> {
        for (i, label) in options.iter().enumerate() {
            println!("  {}  {label}", i + 1);
        }
        self.ask(
            prompt,
            |s| {
                s.parse::<usize>()
                    .ok()
                    .filter(|n| (1..=options.len()).contains(n))
            },
            self.tr(
                "请输入上面的编号，或输入 0 取消",
                "Choose a listed number, or 0 to cancel",
            ),
        )
    }
    pub(super) fn confirm(&self, message: &str) -> Result<bool> {
        Ok(self
            .input(&format!("{message} [y/N]"))?
            .is_some_and(|s| s.eq_ignore_ascii_case("y")))
    }
    fn read_ip(&self) -> Result<Option<IpAddr>> {
        self.ask(
            self.tr("来源 IP", "Source IP"),
            |s| s.parse::<IpAddr>().ok().map(|ip| ip.to_canonical()),
            self.tr(
                "IP 格式无效，请重输 IPv4 或 IPv6 地址",
                "Invalid IP. Enter an IPv4 or IPv6 address.",
            ),
        )
    }
    fn run_cli(&self, args: impl IntoIterator<Item = impl AsRef<OsStr>>) -> Result<bool> {
        Ok(Command::new(&self.exe)
            .args(["--lang", self.lang])
            .args(args)
            .status()?
            .success())
    }
    fn read_cli(&self, args: &[String]) -> Result<Value> {
        let result = Command::new(&self.exe).arg("--json").args(args).output()?;
        ensure!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr).trim()
        );
        Ok(serde_json::from_slice(&result.stdout)?)
    }
    fn summarize(&self, doc: &Value, all: bool) -> bool {
        let mut body = doc.clone();
        let mut folded = false;
        if let Some(map) = body.as_object_mut() {
            for field in [
                "policy_digest",
                "apply",
                "remote_confirmation",
                "base_generation",
                "ssh_move",
                "sources",
            ] {
                map.remove(field);
            }
        }
        if !all && let Some(map) = body["changes"].as_object_mut() {
            for change in map.values_mut() {
                for key in ["added", "removed", "before", "after"] {
                    let Some(value) = change.get_mut(key) else {
                        continue;
                    };
                    if let Some(rule) = value.as_object_mut() {
                        for field in ["allow", "block"] {
                            if let Some(list) = rule
                                .get_mut(field)
                                .and_then(Value::as_array_mut)
                                .filter(|a| a.len() > 8)
                            {
                                let hidden = list.len() - 8;
                                list.truncate(8);
                                list.push(json!(format!("… +{hidden}")));
                                folded = true;
                            }
                        }
                    }
                    if let Some(list) = value.as_array_mut().filter(|a| a.len() > 8) {
                        let hidden = list.len() - 8;
                        list.truncate(8);
                        list.push(json!(format!("… +{hidden}")));
                        folded = true;
                    }
                }
            }
        }
        display(&body, self.lang);
        if doc["remote_confirmation"] == true {
            println!(
                "\n  {}",
                self.tr(
                    "生效后有 120 秒确认期。请保留当前窗口，另开独立 SSH 连接确认。",
                    "Keep this session open. Confirm within 120s in a fresh SSH connection."
                )
            );
        }
        folded
    }
    fn review(&self, doc: &Value, question: &str) -> Result<bool> {
        let folded = self.summarize(doc, false);
        if folded
            && self.confirm(self.tr(
                "仅显示部分条目，查看完整变更？",
                "Show all omitted entries?",
            ))?
        {
            self.summarize(doc, true);
        }
        self.confirm(question)
    }
    fn preview(&self, mut args: Vec<String>) -> Outcome {
        let list = args[0] == "list";
        if list {
            args.push("--preview".into());
        }
        let doc = self.read_cli(&args)?;
        if args[0] == "credentials" {
            let change = &doc["changes"]["ssh_auth"]["device_change"];
            println!("  {} {}", self.tr("账号", "Account"), doc["account"]);
            if let Some(id) = change["new_fingerprint"].as_str() {
                println!(
                    "  {} {}  {id}",
                    self.tr("新设备", "New device"),
                    change["device"]
                );
            }
            if let Some(id) = change["remove_after_login"].as_str() {
                println!(
                    "  {} {id}",
                    self.tr(
                        "确认后对此账号自动吊销，含同密钥副本",
                        "Revoke for this account after confirmation, including copies"
                    )
                );
            }
            if change["key_only_after_login"] == true {
                println!("  {}",self.tr("验证新密钥后，将为整台主机关闭 SSH 密码和交互式认证。请先确保其他管理员都有密钥。需两次新登录。","Verify the key, then disable password and keyboard-interactive SSH globally. All admins need keys. Two new logins required."));
            }
            if !self.confirm(self.tr(
                "保留原连接，开始 120 秒独立登录验证？",
                "Keep this connection open and start the 120s trial?",
            ))? {
                return Ok(Back);
            }
            args.extend([
                "--commit".into(),
                "--digest".into(),
                doc["policy_digest"].as_str().context("digest")?.into(),
            ]);
            self.run_cli(&args)?;
            return Ok(Pause);
        }
        if doc["changes"] == json!({}) {
            println!(
                "  {}",
                self.tr("与当前策略一致，无需应用。", "Policy unchanged.")
            );
            return Ok(Pause);
        }
        self.clear();
        println!(
            "\n  {}   #{}",
            self.paint("1;36", self.tr("即将更改", "Review changes")),
            doc["base_generation"]
        );
        if args[0] == "defense" {
            let policy = self.db.head()?.policy;
            println!(
                "  SSH TCP {}  ·  {}",
                policy.ssh_port,
                self.tr(
                    "保留已有封禁，08 可解封",
                    "Existing bans stay. Use 08 to unblock."
                )
            );
            if defense::observed(&policy) {
                println!(
                    "  ! {}",
                    self.tr(
                        "SSH 仍为观察模式。全局见 20，独立入口见 17。",
                        "SSH remains observe-only. See 20 for global, 17 for the entry."
                    )
                );
            }
            if matches!(args[1].as_str(), "recommended" | "limited") {
                println!(
                    "  {}",
                    self.tr(
                        "10 分钟失败 5 次或 24 小时失败 12 次。共享出口可能连带影响其他用户。",
                        "5 failures in 10m or 12 in 24h. A shared address affects other users."
                    )
                );
                if args[1] == "recommended" {
                    println!(
                        "  {}",
                        self.tr(
                            "90 天内第 5 次处罚起永久封禁单 IP，聚合网段仍限时。",
                            "Strike 5 in 90 days permanently bans individual IPs only."
                        )
                    );
                }
            }
        }
        if args[0] == "list" {
            let scope = args.windows(2).find(|arg| arg[0] == "--entry").map_or(
                self.tr("全局 · 所有受管入口", "Global · all covered entries"),
                |arg| arg[1].as_str(),
            );
            println!("  {}   {scope}", self.tr("影响范围", "Scope"));
            if args[1] == "block" {
                println!(
                    "  {}",
                    if args[2] == "add" {
                        self.tr(
                            "永久封禁 · 不自动到期，白名单和观察模式仍生效。",
                            "Permanent block · no expiry. Allow and observe rules still apply.",
                        )
                    } else {
                        self.tr(
                            "仅移除此处的永久黑名单条目，其他封禁仍生效。",
                            "Only this permanent rule will be removed. Other blocks still apply.",
                        )
                    }
                );
            } else if args[2] == "add" {
                println!(
                    "  {}",
                    self.tr(
                        "白名单优先于手动封禁和在线来源。",
                        "Allow entries override manual blocks and online feeds."
                    )
                );
            }
        }
        if let Some(port) = doc["ssh_move"]["to"].as_u64() {
            println!(
                "  {}",
                self.tr(
                    "先放行云安全组和其他防火墙的新 TCP 端口，保留旧端口和当前会话。",
                    "Allow the new TCP port in upstream firewalls. Keep your old session open."
                )
            );
            println!(
                "  {} ssh -p {port} user@host",
                self.tr(
                    "应用后另开终端登录，再进入菜单按 C 确认。示例",
                    "Sign in separately, then confirm with C. Example"
                )
            );
        }
        if !self.review(&doc, self.tr("应用以上变更？", "Apply changes?"))? {
            return Ok(Back);
        }
        if list {
            args.pop();
        } else {
            args.push("--commit".into());
        }
        args.extend([
            "--digest".into(),
            doc["policy_digest"]
                .as_str()
                .context("missing preview digest")?
                .into(),
        ]);
        self.run_cli(&args)?;
        Ok(Pause)
    }
    pub(super) fn pending(&self, keep: bool) -> Outcome {
        self.heading(if keep {
            self.tr("确认待定变更", "Confirm pending change")
        } else {
            self.tr("撤销待定变更", "Cancel pending change")
        });
        let Some(p) = self.db.get::<policy::Pending>("pending")? else {
            println!("  {}", self.tr("已无待确认变更。", "Nothing pending."));
            return Ok(Pause);
        };
        if keep && let Some(plan) = &p.ssh_move {
            plan.check_login()?;
            println!(
                "  {} TCP {}",
                self.tr(
                    "确认后关闭旧端口",
                    "Confirmation closes the old listener on"
                ),
                plan.from
            );
        }
        if keep && p.remote && policy::session().is_none_or(|start| start <= p.tick) {
            println!("  {}",self.tr("本窗口不能确认。请在变更后新建独立 SSH 连接，打开菜单按 C。","Use a fresh SSH connection created after the change. Open the menu and press C."));
            return Ok(Pause);
        }
        println!(
            "  #{}   SSH {}   {}s",
            p.next.generation,
            p.next.policy.ssh_port,
            (p.deadline - now()).max(0)
        );
        if keep {
            let active = self.db.active()?;
            let mut doc = policy::preview(active.as_ref(), &p.next)?;
            if let Some(plan) = &p.ssh_auth {
                doc["changes"]["ssh_auth"] = plan.changes();
            }
            doc["remote_confirmation"] = json!(false);
            if !self.review(&doc, self.tr("确认保留本次变更？", "Keep this change?"))? {
                return Ok(Back);
            }
        } else if !self.confirm(self.tr(
            "撤销本次变更并恢复确认前的状态？",
            "Undo the pending change?",
        ))? {
            return Ok(Back);
        }
        let result = policy::finish(
            self.db,
            if keep { "confirm" } else { "cancel" },
            Some(&p.confirmation),
        )?;
        display(&result, self.lang);
        Ok(Pause)
    }
    fn explain(&self, seed: Option<IpAddr>) -> Outcome {
        let ip = if let Some(ip) = seed {
            ip
        } else {
            field!(self.read_ip())
        };
        let path = if seed.is_some() {
            Entry {
                forward: false,
                udp: false,
                port: 443,
            }
        } else {
            field!(self.path(true))
        };
        let mut info = diagnose(self.db, ip, path, true)?;
        // A pasted address has no preferred port. Lead with a blocked path
        // rather than reporting a clean HTTPS result above an SSH rejection.
        if seed.is_some()
            && let Some(blocked) = info["comparison"]
                .as_array()
                .and_then(|rows| rows.iter().find(|r| r["policy_action"] == "block"))
                .and_then(Value::as_object)
                .cloned()
        {
            info.as_object_mut()
                .context("invalid IP report")?
                .extend(blocked);
        }
        display(&info, self.lang);
        let timed = info["active_entries"].as_array().is_some_and(|rows| {
            rows.iter()
                .any(|r| r["kind"] == "manual" || r["kind"] == "auto")
        });
        let permanent = info["comparison"].as_array().is_some_and(|rows| {
            rows.iter().any(|r| {
                ["matching_block", "service_block"]
                    .iter()
                    .any(|key| r[*key].as_array().is_some_and(|nets| !nets.is_empty()))
            })
        });
        if (timed || permanent)
            && !self.db.has("pending")?
            && self.confirm(self.tr("查看可解除的封禁？", "Review blocks for removal?"))?
        {
            return self.unban(ip.into());
        }
        Ok(Pause)
    }
    fn unban(&self, target: IpNet) -> Outcome {
        let ip = target.addr();
        let host = IpNet::from(ip) == target;
        let mut choices = Vec::new();
        if host && self.db.matches("manual", ip)? {
            choices.push((
                Removal::Manual,
                target,
                format!("{}   {ip}", local("manual", self.lang)),
            ));
        }
        if host && let Some(scope) = self.db.auto_scope(ip)? {
            choices.push((
                Removal::Auto,
                scope,
                format!("{}   {scope}", local("auto", self.lang)),
            ));
        }
        let p = if host {
            self.db.for_ip(ip)?
        } else {
            self.db.state()?
        }
        .policy;
        let scopes = std::iter::once((None, &p.block))
            .chain(p.services.iter().map(|r| (Some(r.entry), &r.block)));
        for (entry, nets) in scopes {
            for &network in nets {
                if network == target || (host && network.contains(&ip)) {
                    let scope = entry
                        .map(|e| e.to_string())
                        .unwrap_or_else(|| self.tr("全局", "Global").into());
                    let label = format!(
                        "{}   {network}   {scope}",
                        self.tr("永久黑名单", "Permanent block")
                    );
                    choices.push((Removal::Permanent(entry), network, label));
                }
            }
        }
        if choices.is_empty() {
            println!(
                "  {}",
                self.tr(
                    "未找到对应的封禁。在线名单请到 21 查看。",
                    "No matching block. See 21 for online feeds."
                )
            );
            if host {
                display(
                    &diagnose(
                        self.db,
                        ip,
                        Entry {
                            forward: false,
                            udp: false,
                            port: 443,
                        },
                        true,
                    )?,
                    self.lang,
                );
            }
            return Ok(Pause);
        }
        let chosen = if choices.len() == 1 {
            0
        } else {
            field!(self.pick(
                self.tr("选择要解除的封禁", "Choose ban"),
                &choices.iter().map(|c| c.2.as_str()).collect::<Vec<_>>()
            )) - 1
        };
        let (kind, network, label) = &choices[chosen];
        println!("  {}  {label}", self.tr("将解除", "Remove"));
        if target != *network {
            println!(
                "  {}",
                self.tr(
                    "这会解除整个网段的封禁。仅放行单个 IP 可用 09 设置白名单。",
                    "This removes the entire network block. Use 09 to allow just one IP."
                )
            );
            let Some(value) = self.input(self.tr(
                "输入完整网段确认，回车取消",
                "Retype the CIDR, Enter cancels",
            ))?
            else {
                return Ok(Back);
            };
            if net(&value).ok() != Some(*network) {
                return Ok(Back);
            }
        }
        if let Removal::Permanent(entry) = kind {
            let mut args = vec![
                "list".into(),
                "block".into(),
                "del".into(),
                network.to_string(),
            ];
            if let Some(e) = entry {
                args.extend(["--entry".into(), e.to_string()]);
            }
            return self.preview(args);
        }
        if !self.confirm(self.tr("确认解封？", "Remove this ban?"))? {
            return Ok(Back);
        }
        let mut args = vec!["unban".into(), ip.to_string()];
        if matches!(kind, Removal::Auto) {
            args.push("--auto".into());
        }
        self.run_cli(args)?;
        Ok(Pause)
    }
    fn timed(&self, trust: bool) -> Outcome {
        let ip = field!(self.read_ip());
        let allow = trust && self.db.matches("trust", ip)?;
        let revoke = allow
            && field!(self.pick(
                self.tr("选择操作", "Action"),
                &[
                    self.tr("重新设置信任期限", "Reset trust period"),
                    self.tr("撤销 SSH 临时信任", "Revoke temporary SSH trust")
                ]
            )) == 2;
        let mut args = vec![
            if trust {
                "trust".to_string()
            } else {
                "ban".to_string()
            },
            ip.to_string(),
        ];
        if revoke {
            args.push("--revoke".into());
            println!(
                "  {}  {ip}",
                self.tr("撤销 SSH 临时信任", "Revoke temporary SSH trust")
            );
        } else {
            let ttl = field!(self.ask(
                self.tr(
                    "时长，例如 30m、1h 或 7d  [1h]",
                    "Duration e.g. 30m, 1h, 7d  [1h]"
                ),
                |s| {
                    let t = if s.is_empty() { "1h" } else { s };
                    duration(t).ok().map(|_| t.to_owned())
                },
                self.tr("请输入 1s 至 30d 之间的时长", "Expected 1s through 30d")
            ));
            let scope = if trust {
                self.tr("仅跳过 SSH 自动封禁", "Bypass SSH auto-ban only")
            } else {
                self.tr(
                    "全部受管入口，仍受白名单和观察模式约束",
                    "All covered entries. Allow and observe rules still apply.",
                )
            };
            println!("\n  {ip}    {ttl}\n  {scope}");
            args.extend(["--for".into(), ttl]);
            if !trust {
                let mut check = args.clone();
                check.push("--dry-run".into());
                self.read_cli(&check)?;
            }
        }
        if !self.confirm(if trust {
            self.tr("确认修改 SSH 信任？", "Change SSH trust?")
        } else {
            self.tr("确认临时封禁？", "Apply temporary ban?")
        })? {
            return Ok(Back);
        }
        self.read_cli(&args)?;
        println!(
            "  {}  {ip}",
            if revoke {
                self.tr("已撤销 SSH 临时信任", "SSH trust revoked")
            } else if trust {
                self.tr("已设置 SSH 临时信任", "SSH trust set")
            } else {
                self.tr(
                    "已添加临时封禁，可在 08 解除",
                    "Ban added. Use 08 to remove",
                )
            }
        );
        Ok(Pause)
    }
    // A plain port means local TCP only in the IP diagnostic. Rule editors
    // always obtain the scope explicitly, so Enter never expands a whitelist.
    fn path(&self, query: bool) -> Result<Option<Entry>> {
        let head = self.db.head()?.policy;
        if query {
            return self.ask(
                self.tr(
                    "入口，可填 443、udp/53、dnat/tcp/80  [本机 TCP 443]",
                    "Entry: 443, udp/53 or dnat/tcp/80  [local TCP 443]",
                ),
                |v| {
                    let key = match v {
                        "" => "host/tcp/443".to_owned(),
                        _ if v.starts_with("host/") || v.starts_with("dnat/") => v.to_owned(),
                        _ if v.contains('/') => format!("host/{v}"),
                        _ => format!("host/tcp/{v}"),
                    };
                    key.parse().ok()
                },
                self.tr(
                    "入口无效，请核对协议和端口 1–65535",
                    "Invalid entry. Check protocol and port 1–65535.",
                ),
            );
        }
        let mut options = vec![
            self.tr("本机 TCP", "Local TCP"),
            self.tr("本机 UDP", "Local UDP"),
        ];
        if !matches!(head.mode.as_str(), "host" | "ssh") {
            options.extend([
                self.tr("转发 TCP", "DNAT TCP"),
                self.tr("转发 UDP", "DNAT UDP"),
            ]);
        } else {
            println!(
                "  {}",
                self.tr(
                    "当前只保护本机。要设置容器转发，请先打开 16。",
                    "Local only. Set up forwarding in 16 first."
                )
            );
        }
        let Some(kind) = self.pick(self.tr("选择入口类型", "Entry type"), &options)? else {
            return Ok(None);
        };
        self.ask(
            self.tr("对外端口", "External port"),
            |s| {
                s.parse::<u16>().ok().filter(|p| *p > 0).map(|port| Entry {
                    forward: kind > 2,
                    udp: kind % 2 == 0,
                    port,
                })
            },
            self.tr("请输入 1 到 65535 的端口号", "Port must be 1–65535"),
        )
    }
    fn scope(&self) -> Outcome {
        let p = self.db.head()?.policy;
        println!(
            "  {}  {}   TCP {}\n",
            self.tr("当前范围", "Current scope"),
            local(&p.mode, self.lang),
            series(&json!(p.ports))
        );
        let choice = field!(self.pick(
            self.tr("保护范围", "Scope"),
            &[
                self.tr("仅本机", "Host only"),
                "Docker",
                "Podman",
                self.tr("自动检测", "Auto-detect"),
                self.tr(
                    "仅 SSH，不接管网站或容器",
                    "SSH only, exclude websites and containers"
                )
            ]
        ));
        let mode = detect_mode(["host", "docker", "podman", "auto", "ssh"][choice - 1]);
        let mut args = vec!["scope".into(), mode.clone()];
        if !matches!(mode.as_str(), "host" | "ssh") {
            let defaults = if p.ports.is_empty() {
                "80,443".into()
            } else {
                p.ports
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            };
            let ports = field!(self.ask(
                &format!(
                    "{} [{defaults}]",
                    self.tr(
                        "TCP 外部端口，逗号分隔",
                        "External TCP ports, comma separated"
                    )
                ),
                |s| {
                    let v = if s.is_empty() {
                        defaults.clone()
                    } else {
                        s.split(',').map(str::trim).collect::<Vec<_>>().join(",")
                    };
                    (v.split(',').count() <= 128
                        && v.split(',').all(|n| n.parse::<u16>().is_ok_and(|p| p > 0)))
                    .then_some(v)
                },
                self.tr("请输入有效端口，例如 80,443", "Example: 80,443")
            ));
            args.extend(["--ports".into(), ports]);
        }
        self.preview(args)
    }
    fn service_edit(&self) -> Outcome {
        let p = self.db.head()?.policy;
        let sources = p.sources();
        self.run_cli(["service"])?;
        let options = [
            self.tr("按端口设置规则", "Set a rule by port"),
            self.tr("移除独立规则，恢复继承或停止覆盖", "Remove an override"),
        ];
        let remove =
            !p.services.is_empty() && field!(self.pick(self.tr("操作", "Action"), &options)) == 2;
        if remove {
            let keys = p
                .services
                .iter()
                .map(|r| r.entry.to_string())
                .collect::<Vec<_>>();
            let index = field!(self.pick(
                self.tr("移除哪条规则", "Which entry"),
                &keys.iter().map(String::as_str).collect::<Vec<_>>()
            ));
            return self.preview(vec![
                "service".into(),
                keys[index - 1].clone(),
                "--remove".into(),
            ]);
        }
        let entry = field!(self.path(false));
        let current = p.services.iter().find(|r| r.entry == entry);
        println!(
            "\n  {entry}    {}  {}",
            self.tr("已跳过", "Skipped"),
            current
                .map(|r| series(&json!(r.skip)))
                .unwrap_or_else(|| "—".into())
        );
        let mut args = vec!["service".to_owned(), entry.to_string()];
        if !sources.is_empty() {
            for (i, name) in sources.iter().enumerate() {
                println!("  {}  {name}", i + 1);
            }
            let skip = field!(self.ask(
                self.tr(
                    "跳过哪些来源？编号用逗号分隔，A 恢复全部，回车保留",
                    "Skip source numbers, A to restore all, Enter to keep"
                ),
                |s| {
                    if s.is_empty() {
                        return Some(String::new());
                    }
                    if s.eq_ignore_ascii_case("a") {
                        return Some("none".into());
                    }
                    s.split(',')
                        .map(|key| {
                            let key = key.trim();
                            key.parse::<usize>()
                                .ok()
                                .and_then(|i| i.checked_sub(1))
                                .and_then(|i| sources.get(i))
                                .or_else(|| {
                                    sources.iter().find(|name| name.eq_ignore_ascii_case(key))
                                })
                                .cloned()
                        })
                        .collect::<Option<Vec<_>>>()
                        .map(|v| v.join(","))
                },
                self.tr(
                    "请选择上面的来源编号或名称",
                    "Choose a listed source number or name"
                )
            ));
            if !skip.is_empty() {
                args.extend(["--skip".into(), skip]);
            }
        }
        let obs = field!(self.ask(
            self.tr(
                "1 仅观察   2 跟随全局   回车保留",
                "1 Observe only   2 Inherit   Enter to keep"
            ),
            |s| match s {
                "1" => Some("on"),
                "2" => Some("off"),
                "" => Some(""),
                _ => None,
            },
            self.tr("请选择 1 或 2，回车保留", "Choose 1, 2 or Enter")
        ));
        if !obs.is_empty() {
            args.extend(["--observe".into(), obs.into()]);
        }
        if args.len() == 2 {
            println!(
                "  {}",
                self.tr("没有选择变更，已保留原规则。", "No edits. Rules unchanged.")
            );
            return Ok(Pause);
        }
        self.preview(args)
    }
    fn lists(&self) -> Outcome {
        let kind = field!(self.pick(
            self.tr("名单", "List"),
            &[self.tr("白名单", "Allow"), self.tr("黑名单", "Block")]
        ));
        let op = field!(self.pick(
            self.tr("操作", "Action"),
            &[self.tr("添加", "Add"), self.tr("删除", "Remove")]
        ));
        self.edit_list(kind == 1, op == 1)
    }
    fn edit_list(&self, allow: bool, add: bool) -> Outcome {
        let ssh = self.db.head()?.policy.ssh_port;
        let ssh_option = format!("{} TCP {ssh}", self.tr("仅 SSH", "SSH only"));
        let scope = field!(self.pick(
            self.tr("适用范围，必须明确选择", "Choose scope explicitly"),
            &[
                &ssh_option,
                self.tr("指定其他入口", "Choose a service"),
                self.tr("全局，所有受管入口", "Global, all covered entries")
            ]
        ));
        let entry = match scope {
            1 => Some(Entry {
                forward: false,
                udp: false,
                port: ssh,
            }),
            2 => Some(field!(self.path(false))),
            _ => None,
        };
        let scope_label = entry.map(|e| e.to_string()).unwrap_or_else(|| {
            self.tr("全局 · 所有受管入口", "Global · all covered entries")
                .into()
        });
        println!("  {}   {scope_label}", self.tr("当前选择", "Scope"));
        let ips = field!(self.ask(
            self.tr(
                "IP 或网段，用空格或逗号分隔",
                "IP / CIDR, space or comma separated"
            ),
            |s| {
                let parts = s
                    .split(|c: char| c == ',' || c.is_whitespace())
                    .filter(|i| !i.is_empty())
                    .collect::<Vec<_>>();
                (!parts.is_empty() && parts.iter().all(|i| net(i).is_ok())).then(|| parts.join(","))
            },
            self.tr(
                "请检查地址和网段边界，例如 192.0.2.0/24",
                "Check IP or CIDR, e.g. 192.0.2.0/24"
            )
        ));
        let mut args = vec![
            "list".into(),
            (if allow { "allow" } else { "block" }).into(),
            (if add { "add" } else { "del" }).into(),
            ips,
        ];
        if let Some(e) = entry {
            args.extend(["--entry".into(), e.to_string()]);
        }
        self.preview(args)
    }
    fn export_policy(&self) -> Outcome {
        let s = self.db.state()?;
        let raw = config::export(&s.policy, s.generation)?;
        let what = field!(self.pick(
            self.tr("导出策略", "Export"),
            &[
                self.tr("保存到新文件，权限 0600", "Save new file (0600)"),
                self.tr("在终端查看 TOML", "Show TOML here")
            ]
        ));
        if what == 2 {
            println!("{raw}");
            return Ok(Pause);
        }
        let default = std::env::current_dir()?.join(format!("vps-policy-{}.toml", s.generation));
        loop {
            let input = field!(self.input(&format!(
                "{} [{}]",
                self.tr("文件路径", "Path"),
                default.display()
            )));
            if input == "0" {
                return Ok(Back);
            }
            let dest = if input.is_empty() {
                default.clone()
            } else {
                PathBuf::from(input)
            };
            let mut f = match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&dest)
            {
                Ok(f) => f,
                Err(e) => {
                    println!(
                        "  {}   {e}",
                        self.tr(
                            "未写入。请换一个新路径。",
                            "Not saved. Try a different path."
                        )
                    );
                    continue;
                }
            };
            f.write_all(raw.as_bytes())?;
            f.sync_all()?;
            println!(
                "  {}   {}",
                self.tr("策略已保存", "Policy saved"),
                dest.display()
            );
            return Ok(Pause);
        }
    }
    fn advanced(&self) -> Outcome {
        println!(
            "  {}",
            self.tr(
                "仅支持 vps-security 子命令。参数用空格分隔，执行前请复核。",
                "vps-security subcommands only. Separate arguments with spaces."
            )
        );
        println!("  --help  ·  status  ·  check 192.0.2.9 --compare  ·  rotate");
        let line = field!(self.input("vps-security"));
        if line == "0" || line.is_empty() {
            return Ok(Back);
        }
        let args = line.split_whitespace().collect::<Vec<_>>();
        let parsed = match Cli::try_parse_from(
            std::iter::once("vps-security").chain(args.iter().copied()),
        ) {
            Ok(cli) => cli,
            Err(error) => {
                error.print()?;
                return Ok(Pause);
            }
        };
        match parsed.action {
            Some(
                Action::Worker { .. }
                | Action::VerifyBuild { .. }
                | Action::Install { .. }
                | Action::Menu
                | Action::Monitor
                | Action::Listen
                | Action::Tick
                | Action::Boot
                | Action::Uninstall { .. }
                | Action::Confirm { .. }
                | Action::Cancel,
            )
            | None => {
                println!(
                    "  {}",
                    self.tr(
                        "请使用首页专用入口，内部命令不可从此执行。",
                        "Use dedicated menu controls. Internal commands unavailable."
                    )
                );
                return Ok(Pause);
            }
            _ => {}
        }
        println!("  vps-security {line}");
        if !self.confirm(self.tr(
            "命令可能直接写入系统，确认执行？",
            "This can modify the system. Run?",
        ))? {
            return Ok(Back);
        }
        if Command::new(&self.exe).args(args).status()?.success()
            && matches!(
                parsed.action,
                Some(Action::Update { check: false, .. } | Action::Rollback)
            )
        {
            return Ok(Exit);
        }
        Ok(Pause)
    }
    pub(super) fn run(&self, task: Task, seed: Option<IpAddr>) -> Outcome {
        if self.db.has("pending")?
            && !matches!(
                task,
                Explain | Logins | Daily | Timed | Counters | ReviewFeeds | Score
            )
        {
            println!(
                "  {}",
                self.tr(
                    "有待确认变更。返回首页后用 C 确认或 X 撤销。",
                    "Pending change. Return home and use C or X."
                )
            );
            return Ok(Pause);
        }
        if !matches!(
            task,
            Health | Daily | Timed | Logins | Score | Counters | Feeds | ReviewFeeds | Uninstall
        ) {
            println!(
                "  {}\n",
                self.tr("输入 0 取消，返回首页", "Enter 0 to cancel and return home")
            );
        }
        let tr = |zh: &'static str, en: &'static str| self.tr(zh, en);
        match task {
            Health => {
                self.run_cli(["health"])?;
            }
            Explain => return self.explain(seed),
            Logins => {
                self.run_cli(["logins"])?;
            }
            Daily => {
                self.run_cli(["report"])?;
            }
            Score => {
                self.run_cli(["score"])?;
            }
            Timed => {
                self.run_cli(["bans"])?;
            }
            Ban => {
                let mode = field!(self.pick(
                    tr("封禁方式", "Block type"),
                    &[
                        tr(
                            "临时封禁 · 单个 IP，1 秒至 30 天",
                            "Temporary · one IP, 1s to 30d"
                        ),
                        tr(
                            "永久封禁 · IP 或网段，不自动到期",
                            "Permanent · IP or CIDR, no expiry"
                        )
                    ]
                ));
                return if mode == 1 {
                    self.timed(false)
                } else {
                    self.edit_list(false, true)
                };
            }
            Trust => {
                let old = self.db.head()?.policy.ssh_port;
                println!("  SSH  ·  TCP {old}");
                let which = field!(self.pick(
                    tr("SSH 操作", "SSH action"),
                    &[
                        tr("更换 SSH 端口", "Move the SSH port"),
                        tr("设置或撤销临时信任", "Set or revoke temporary trust")
                    ]
                ));
                if which == 2 {
                    return self.timed(true);
                }
                let port = field!(self.ask(
                    tr("新 SSH 端口", "New SSH port"),
                    |s| {
                        s.parse::<u16>()
                            .ok()
                            .filter(|n| *n != old && (*n == 22 || *n >= 1024))
                    },
                    tr(
                        "请选择不同的端口 1024–65535，或 22",
                        "Choose another port from 1024–65535 or 22"
                    )
                ));
                return self.preview(vec!["ssh-port".into(), port.to_string()]);
            }
            Unban => {
                return self.unban(field!(self.ask(
                    tr("IP 或网段", "IP or CIDR"),
                    |s| net(s).ok(),
                    tr("请输入单个 IP 或完整网段", "Enter one IP or canonical CIDR")
                )));
            }
            Lists => return self.lists(),
            Scope => return self.scope(),
            Services => return self.service_edit(),
            Counters => {
                let view = summary(self.db)?;
                if view["entry_counters"]
                    .as_object()
                    .is_none_or(|v| v.is_empty())
                {
                    println!(
                        "  {}",
                        tr(
                            "暂时无法读取计数，请先检查防护状态。",
                            "Counters unavailable. Check health first."
                        )
                    );
                } else {
                    println!(
                        "  {}",
                        tr(
                            "本次重载后的包数 · 默认项汇总未单独设置的入口",
                            "Packets since reload. Defaults aggregate other entries."
                        )
                    );
                    for (key, row) in view["entry_counters"].as_object().unwrap() {
                        let name = match key.as_str() {
                            "host/default" => tr("本机默认", "Local default"),
                            "dnat/tcp/default" => tr("转发 TCP 默认", "DNAT TCP default"),
                            value => value,
                        };
                        println!(
                            "  {name:<20}  {}   {}",
                            local(strval(&row["action"]), self.lang),
                            row["packets"]
                        );
                    }
                }
            }
            Profile => {
                let n = field!(self.pick(
                    tr("选择防护等级", "Select protection level"),
                    &[
                        tr(
                            "轻量   关闭 SSH 限速、自动封禁和自愈",
                            "Light · no SSH rate limit, auto-ban or repair"
                        ),
                        tr(
                            "标准   开启限速和自愈，暂停自动封禁",
                            "Standard · rate limit and repair, no new bans"
                        ),
                        tr(
                            "严格   开启限速、自愈和守卫，保留场景与期限",
                            "Strict · rate, repair and guard, keep detection actions"
                        )
                    ]
                ));
                return self.preview(vec![
                    "profile".into(),
                    ["light", "standard", "strict"][n - 1].into(),
                ]);
            }
            Observe | Harden => {
                let harden = task == Harden;
                let p = self.db.head()?.policy;
                let (cmd, enabled, on, off) = if harden {
                    (
                        "harden",
                        p.harden,
                        tr("开启内核加固", "Enable hardening"),
                        tr("恢复原内核参数", "Restore original settings"),
                    )
                } else {
                    (
                        "observe",
                        p.observe,
                        tr("只观察，停止本工具的拦截", "Observe only, stop blocking"),
                        tr(
                            "恢复拦截，独立观察入口除外",
                            "Enforce except observe-only entries",
                        ),
                    )
                };
                let target = if enabled { off } else { on };
                println!(
                    "  {}  {}",
                    tr("当前", "Now"),
                    if enabled { on } else { off }
                );
                println!("  {}  {target}", tr("拟切换至", "Switch to"));
                return self.preview(vec![cmd.into(), if enabled { "off" } else { "on" }.into()]);
            }
            Feeds => {
                let status = summary(self.db)?;
                let errors = &status["source_errors"];
                if status["configured"] == true {
                    let s = self.db.state()?;
                    if s.feeds.is_empty() {
                        println!(
                            "  {}",
                            tr(
                                "当前没有在线来源。选择 24 预览启用。",
                                "No feeds. Use 24 to enable."
                            )
                        );
                    }
                    for (name, f) in s.feeds {
                        println!(
                            "  {name}   {} {}   {} {}s   {}",
                            f.nets.len(),
                            tr("个网段", "networks"),
                            tr("缓存年龄", "Cache age"),
                            (now() - f.fetched).max(0),
                            if feeds::validate(&name, &f, None).is_err() {
                                tr("需刷新", "Needs refresh")
                            } else if s.stale.contains(&name) {
                                tr("沿用缓存", "Fallback")
                            } else {
                                tr("有效", "Valid")
                            }
                        );
                    }
                } else {
                    println!(
                        "  {}",
                        tr(
                            "未启用防护，请重跑安装命令。",
                            "Inactive. Re-run the installer."
                        )
                    );
                }
                if let Some(rows) = errors.as_object() {
                    for (name, row) in rows {
                        let wait = (row["due"].as_i64().unwrap_or_default() - now()).max(0);
                        println!(
                            "  ! {name}   {}   {} {wait}s",
                            strval(&row["reason"]),
                            tr("距重试", "Retry in")
                        );
                    }
                }
            }
            Refresh => {
                if self.db.head()?.policy.sources().is_empty() {
                    println!(
                        "  {}",
                        tr(
                            "没有可刷新的来源。选择 24 启用。",
                            "No feeds enabled. Use 24."
                        )
                    );
                    return Ok(Pause);
                }
                if !self.confirm(tr(
                    "下载并应用通过校验的新名单？",
                    "Download and apply validated feeds?",
                ))? {
                    return Ok(Back);
                }
                self.run_cli(["refresh"])?;
            }
            Online => {
                println!(
                    "  {}",
                    tr(
                        "预览将下载 AS31898 及双栈 DROP。已有来源会保留。",
                        "Preview fetches AS31898 and dual-stack DROP. Other feeds are retained."
                    )
                );
                return self.preview(vec!["online".into()]);
            }
            ReviewFeeds => {
                let names = self.db.head()?.policy.sources();
                if names.is_empty() {
                    println!(
                        "  {}",
                        tr(
                            "没有已启用的来源。选择 24 查看默认来源。",
                            "No active feeds. Use 24 to see defaults."
                        )
                    );
                    return Ok(Pause);
                }
                let labels = names.iter().map(String::as_str).collect::<Vec<_>>();
                let i =
                    field!(self.pick(tr("核对本地候选快照", "Review a cached candidate"), &labels));
                let doc = self.read_cli(&["candidate".into(), names[i - 1].clone()])?;
                display(&doc, self.lang);
                if doc["approval_required"] == true {
                    println!(
                        "  {}",
                        tr(
                            "需逐项核对本次刷新列出的所有异常来源。此处使用刷新返回的整批摘要。",
                            "Review every flagged feed first. Use the batch digest returned by refresh."
                        )
                    );
                    let digest = field!(self.ask(
                        tr("整批审批摘要，0 返回", "Batch digest, 0 to return"),
                        |s| {
                            (s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit()))
                                .then(|| s.to_string())
                        },
                        tr("需要 64 位十六进制摘要", "Expected a 64-digit hex digest")
                    ));
                    if self.confirm(tr(
                        "已核对本批全部差异，批准本次刷新？",
                        "Approve the entire reviewed batch?",
                    ))? {
                        self.run_cli(["refresh", "--approve", &digest])?;
                    }
                }
            }
            Telegram => {
                self.run_cli(["telegram", "status"])?;
                let n = field!(self.pick(
                    tr("通知操作", "Notifications"),
                    &[
                        tr("配置 Telegram", "Configure Telegram"),
                        tr("发送测试通知", "Send test message"),
                        tr("关闭并删除令牌", "Disable and remove token")
                    ]
                ));
                if n != 1
                    && !self.confirm(tr("确认执行以上操作？", "Proceed with selected action?"))?
                {
                    return Ok(Back);
                }
                self.run_cli(["telegram", ["enable", "test", "disable"][n - 1]])?;
            }
            Audit => {
                let doc = self.read_cli(&["audit".into()])?;
                display(&doc, self.lang);
                if self.confirm(tr(
                    "已核实全部变化，使用当前状态替换可信基线？",
                    "Reviewed all changes? Replace trusted baseline?",
                ))? {
                    self.run_cli([
                        "audit",
                        "--record",
                        "--digest",
                        doc["baseline_digest"].as_str().context("missing digest")?,
                    ])?;
                } else {
                    return Ok(Back);
                }
            }
            Center | Access | Keys | AllowSSH | Containers | Intel | Notify | Behavior
            | Escalate | Baseline => return self.extra(task),
            Export => return self.export_policy(),
            Import => {
                let file = field!(self.ask(
                    tr("本机 TOML 文件路径", "Local TOML path"),
                    |s| (!s.starts_with('-') && Path::new(s).is_file()).then(|| s.to_string()),
                    tr("请输入存在的文件路径", "Enter an existing file path")
                ));
                return self.preview(vec!["apply".into(), file]);
            }
            History => {
                let data = self.db.history()?;
                display(&data, self.lang);
                let Some(rows) = data.as_array().filter(|r| !r.is_empty()) else {
                    return Ok(Pause);
                };
                let revision = field!(self.ask(
                    tr(
                        "输入要恢复的历史编号，回车返回",
                        "Revision to restore, Enter to return"
                    ),
                    |s| {
                        (s.is_empty()
                            || s.parse::<i64>()
                                .is_ok_and(|n| rows.iter().any(|r| r["revision"] == n)))
                        .then(|| s.to_string())
                    },
                    tr("请从上方历史编号中选择", "Choose a listed revision")
                ));
                if revision.is_empty() {
                    return Ok(Back);
                }
                return self.preview(vec!["revert".into(), revision]);
            }
            Repair => {
                if self.run_cli(["health"])? {
                    println!(
                        "  {}",
                        tr("核验通过，无需修复。", "Checks passed. No repair needed.")
                    );
                } else if self.confirm(tr(
                    "尝试修复受管规则和索引？",
                    "Attempt repair of managed rules and indexes?",
                ))? {
                    self.run_cli(["health", "--repair"])?;
                }
            }
            Update => {
                let doc = self.read_cli(&["update".into(), "--check".into()])?;
                display(&doc, self.lang);
                if doc["update_available"] == true
                    && self.confirm(tr("升级到上述版本？", "Install this update?"))?
                    && self.run_cli(["update", strval(&doc["latest"])])?
                {
                    return Ok(Exit);
                }
            }
            Rollback => {
                if !self.db.has("previous")? {
                    println!(
                        "  {}",
                        tr("没有可用的程序备份。", "No program backup available.")
                    );
                    return Ok(Pause);
                }
                if self.confirm(tr(
                    "恢复上一次备份的程序和服务？",
                    "Restore previous program and services?",
                ))? && self.run_cli(["rollback"])?
                {
                    return Ok(Exit);
                }
            }
            Advanced => return self.advanced(),
            Uninstall => {
                println!(
                    "  {}",
                    tr(
                        "将撤销受管防护和加固，移除服务、程序和通知令牌。",
                        "Removes protection, hardening, services, program and token."
                    )
                );
                let op = field!(self.input(tr(
                    "REMOVE 保留历史，PURGE 永久删除数据，回车取消",
                    "REMOVE keeps history, PURGE erases data, Enter cancels"
                )));
                let mut args = vec!["uninstall", "--confirm"];
                match op.as_str() {
                    "PURGE" => args.push("--purge"),
                    "REMOVE" => {}
                    _ => return Ok(Back),
                }
                if self.run_cli(args)? {
                    return Ok(Exit);
                }
            }
        }
        Ok(Pause)
    }
}
