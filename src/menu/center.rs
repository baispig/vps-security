use super::*;
impl Console<'_> {
    pub(in crate::menu) fn credentials(&self) -> Outcome {
        let tr = |zh: &'static str, en: &'static str| self.tr(zh, en);
        let status = self.read_cli(&["credentials".into()])?;
        display(&status, self.lang);
        let n = field!(self.pick(
            tr(
                "SSH 凭据管理 · 当前管理账号",
                "SSH credentials · current administrator"
            ),
            &[
                tr(
                    "电脑生成 Ed25519 密钥并复制",
                    "Create and copy a key on your computer"
                ),
                tr("添加设备公钥", "Enroll public key"),
                tr(
                    "迁移到仅公钥登录 · 先验证再关闭密码",
                    "Migrate to key-only sign-in"
                ),
                tr(
                    "轮换密钥 · 验证后自动吊销旧密钥",
                    "Rotate key and revoke old key"
                ),
                tr(
                    "吊销设备 · 需另一把密钥确认",
                    "Revoke device using another key"
                ),
                tr("手动修改系统密码", "Change system password"),
                tr(
                    "生成强密码并修改 · 一次显示",
                    "Generate, apply and show once"
                ),
                tr("密码轮换提醒", "Password rotation reminders")
            ]
        ));
        if n == 1 {
            println!(
                "{}",
                tr(
                    "在自己电脑上运行仓库的 scripts/device.ps1 或 scripts/device.sh，按提示设口令。也可直接运行",
                    "Run scripts/device.ps1 or scripts/device.sh on your own computer, or use"
                )
            );
            println!("  ssh-keygen -t ed25519 -a 64 -f ~/.ssh/vps_device");
            println!(
                "{}",
                tr(
                    "已有同名文件时请选择新文件名。仅复制 .pub 公钥到 2、3 或 4，私钥仅保留在本机。",
                    "Use a fresh filename. Copy only the .pub line to 2, 3 or 4. Keep the private key local."
                )
            );
            return Ok(Pause);
        }
        if n == 6 || n == 7 {
            self.run_cli(["credentials", if n == 6 { "password" } else { "generate" }])?;
            return Ok(Pause);
        }
        if n == 8 {
            let days = field!(self.value(tr(
                "轮换周期（天）· 提前 7 天提醒，输入 off 关闭",
                "Days · warn 7 days ahead, off to disable"
            )));
            self.run_cli([
                "credentials",
                "remind",
                "--days",
                if days == "off" { "0" } else { &days },
            ])?;
            return Ok(Pause);
        }
        let mut args = vec![
            "credentials".into(),
            ["add", "migrate", "rotate", "revoke"][n - 2].into(),
        ];
        if n >= 4 {
            let list = status["devices"].as_array().context("设备列表不可用")?;
            ensure!(
                !list.is_empty(),
                "未找到可操作的公钥，请用 13 核对授权文件。"
            );
            let choices = list
                .iter()
                .map(|r| {
                    format!(
                        "{}  {}",
                        r["device"].as_str().unwrap_or_default(),
                        r["fingerprint"].as_str().unwrap_or_default()
                    )
                })
                .collect::<Vec<_>>();
            let k = field!(self.pick(
                tr("选择旧设备", "Choose old device"),
                &choices.iter().map(String::as_str).collect::<Vec<_>>()
            ));
            args.extend([
                "--fingerprint".into(),
                list[k - 1]["fingerprint"]
                    .as_str()
                    .context("缺少指纹")?
                    .into(),
            ]);
        }
        if n != 5 {
            let name = field!(self.value(tr("设备名（如 办公电脑）", "Device label")));
            let key = field!(self.value(tr(
                "仅粘贴 ssh-ed25519 公钥，切勿输入私钥",
                "Paste ssh-ed25519 public key only"
            )));
            ensure!(key.starts_with("ssh-ed25519 "), "需要 .pub 公钥");
            args.extend(["--device".into(), name, "--public-key".into(), key]);
        }
        self.preview(args)
    }
    fn value(&self, prompt: &str) -> Result<Option<String>> {
        self.ask(
            prompt,
            |s| (!s.is_empty() && !s.starts_with('-')).then(|| s.to_owned()),
            self.tr("需要有效值", "Enter a value"),
        )
    }
    fn severity(&self) -> Result<Option<usize>> {
        self.pick(
            self.tr("最低级别", "Minimum severity"),
            &[
                self.tr("信息", "Info"),
                self.tr("提醒", "Warning"),
                self.tr("高危", "High"),
                self.tr("紧急", "Critical"),
            ],
        )
    }
    fn incident_center(&self) -> Outcome {
        let tr = |zh: &'static str, en: &'static str| self.tr(zh, en);
        self.run_cli(["events", "--open", "--limit", "8"])?;
        let n = field!(self.pick(
            tr("事件操作", "Action"),
            &[
                tr("查看近期全部事件", "Recent events"),
                tr("按最低风险级别", "By severity"),
                tr("按来源或对象", "By subject"),
                tr("按事件类型", "By kind"),
                tr("查看详情并标记已审阅", "Review by ID"),
                tr("导出最近 500 条为 JSON", "Export last 500 to JSON")
            ]
        ));
        match n {
            1 => self.run_cli(["events"])?,
            2 => self.run_cli([
                "events",
                "--level",
                incidents::LEVELS[field!(self.severity()) - 1],
            ])?,
            3 | 4 => {
                let v = field!(self.value(if n == 3 {
                    tr("对象或 IP", "Subject or IP")
                } else {
                    tr("事件类型，例如 failed", "Kind, e.g. failed")
                }));
                self.run_cli(["events", if n == 3 { "--subject" } else { "--kind" }, &v])?
            }
            5 => {
                let id = field!(self.value(tr("事件编号", "Incident ID")));
                let doc = self.read_cli(&["events".into(), "--id".into(), id.clone()])?;
                display(&doc, self.lang);
                if doc["incidents"][0]["id"].is_number()
                    && doc["incidents"][0]["resolved"].is_null()
                    && self.confirm(tr(
                        "标为已审阅？封禁和防护策略不变",
                        "Mark reviewed? Rules stay unchanged.",
                    ))?
                {
                    self.run_cli(["events", "--resolve", &id])?;
                }
                true
            }
            _ => {
                let file = field!(self.value(tr(
                    "新文件路径，含 IP 等敏感信息",
                    "New file path, includes sensitive IPs"
                )));
                self.run_cli(["events", "--limit", "500", "--export", &file])?
            }
        };
        Ok(Pause)
    }
    pub(super) fn extra(&self, task: Task) -> Outcome {
        let tr = |zh: &'static str, en: &'static str| self.tr(zh, en);
        match task {
            Center => return self.incident_center(),
            Keys => {
                self.run_cli(["keys"])?;
            }
            Escalate => {
                if !self.run_cli(["defense"])? {
                    return Ok(Pause);
                }
                let enabled = self.db.head()?.policy.guard;
                let choice = field!(self.pick(
                    tr("SSH 防御", "SSH defense"),
                    &[
                        tr(
                            "推荐 · 限速和两种自动封禁，第 5 次处罚起永久封单 IP",
                            "Recommended · limit rate, ban fast + slow, permanent on strike 5"
                        ),
                        tr(
                            "限时 · 相同检测和限速，最长 30 天",
                            "Limited · same checks and rate limit, up to 30 days"
                        ),
                        if enabled {
                            tr(
                                "暂停新封禁 · 已有封禁和限速不变",
                                "Pause new bans · keep existing bans and rate settings",
                            )
                        } else {
                            tr(
                                "按原有场景恢复自动封禁 · 限速不变",
                                "Resume saved detection settings · keep rate limit",
                            )
                        },
                        tr("自定义递进期限", "Customize escalation"),
                        tr("调整各场景动作", "Detection actions"),
                        tr("查看当前封禁", "Active bans"),
                        tr("解除误封", "Unblock an address"),
                        tr("调整限速、自愈和防护等级", "Rate limit and repair presets"),
                        tr("检查或增强公钥日志 · 12", "Review key logging · 12"),
                        tr("查看认证记录 · 15", "Recent logins · 15"),
                    ]
                ));
                match choice {
                    1..=3 => {
                        return self.preview(vec![
                            "defense".into(),
                            [
                                "recommended",
                                "limited",
                                if enabled { "pause" } else { "resume" },
                            ][choice - 1]
                                .into(),
                        ]);
                    }
                    5 => return self.run(Behavior, None),
                    6 => return self.run(Timed, None),
                    7 => return self.run(Unban, None),
                    8 => return self.run(Profile, None),
                    9 => return self.run(Access, None),
                    10 => return self.run(Logins, None),
                    _ => {
                        let mut args = vec!["defense".into()];
                        let mut d = self.db.head()?.policy.defense;
                        let durations = field!(self.value(tr(
                            "递增秒数，逗号分隔",
                            "Increasing seconds, comma separated"
                        )));
                        d.ladder = durations
                            .split(',')
                            .map(|n| n.trim().parse())
                            .collect::<std::result::Result<Vec<u32>, _>>()?;
                        let k = field!(self.value(tr(
                            "第几次永久封禁 2–20，填 n 永不永久封禁",
                            "Permanent at 2–20 or n for never"
                        )));
                        d.permanent_after = if k == "n" { None } else { Some(k.parse()?) };
                        d.validate()?;
                        args.extend(["custom".into(), toml::to_string(&d)?]);
                        return self.preview(args);
                    }
                }
            }
            Behavior => {
                if !self.run_cli(["defense"])? {
                    return Ok(Pause);
                }
                let i = field!(self.pick(
                    tr("检测场景", "Scenario"),
                    &[
                        tr("快速失败", "Fast failures"),
                        tr("低频尝试", "Slow failures"),
                        tr("多来源失败", "Distributed failures"),
                        tr("失败后成功", "Success after failures"),
                        tr("新登录来源", "New SSH source"),
                        tr("账号与权限", "Identity changes"),
                        tr("监听变化", "Listener changes")
                    ]
                ));
                let labels = [
                    tr("停用", "Off"),
                    tr("仅记录", "Observe"),
                    tr("告警", "Alert"),
                    tr("自动封禁", "Block"),
                ];
                let n = field!(self.pick(
                    tr("处理方式", "Response"),
                    &labels[..if i <= 2 { 4 } else { 3 }]
                ));
                return self.preview(vec![
                    "defense".into(),
                    [
                        "fast",
                        "slow",
                        "distributed",
                        "after_failure",
                        "new_login",
                        "identity",
                        "listener",
                    ][i - 1]
                        .into(),
                    ["off", "observe", "alert", "block"][n - 1].into(),
                ]);
            }
            Access => {
                if !self.run_cli(["ssh-access"])? {
                    return Ok(Pause);
                }
                println!(
                    "  {}",
                    tr(
                        "保留当前窗口。用相同账号通过公钥新建 SSH 连接确认，超时将恢复。",
                        "Keep this session. Reconnect using a key with the same user or the change rolls back."
                    )
                );
                let n = field!(self.pick(
                    tr("登录策略", "Sign-in policy"),
                    &[
                        tr("仅允许公钥认证", "Require public key"),
                        tr("禁止 Root 直接登录", "Deny root"),
                        tr("关闭空闲会话通道", "Session inactivity timeout"),
                        tr("恢复上一次托管设置", "Restore previous settings"),
                        tr("移除本工具的登录设置", "Remove managed settings"),
                        tr(
                            "增强公钥日志 · INFO → VERBOSE",
                            "Detailed key logs · INFO → VERBOSE"
                        ),
                        tr("仅撤销本工具的日志设置", "Remove managed LogLevel only"),
                        tr(
                            "凭据中心 · 密码、设备与密钥迁移",
                            "Credentials · password, devices, migration"
                        )
                    ]
                ));
                if n == 8 {
                    return self.credentials();
                }
                let mut args = vec![
                    "ssh-access".into(),
                    [
                        "keys",
                        "no-root",
                        "idle",
                        "restore",
                        "reset",
                        "verbose",
                        "log-default",
                    ][n - 1]
                        .into(),
                ];
                if n == 3 {
                    args.push(field!(
                        self.value(tr("空闲分钟数 5–1440", "Idle minutes 5–1440"))
                    ));
                }
                return self.preview(args);
            }
            AllowSSH => {
                self.run_cli(["ssh-allow"])?;
                println!(
                    "  {}",
                    tr(
                        "仅管理地址和下列来源可新建 SSH 连接。未列入的地址族也会被限制。",
                        "Only the management IP and listed networks may start SSH connections. Omitted families are denied."
                    )
                );
                let v = field!(self.value(tr(
                    "IP 或 CIDR，逗号分隔，none 清空限制",
                    "Comma-separated IPs/CIDRs, none clears"
                )));
                return self.preview(vec!["ssh-allow".into(), v]);
            }
            Containers => {
                self.run_cli(["containers"])?;
                let i = field!(self.pick(
                    tr(
                        "预览补齐公网或通配绑定的 DNAT 规则，覆盖同端口全部地址",
                        "Preview DNAT protection on all addresses for exposed ports"
                    ),
                    &["Docker", "Podman"]
                ));
                return self.preview(vec![
                    "containers".into(),
                    ["docker", "podman"][i - 1].into(),
                    "--protect".into(),
                ]);
            }
            Intel => {
                self.run_cli(["sources"])?;
                let name = field!(self.value(tr(
                    "选择来源，例如 AS31898、DROP4、DROP6 或 DShield",
                    "Feed name, e.g. AS31898, DROP4, DROP6, DShield"
                )));
                let i = field!(self.pick(
                    tr("处理方式", "Action"),
                    &[
                        tr(
                            "停用，移除该来源的入口例外",
                            "Disable and clear per-port exceptions"
                        ),
                        tr("仅统计命中", "Count only"),
                        tr("参与拦截，服从入口和全局观察模式", "Block unless observing")
                    ]
                ));
                let mut a = vec![
                    "sources".into(),
                    name.clone(),
                    ["off", "observe", "block"][i - 1].into(),
                ];
                if name == "DShield" && i != 1 {
                    if !self.confirm(tr(
                        "确认仅非商业使用并接受 DShield CC BY-NC-SA 2.5？",
                        "Accept DShield CC BY-NC-SA 2.5 for noncommercial use?",
                    ))? {
                        return Ok(Back);
                    }
                    a.push("--accept-dshield".into())
                }
                return self.preview(a);
            }
            Baseline => {
                self.run_cli(["baseline"])?;
                let n = field!(self.pick(
                    tr("离线基线", "Offline baseline"),
                    &[
                        tr("导出已核验的基线", "Export saved baseline"),
                        tr("与外部可信基线对比", "Compare to trusted export")
                    ]
                ));
                let file = field!(self.value(tr("文件路径", "File path")));
                if n == 1 {
                    self.run_cli(["baseline", "--export", &file])?;
                } else {
                    let sha = field!(self.value(tr("独立保存的 SHA-256", "Trusted SHA-256")));
                    self.run_cli(["baseline", "--verify", &file, "--sha256", &sha])?;
                }
            }
            Notify => {
                let n = field!(self.severity());
                if !self.confirm(tr(
                    "更新事件通知最低级别？",
                    "Set the notification threshold?",
                ))? {
                    return Ok(Back);
                }
                self.run_cli(["notify", incidents::LEVELS[n - 1]])?;
            }
            _ => bail!("invalid task"),
        }
        Ok(Pause)
    }
}
