use crate::ui::{dashboard, display, local, series, strval};
use crate::*;
use std::io::{self, IsTerminal};
type Group = (
    &'static str,
    &'static str,
    [(u8, &'static str, &'static str); 5],
);
const GROUPS: [Group; 6] = [
    (
        "状态与诊断",
        "Diagnostics",
        [
            (1, "健康检查", "Health"),
            (18, "查 IP 拦截原因", "Explain IP"),
            (4, "今日报告", "Daily report"),
            (24, "尝试修复", "Repair rules"),
            (13, "执行高级命令", "Advanced command"),
        ],
    ),
    (
        "服务防护",
        "Protection",
        [
            (25, "服务与转发范围", "Service scope"),
            (16, "选择防护等级", "Preset"),
            (27, "切换观察与拦截", "Observe / block"),
            (23, "临时信任 SSH", "SSH trust"),
            (15, "解除临时封禁", "Unban IP"),
        ],
    ),
    (
        "名单与来源",
        "Lists and feeds",
        [
            (17, "编辑黑白名单", "Allow / block"),
            (14, "临时封禁 IP", "Ban IP"),
            (5, "查看限时名单", "Timed entries"),
            (6, "刷新在线名单", "Refresh feeds"),
            (26, "启用默认名单", "Default feeds"),
        ],
    ),
    (
        "主机审计",
        "Host and policy",
        [
            (2, "安全评分", "Security score"),
            (3, "巡检与审计基线", "Host audit"),
            (20, "设置内核加固", "Kernel hardening"),
            (7, "导出当前策略", "Export policy"),
            (21, "导入策略文件", "Import policy"),
        ],
    ),
    (
        "事件与通知",
        "Events and alerts",
        [
            (8, "SSH 登录记录", "SSH events"),
            (10, "查看通知状态", "Alert status"),
            (19, "设置 Telegram", "Set up Telegram"),
            (9, "查看历史版本", "Policy history"),
            (22, "回退策略", "Restore policy"),
        ],
    ),
    (
        "变更与维护",
        "Maintenance",
        [
            (11, "确认变更", "Confirm change"),
            (12, "撤销变更", "Cancel change"),
            (28, "检查程序更新", "Check updates"),
            (29, "回退程序", "Rollback program"),
            (30, "卸载程序", "Uninstall"),
        ],
    ),
];
fn columns() -> usize {
    // SAFETY: TIOCGWINSZ writes to a valid winsize buffer on this stack.
    let mut size: libc::winsize = unsafe { std::mem::zeroed() };
    let ok = unsafe { libc::ioctl(1, libc::TIOCGWINSZ, &mut size) };
    match (ok, size.ws_col) {
        (0, 1..=47) => 1,
        (0, 48..=71) => 2,
        _ => 3,
    }
}
fn grid(en: bool, cols: usize) -> String {
    let mut screen = String::new();
    for section in GROUPS.chunks(cols) {
        for row in 0..=5 {
            let mut line = String::new();
            for (zh, eng, items) in section {
                let text = if row == 0 {
                    format!("  {}", if en { eng } else { zh })
                } else {
                    let (num, zh, eng) = items[row - 1];
                    format!("  {num:>2} {}", if en { eng } else { zh })
                };
                let width: usize = text.chars().map(|c| if c.is_ascii() { 1 } else { 2 }).sum();
                line.push_str(&text);
                line.push_str(&" ".repeat(24usize.saturating_sub(width)));
            }
            if row == 0 {
                screen.push_str("\x1b[1;36m");
                screen.push_str(line.trim_end());
                screen.push_str("\x1b[0m\n");
            } else {
                screen.push_str(line.trim_end());
                screen.push('\n');
            }
        }
        screen.push('\n');
    }
    screen
}
#[test]
fn shortcuts_are_unique() {
    let mut keys = GROUPS
        .iter()
        .flat_map(|g| g.2.iter().map(|item| item.0))
        .collect::<Vec<_>>();
    keys.sort_unstable();
    assert_eq!(keys, (1..=30).collect::<Vec<_>>());
    for en in [false, true] {
        assert_eq!(grid(en, 3).lines().count(), 14);
    }
}

fn home(v: &Value, en: bool, services: &str, mode: &str, trend: &str) {
    let lang = if en { "en" } else { "zh" };
    let tr = |k: &str| local(strval(&v[k]), lang);
    let flag = |k: &str| match (v[k] == true, en) {
        (true, true) => "on",
        (false, true) => "off",
        (true, false) => "开",
        _ => "关",
    };
    let color = match strval(&v["verification"]) {
        "verified" => "32",
        "fault" => "31",
        _ => "33",
    };
    println!(
        "  \x1b[1mVPS Security {}\x1b[0m    \x1b[1;{color}m{}\x1b[0m    {} · {}    #{}",
        env!("CARGO_PKG_VERSION"),
        tr("verification"),
        tr("firewall"),
        tr("profile"),
        v["generation"].as_u64().unwrap_or(0)
    );
    if v["configured"] != true {
        dashboard(v, en);
        return;
    }
    let mut ports = series(&v["ports"]);
    if ports == "—" {
        ports = if en { "none" } else { "未覆盖" }.into()
    } else if ports.len() > 19 {
        ports = format!("{}…", &ports[..18]);
    }
    let age = v["last_deep_check"]["at"]
        .as_i64()
        .map(|t| format!("{}s", (now() - t).max(0)))
        .unwrap_or_else(|| "—".into());
    let services = if services.len() > 33 {
        format!("{}…", &services[..30])
    } else {
        services.into()
    };
    if en {
        println!(
            "  {} · DNAT {ports} · SSH {} · {} feeds · {} stale",
            tr("mode"),
            v["ssh"],
            v["feed_count"],
            v["stale_count"]
        );
        println!(
            "  SSH guard {} · rate {} · harden {} · heal {} · alerts {}",
            flag("guard"),
            flag("rate"),
            flag("harden"),
            flag("heal"),
            flag("telegram")
        );
        println!(
            "  Services {services} · last check {age} · timed {}",
            v["active_entries"]
        );
        println!(
            "  Daily drops {trend}   Since reload  {} drops / {} observed",
            v["drops_since_reload"], v["observed_since_reload"]
        );
    } else {
        println!(
            "  {}  ·  转发 {ports}  ·  SSH {}  ·  名单 {} 个来源，{} 异常",
            tr("mode"),
            v["ssh"],
            v["feed_count"],
            v["stale_count"]
        );
        println!(
            "  SSH 封禁 {}   限速 {}   加固 {}   自愈 {}   通知 {}   限时条目 {}",
            flag("guard"),
            flag("rate"),
            flag("harden"),
            flag("heal"),
            flag("telegram"),
            v["active_entries"]
        );
        println!(
            "  检测服务 {services}  ·  独立入口 {}  ·  上次深检 {age} 前",
            v["entry_count"]
        );
        println!(
            "  每日丢包  {trend}    重载后丢包 {}  ·  观察命中 {}",
            v["drops_since_reload"], v["observed_since_reload"]
        );
    }
    let hint = if let Some(t) = v["pending_until"].as_i64() {
        let r = (t - now()).max(0);
        if en {
            format!("{r}s left · new SSH → 11 confirm · 12 cancel")
        } else {
            format!("还剩 {r} 秒。新 SSH 连接选 11 确认，或在这里选 12 撤销。")
        }
    } else if v["verification"] == "fault" {
        if en {
            "Problem detected · 1 Health before 24 Repair".into()
        } else {
            "检测到异常。先选 1 查看原因，再决定是否用 24 修复。".into()
        }
    } else if let Some(t) = v["retry"]["due"].as_i64() {
        let secs = (t - now()).max(0);
        if en {
            format!("{} · retry in ~{secs}s", strval(&v["retry"]["source"]))
        } else {
            format!(
                "{} 暂时不可用，约 {secs} 秒后可重试。",
                strval(&v["retry"]["source"])
            )
        }
    } else if v["feed_count"] == 0 {
        if en {
            "Offline · 26 Enable default feeds".into()
        } else {
            "未加载 AS31898 和 DROP。选 26 预览启用。".into()
        }
    } else if v["mode"] == "host" && mode != "host" {
        if en {
            format!("{mode} detected · 25 Review forwarding")
        } else {
            format!("检测到 {mode}，转发端口未覆盖。选 25 查看范围。")
        }
    } else if v["firewall"] == "observe" {
        if en {
            "Only counting matches · 27 Switch to enforcement".into()
        } else {
            "只记录命中。确认流量正常后，选 27 开始拦截。".into()
        }
    } else if en {
        "18 Explain IP · 1 Check protection · 25 Change scope".into()
    } else {
        "排查误封选 18，检查防护选 1，修改防护范围选 25。".into()
    };
    println!("  \x1b[33m› {hint}\x1b[0m");
}
pub fn menu(db: &Db, lang: &str) -> Result<()> {
    ensure!(
        io::stdin().is_terminal() && io::stdout().is_terminal(),
        "interactive terminal required"
    );
    let en = lang == "en";
    let ask = |s: &str| -> Result<String> {
        print!("{s} > ");
        io::stdout().flush()?;
        let mut input = String::new();
        ensure!(io::stdin().read_line(&mut input)? > 0, "end of input");
        Ok(input.trim().to_string())
    };
    let detected = host::services();
    let services = if detected.is_empty() {
        "—".into()
    } else {
        detected.join(", ")
    };
    let mode = detect_mode("auto");
    let label = |zh: &'static str, english: &'static str| if en { english } else { zh };
    let exe = std::env::current_exe()?;
    loop {
        print!("\x1b[2J\x1b[H");
        let mut q =
            db.0.prepare("SELECT drops FROM days ORDER BY day DESC LIMIT 14")?;
        let mut data = q
            .query_map([], |r| r.get::<_, i64>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(q);
        data.reverse();
        let max = *data.iter().max().unwrap_or(&1).max(&1);
        let trend = data
            .iter()
            .map(|v| {
                ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'][(*v as f64 / max as f64 * 7.) as usize]
            })
            .collect::<String>();
        let summary = summary(db);
        match &summary {
            Ok(s) => home(
                s,
                en,
                &services,
                &mode,
                if trend.is_empty() { "—" } else { &trend },
            ),
            Err(e) => eprintln!("  ! {e:#} · sudo vps-security health"),
        }
        print!("\n{}", grid(en, columns()));
        print!(
            "{}",
            label(
                "  0 退出   回车刷新   输入编号或关键词查找      选择 > ",
                "  0 Exit   Enter refresh   Number or keyword    Select > "
            )
        );
        io::stdout().flush()?;
        let mut input = String::new();
        if io::stdin().read_line(&mut input)? == 0 {
            return Ok(());
        }
        let mut choice = input.trim().to_string();
        if choice.is_empty() {
            continue;
        }
        if choice == "0" || choice == "q" {
            return Ok(());
        }
        let items = || GROUPS.iter().flat_map(|g| g.2.iter());
        if !items().any(|i| i.0.to_string() == choice) {
            let key = choice.to_ascii_lowercase();
            let mut found = Vec::new();
            for (num, zh, eng) in items() {
                if zh.to_ascii_lowercase().contains(&key)
                    || eng.to_ascii_lowercase().contains(&key)
                    || (key == "解封" && matches!(*num, 15 | 18))
                    || (key == "升级" && *num == 28)
                    || (key == "docker" && *num == 25)
                    || (key == "回滚" && matches!(*num, 12 | 22 | 29))
                {
                    println!("  {num:>2}  {}", if en { eng } else { zh });
                    found.push(num.to_string());
                }
            }
            if found.is_empty() {
                println!(
                    "{}",
                    label(
                        "没有找到匹配项。可试试 IP、名单、回退。",
                        "No matches. Try IP, policy or update."
                    )
                );
                ask(label("回车返回", "Return"))?;
                continue;
            }
            choice = ask(label(
                "输入结果编号，回车返回",
                "Select result or Enter to return",
            ))?;
            if !found.contains(&choice) {
                continue;
            }
        }
        let Some(item) = items().find(|i| i.0.to_string() == choice) else {
            continue;
        };
        println!(
            "\n  \x1b[1;36m{:>2}  {}\x1b[0m",
            item.0,
            if en { item.2 } else { item.1 }
        );
        macro_rules! pick {
            ($zh:expr,$en:expr,$words:expr) => {{
                let v = ask(label($zh, $en))?;
                if v.is_empty() || v == "0" {
                    continue;
                }
                if let Some(word) = $words
                    .iter()
                    .enumerate()
                    .find(|(n, w)| v == (n + 1).to_string() || v == **w)
                    .map(|p| p.1.to_string())
                {
                    word
                } else {
                    ask(label(
                        "选项无效，回车返回",
                        "Invalid choice. Enter to return",
                    ))?;
                    continue;
                }
            }};
        }
        let line = match choice.as_str() {
            "1" => "health".into(),
            "2" => "score".into(),
            "3" => {
                let status = Command::new(&exe)
                    .arg("--lang")
                    .arg(lang)
                    .arg("audit")
                    .status()?;
                if status.success()
                    && ask(label(
                        "保存当前状态为新的对比基线？[y/N]",
                        "Record a new baseline? [y/N]",
                    ))?
                    .eq_ignore_ascii_case("y")
                {
                    "audit --record".into()
                } else {
                    continue;
                }
            }
            "4" => "report".into(),
            "5" => "bans".into(),
            "6" => "refresh".into(),
            "7" => "export".into(),
            "8" => "events".into(),
            "9" => "history".into(),
            "10" => "telegram status".into(),
            "11" | "12" => {
                let Some(p) = db.get::<policy::Pending>("pending")? else {
                    ask(label(
                        "当前没有待确认的变更。回车返回",
                        "No pending change. Enter to return",
                    ))?;
                    continue;
                };
                if choice == "12" {
                    "cancel".into()
                } else {
                    println!(
                        "  #{} · {} · SSH {} · {}",
                        p.next.generation,
                        p.next.policy.mode,
                        p.next.policy.ssh_port,
                        local(
                            if p.next.policy.observe {
                                "observe"
                            } else {
                                "enforce"
                            },
                            lang
                        )
                    );
                    if !ask(label("确认保留这次变更？[y/N]", "Keep this change? [y/N]"))?
                        .eq_ignore_ascii_case("y")
                    {
                        continue;
                    }
                    format!("confirm {}", p.confirmation)
                }
            }
            "13" => {
                println!(
                    "profile standard --commit | list allow add IP | trust IP --for 1h | check IP --port 443 | telegram enable | revert ID --commit | --help"
                );
                ask("vps-security")?
            }
            "14" | "23" => {
                let ip = ask("IP")?;
                if ip.parse::<std::net::IpAddr>().is_err() {
                    continue;
                }
                let time = ask(label(
                    "时长，例如 30m 或 1h，回车默认 1h",
                    "Duration e.g. 30m [1h]",
                ))?;
                if !time.is_empty() && duration(&time).is_err() {
                    ask(label("时长无效，回车返回", "Invalid duration. Return"))?;
                    continue;
                }
                format!(
                    "{} {ip} --for {}",
                    if choice == "14" { "ban" } else { "trust" },
                    if time.is_empty() { "1h" } else { &time }
                )
            }
            "15" => {
                let ip = ask("IP")?;
                if ip.parse::<std::net::IpAddr>().is_err() {
                    continue;
                }
                let kind = pick!(
                    "1 解除手动临时封禁   2 解除 SSH 自动封禁",
                    "1 Manual   2 SSH automatic",
                    ["manual", "auto"]
                );
                format!("unban {ip} {}", if kind == "auto" { "--auto" } else { "" })
            }
            "18" => {
                let ip = ask("IP")?;
                if ip.parse::<std::net::IpAddr>().is_err() {
                    continue;
                }
                let port = ask(label(
                    "端口，例如 443 或 udp/53，回车默认 TCP 443",
                    "Port or udp/53 [443]",
                ))?;
                let (udp, num) = port
                    .strip_prefix("udp/")
                    .map_or(("", port.as_str()), |p| ("--udp", p));
                if !(port.is_empty() || num.parse::<u16>().is_ok_and(|n| n > 0)) {
                    ask(label(
                        "IP 或端口无效，回车返回",
                        "Invalid IP or port. Return",
                    ))?;
                    continue;
                }
                let dnat = if summary
                    .as_ref()
                    .is_ok_and(|v| v["configured"] == true && v["mode"] != "host")
                {
                    ask(label(
                        "1 本机入站   2 容器转发   默认 1",
                        "1 Host   2 DNAT [1]",
                    ))? == "2"
                } else {
                    false
                };
                format!(
                    "check {ip} --compare {udp} --port {} {}",
                    if port.is_empty() { "443" } else { num },
                    if dnat { "--dnat" } else { "" }
                )
            }
            "19" => format!(
                "telegram {}",
                pick!(
                    "1 开启   2 发送测试通知   3 停用",
                    "1 Enable   2 Send test   3 Disable",
                    ["enable", "test", "disable"]
                )
            ),
            "24" => "health --repair".into(),
            "28" => {
                let status = Command::new(&exe)
                    .args(["--json", "update", "--check"])
                    .output()?;
                if !status.status.success() {
                    eprintln!("{}", String::from_utf8_lossy(&status.stderr));
                    ask(label("回车返回", "Return"))?;
                    continue;
                }
                let doc: Value = serde_json::from_slice(&status.stdout)?;
                display(&doc, lang);
                if doc["update_available"] != true {
                    ask(label("回车返回", "Return"))?;
                    continue;
                }
                if ask(label("升级到上面版本？[y/N]", "Upgrade? [y/N]"))?.eq_ignore_ascii_case("y")
                {
                    format!("update {}", strval(&doc["latest"]))
                } else {
                    continue;
                }
            }
            "29" => {
                if !ask(label(
                    "恢复上一版程序和服务？[y/N]",
                    "Restore previous binary and services? [y/N]",
                ))?
                .eq_ignore_ascii_case("y")
                {
                    continue;
                }
                "rollback".into()
            }
            "30" => {
                println!(
                    "{}",
                    label(
                        "卸载将撤销受管防护和加固，移除服务、程序和通知令牌。默认保留策略历史。",
                        "Remove protection, hardening, services, binary and notification token. History retained by default."
                    )
                );
                match ask(label(
                    "输入 REMOVE 卸载，或 PURGE 同时永久删除数据。回车取消",
                    "REMOVE to uninstall / PURGE to erase data / Enter to cancel",
                ))?
                .as_str()
                {
                    "REMOVE" => "uninstall --confirm".into(),
                    "PURGE" => "uninstall --confirm --purge".into(),
                    _ => continue,
                }
            }
            "16" | "17" | "20" | "21" | "22" | "25" | "26" | "27" => {
                let mut args: Vec<String> = match choice.as_str() {
                    "27" => vec![
                        "observe".into(),
                        pick!(
                            "1 只观察，停止拦截   2 实际拦截",
                            "1 Observe   2 Enforce",
                            ["on", "off"]
                        ),
                    ],
                    "16" => vec![
                        "profile".into(),
                        pick!(
                            "1 轻量   2 标准，含 SSH 限速   3 严格，含 SSH 自动封禁",
                            "1 Light   2 Standard   3 Strict",
                            ["light", "standard", "strict"]
                        ),
                    ],
                    "17" => {
                        let kind = pick!(
                            "1 白名单   2 黑名单",
                            "1 Allow   2 Block",
                            ["allow", "block"]
                        );
                        let op = pick!("1 添加   2 删除", "1 Add   2 Delete", ["add", "del"]);
                        let mut args = vec!["list".to_string(), kind, op];
                        let addresses = ask(label(
                            "IP 或网段，多个用空格或逗号分隔",
                            "IP / CIDR (space or comma separated)",
                        ))?;
                        if addresses.is_empty() {
                            continue;
                        }
                        if addresses.split_whitespace().any(|a| a.starts_with('-')) {
                            ask(label(
                                "请输入 IP 或网段，回车返回",
                                "Expected IP / CIDR. Return",
                            ))?;
                            continue;
                        }
                        args.extend(addresses.split_whitespace().map(str::to_owned));
                        let entry = ask(label(
                            "限定入口，如 host/tcp/443 或 dnat/udp/53，回车表示全局",
                            "Entry or Enter for global",
                        ))?;
                        if !entry.is_empty() {
                            if entry.parse::<ingress::Entry>().is_err() {
                                ask(label("入口无效，回车返回", "Invalid entry. Return"))?;
                                continue;
                            }
                            args.extend(["--entry".into(), entry]);
                        }
                        args
                    }
                    "20" => vec![
                        "harden".into(),
                        pick!("1 开启   2 关闭", "1 Enable   2 Disable", ["on", "off"]),
                    ],
                    "21" => {
                        let file = ask(label("TOML 文件路径", "TOML path"))?;
                        if file.is_empty() || file.starts_with('-') {
                            continue;
                        }
                        vec!["apply".into(), file]
                    }
                    "22" => vec!["revert".into(), ask(label("历史编号", "Revision"))?],
                    "25" => {
                        let view = Command::new(&exe)
                            .arg("--lang")
                            .arg(lang)
                            .arg("service")
                            .status()?;
                        if !view.success() {
                            ask(label("回车返回", "Return"))?;
                            continue;
                        }
                        let action = pick!(
                            "1 主机或容器范围   2 设置入口   3 删除入口   4 查看入口计数",
                            "1 Scope   2 Edit   3 Remove   4 Counters",
                            ["scope", "edit", "remove", "counters"]
                        );
                        if action == "counters" {
                            Command::new(&exe)
                                .arg("--lang")
                                .arg(lang)
                                .arg("status")
                                .status()?;
                            ask(label("回车返回", "Return"))?;
                            continue;
                        }
                        if action != "scope" {
                            let key = ask(label(
                                "入口，如 host/tcp/443 或 dnat/udp/53",
                                "Entry e.g. host/tcp/443 or dnat/udp/53",
                            ))?;
                            if key.parse::<ingress::Entry>().is_err() {
                                ask(label("入口无效，回车返回", "Invalid entry. Return"))?;
                                continue;
                            }
                            let mut args = vec!["service".into(), key];
                            if action == "remove" {
                                args.push("--remove".into());
                            } else {
                                let skip = ask(label(
                                    "跳过的来源，如 AS31898，逗号分隔。none 全部恢复，回车保留",
                                    "Skip sources, comma separated. none resets, Enter keeps",
                                ))?;
                                if skip.starts_with('-') {
                                    ask(label("来源无效，回车返回", "Invalid source. Return"))?;
                                    continue;
                                }
                                if !skip.is_empty() {
                                    args.extend(["--skip".into(), skip]);
                                }
                                let obs = ask(label(
                                    "1 此入口只观察   2 跟随全局   回车保留",
                                    "1 Observe only   2 Inherit   Enter to keep",
                                ))?;
                                match obs.as_str() {
                                    "1" => args.extend(["--observe".into(), "on".into()]),
                                    "2" => args.extend(["--observe".into(), "off".into()]),
                                    "" => {}
                                    _ => {
                                        ask(label("选项无效，回车返回", "Invalid choice. Return"))?;
                                        continue;
                                    }
                                }
                            }
                            args
                        } else {
                            let kind = pick!(
                                "1 普通主机   2 Docker   3 Podman   4 自动识别",
                                "1 Host   2 Docker   3 Podman   4 Auto",
                                ["host", "docker", "podman", "auto"]
                            );
                            let mut args = vec!["scope".into(), kind.clone()];
                            if kind != "host" {
                                let ports = ask(label(
                                    "TCP 转发端口，逗号分隔。回车保留，首次默认 80,443",
                                    "TCP ports, comma separated. Enter to keep or default 80,443",
                                ))?;
                                if !ports.is_empty() {
                                    args.extend(["--ports".into(), ports]);
                                }
                            }
                            args
                        }
                    }
                    _ => vec!["online".into()],
                };
                if args.iter().skip(1).any(|a| {
                    a.starts_with('-')
                        && !matches!(
                            a.as_str(),
                            "--ports" | "--entry" | "--skip" | "--observe" | "--remove"
                        )
                }) {
                    continue;
                }
                let mut cmd = Command::new(&exe);
                cmd.arg("--json").args(&args);
                if choice == "17" {
                    cmd.arg("--preview");
                }
                let preview = cmd.output()?;
                if !preview.status.success() {
                    eprintln!("{}", String::from_utf8_lossy(&preview.stderr));
                    ask(label("回车返回", "Return"))?;
                    continue;
                }
                let doc: Value = serde_json::from_slice(&preview.stdout)?;
                display(&doc, lang);
                if doc["changes"] == json!({}) {
                    ask(label("没有变化，回车返回", "Unchanged, press Enter"))?;
                    continue;
                }
                if !ask(label("应用以上变更？[y/N]", "Apply changes? [y/N]"))?
                    .eq_ignore_ascii_case("y")
                {
                    continue;
                }
                if choice != "17" {
                    args.push("--commit".into())
                }
                {
                    args.extend([
                        "--digest".into(),
                        doc["policy_digest"].as_str().context("no digest")?.into(),
                    ]);
                }
                Command::new(&exe)
                    .arg("--lang")
                    .arg(lang)
                    .args(args)
                    .status()?;
                ask(label("回车返回", "Return"))?;
                continue;
            }
            _ => continue,
        };
        if !line.is_empty()
            && !matches!(
                line.split_whitespace().next(),
                Some("menu" | "worker" | "listen" | "tick" | "boot")
            )
        {
            let status = Command::new(&exe)
                .arg("--lang")
                .arg(lang)
                .args(line.split_whitespace())
                .status()?;
            if status.success()
                && matches!(
                    line.split_whitespace().next(),
                    Some("update" | "rollback" | "uninstall")
                )
            {
                return Ok(());
            }
        }
        ask(if en { "Return" } else { "回车返回" })?;
    }
}
