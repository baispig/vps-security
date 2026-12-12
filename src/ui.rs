use crate::*;
use std::io::{self, IsTerminal};
fn local<'a>(s: &'a str, lang: &str) -> &'a str {
    if lang == "en" {
        return s;
    }
    match s {
        "profile" => "防护等级",
        "mode" => "主机类型",
        "pending_until" => "待确认截止时间",
        "firewall" => "防火墙",
        "ssh" => "SSH 端口",
        "guard" => "SSH 自动封禁",
        "configured" => "已配置",
        "active_entries" => "当前限时条目",
        "feed_count" => "名单来源数",
        "generation" => "策略版本",
        "stale_count" => "过期来源数",
        "drops_since_reload" => "重载后丢包",
        "observed_since_reload" => "重载后观察命中",
        "issues" => "异常",
        "sources" => "名单",
        "assessed" => "已检查",
        "changes" => "变更",
        "score" => "评分",
        "checks" => "检查明细",
        "ports" => "监听端口",
        "dropped" => "丢包",
        "observed" => "观察命中",
        "enforce" => "执行拦截",
        "observe" => "仅观察",
        "light" => "轻量",
        "standard" => "标准",
        "strict" => "严格",
        "host" => "普通主机",
        "true" => "是",
        "false" => "否",
        "null" => "—",
        _ => s,
    }
}
pub fn display(v: &Value, lang: &str) {
    if let Some(obj) = v.as_object() {
        for (k, x) in obj {
            let text = match x {
                Value::String(s) => s.chars().filter(|c| !c.is_control()).collect(),
                _ => x.to_string(),
            };
            println!("  {:<21}  {}", local(k, lang), local(&text, lang));
        }
    } else {
        println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
    }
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
    loop {
        println!(
            "\x1b[2J\x1b[H\x1b[1;36m VPS Security   {}   ───────────────────────────────\x1b[0m",
            env!("CARGO_PKG_VERSION")
        );
        if let Ok(s) = summary(db) {
            display(&s, lang)
        }
        let mut q =
            db.0.prepare("SELECT drops FROM days ORDER BY day DESC LIMIT 14")?;
        let mut data = q
            .query_map([], |r| r.get::<_, i64>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(q);
        data.reverse();
        let max = *data.iter().max().unwrap_or(&1).max(&1);
        println!(
            "  {}  {}",
            if en { "Daily drops" } else { "每日丢包" },
            data.iter()
                .map(|v| ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█']
                    [(*v as f64 / max as f64 * 7.) as usize])
                .collect::<String>()
        );
        println!(
            "{}",
            if en {
                "  1 Health   2 Score   3 Audit   4 Report   5 Active bans\n  6 Feeds    7 Policy  8 SSH events   9 History   10 Telegram\n  11 Confirm    12 Cancel   13 Command   14 Timed ban    15 Unban\n 16 Profile   17 Allow / block   18 Check policy   19 Telegram setup\n 20 Hardening  21 Import  22 Revert  23 SSH trust  24 Repair   0 Exit"
            } else {
                "  1 健康检查   2 安全评分   3 主机巡检   4 今日报告   5 限时名单\n  6 名单刷新   7 导出策略   8 封禁记录   9 历史版本  10 通知状态\n 11 确认变更  12 撤销变更  13 命令操作  14 临时封禁  15 解封\n 16 防护等级  17 黑白名单  18 地址查询  19 通知设置  20 内核加固\n 21 导入策略  22 策略回滚  23 SSH 信任  24 尝试修复   0 退出"
            }
        );
        print!("{}", if en { "Select > " } else { "选择 > " });
        io::stdout().flush()?;
        let mut input = libc::pollfd {
            fd: 0,
            events: libc::POLLIN,
            revents: 0,
        };
        // Polling the controlling terminal keeps the dashboard current without a web server.
        if unsafe { libc::poll(&mut input, 1, 5000) } == 0 {
            continue;
        }
        let mut input = String::new();
        if io::stdin().read_line(&mut input)? == 0 {
            return Ok(());
        }
        let choice = input.trim().to_string();
        let line = match choice.as_str() {
            "0" | "q" => return Ok(()),
            "1" => "health".into(),
            "2" => "score".into(),
            "3" => "audit".into(),
            "4" => "report".into(),
            "5" => "bans".into(),
            "6" => "refresh".into(),
            "7" => "export".into(),
            "8" => "events".into(),
            "9" => "history".into(),
            "10" => "telegram status".into(),
            "11" => format!("confirm {}", ask("confirmation_code")?),
            "12" => "cancel".into(),
            "13" => {
                println!(
                    "profile standard --commit | list allow add IP | trust IP --for 1h | check IP --port 443 | telegram enable | revert ID --commit | --help"
                );
                ask("vps-security")?
            }
            "14" => format!("ban {} --for {}", ask("IP")?, ask("1h / 24h / 7d")?),
            "15" => format!("unban {}", ask("IP [--auto]")?),
            "17" => format!(
                "list {} {} {}",
                ask("allow / block")?,
                ask("add / del")?,
                ask("IP / CIDR")?
            ),
            "18" => format!("check {} --port {}", ask("IP")?, ask("TCP port")?),
            "19" => format!("telegram {}", ask("enable / test / disable")?),
            "23" => format!("trust {} --for {}", ask("IP")?, ask("1h / 24h")?),
            "24" => "health --repair".into(),
            "16" | "20" | "21" | "22" => {
                let op = match choice.as_str() {
                    "16" => format!("profile {}", ask("light / standard / strict")?),
                    "20" => format!("harden {}", ask("on / off")?),
                    "21" => format!("apply {}", ask("TOML path")?),
                    _ => format!("revert {}", ask("revision")?),
                };
                ensure!(op.split_whitespace().count() == 2, "one argument required");
                let preview = Command::new(std::env::current_exe()?)
                    .arg("--json")
                    .args(op.split_whitespace())
                    .output()?;
                if !preview.status.success() {
                    eprintln!("{}", String::from_utf8_lossy(&preview.stderr));
                    ask("Return")?;
                    continue;
                }
                let doc: Value = serde_json::from_slice(&preview.stdout)?;
                display(&doc, lang);
                if ask(if en {
                    "Type YES to stage"
                } else {
                    "输入 YES 暂时应用"
                })? != "YES"
                {
                    continue;
                }
                if choice == "21" {
                    format!(
                        "{op} --commit --digest {}",
                        doc["policy_digest"].as_str().context("no digest")?
                    )
                } else {
                    format!("{op} --commit")
                }
            }
            _ => continue,
        };
        if !line.is_empty()
            && !matches!(
                line.split_whitespace().next(),
                Some("menu" | "worker" | "listen" | "tick" | "boot")
            )
        {
            Command::new(std::env::current_exe()?)
                .arg("--lang")
                .arg(lang)
                .args(line.split_whitespace())
                .status()?;
        }
        ask(if en { "Return" } else { "回车返回" })?;
    }
}
