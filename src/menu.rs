//! Interactive console. One ordered catalog drives navigation, search and dispatch.
use crate::ui::{display, local, series, strval};
use crate::*;
use std::io::{self, IsTerminal};
use std::path::PathBuf;
mod forms;
mod home;
use Task::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Task {
    Health,
    Explain,
    Logins,
    Daily,
    Score,
    Timed,
    Ban,
    Unban,
    Trust,
    Lists,
    Scope,
    Services,
    Counters,
    Profile,
    Observe,
    Feeds,
    Refresh,
    Online,
    Alerts,
    Telegram,
    Audit,
    Harden,
    Export,
    Import,
    History,
    Repair,
    Update,
    Rollback,
    Advanced,
    Uninstall,
}
#[derive(Clone, Copy)]
struct Item(Task, &'static str, &'static str, &'static str);
struct Group(&'static str, &'static str, [Item; 5]);
const GROUPS: [Group; 6] = [
    Group(
        "状态与排查",
        "Diagnostics",
        [
            Item(
                Health,
                "健康检查",
                "Health check",
                "核验 故障 异常 自检 状态 检测 health status",
            ),
            Item(
                Explain,
                "查 IP 拦截原因",
                "Explain an IP",
                "查询 误封 解封 网站 连不上 IP 端口 原因 为何 check why blocked",
            ),
            Item(
                Logins,
                "SSH 登录记录",
                "SSH logins",
                "失败 事件 日志 records events",
            ),
            Item(
                Daily,
                "今日报告",
                "Daily report",
                "日报 趋势 统计 流量 今日 report",
            ),
            Item(Score, "安全评分", "Security score", "风险 建议 评分 score"),
        ],
    ),
    Group(
        "IP 与名单",
        "IP access",
        [
            Item(
                Timed,
                "限时名单",
                "Timed entries",
                "临时封禁 已封 禁止 解封 到期 临时信任 黑名单 bans",
            ),
            Item(
                Ban,
                "封禁 IP 或网段",
                "Block IP or CIDR",
                "永久封禁 临时封禁 永久黑名单 permanent temporary CIDR 拉黑 屏蔽 禁止 ip ban",
            ),
            Item(
                Unban,
                "解除封禁",
                "Unblock IP / CIDR",
                "永久解封 临时解封 黑名单 误封 解封 解除 放行 恢复 unban",
            ),
            Item(
                Trust,
                "SSH 端口与信任",
                "SSH port / trust",
                "更换端口 修改端口 sshd 临时信任 例外 免封 取消信任 撤销 trust port",
            ),
            Item(
                Lists,
                "黑名单与白名单",
                "Allow / block",
                "黑白名单 永久 封禁 放行 拉黑 加白 入口 allowlist blocklist whitelist blacklist",
            ),
        ],
    ),
    Group(
        "服务防护",
        "Protection",
        [
            Item(
                Scope,
                "主机与容器范围",
                "Host / containers",
                "Docker Podman DNAT 端口 转发 网络 容器 scope",
            ),
            Item(
                Services,
                "端口规则",
                "Service rules",
                "网站 端口 入口 服务 豁免 跳过 AS31898 ASN DROP Docker Podman UDP TCP HTTP HTTPS 443 DNAT 观察 service",
            ),
            Item(
                Counters,
                "入口命中统计",
                "Entry counters",
                "丢包 流量 端口 趋势 观察 入口 网站 counters",
            ),
            Item(
                Profile,
                "防护等级",
                "Protection level",
                "轻量 标准 严格 限速 自愈 profile",
            ),
            Item(
                Observe,
                "全局观察或拦截",
                "Observe / block",
                "停止拦截 开始拦截 模式 开关 observe enforce",
            ),
        ],
    ),
    Group(
        "来源与通知",
        "Feeds & alerts",
        [
            Item(
                Feeds,
                "在线名单状态",
                "Feed status",
                "过期 名单 来源 缓存 ASN AS31898 DROP DShield 重试 sources",
            ),
            Item(
                Refresh,
                "刷新在线名单",
                "Refresh feeds",
                "更新 下载 同步 名单 来源 refresh",
            ),
            Item(
                Online,
                "启用默认来源",
                "Enable feeds",
                "离线 联网 启用 名单 ASN AS31898 DROP online",
            ),
            Item(
                Alerts,
                "通知状态",
                "Alert status",
                "消息 队列 Telegram TG 推送 status",
            ),
            Item(
                Telegram,
                "设置 Telegram",
                "Set up Telegram",
                "通知 消息 测试 TG 告警 机器人 bot",
            ),
        ],
    ),
    Group(
        "主机与策略",
        "Host & policy",
        [
            Item(
                Audit,
                "主机审计与基线",
                "Audit & baseline",
                "巡检 权限 用户 监听 对比 检查 记录 audit",
            ),
            Item(
                Harden,
                "内核加固",
                "Kernel hardening",
                "sysctl 内核 安全 加固 恢复 harden",
            ),
            Item(
                Export,
                "导出策略",
                "Export policy",
                "保存 备份 配置 TOML export",
            ),
            Item(
                Import,
                "导入策略",
                "Import policy",
                "加载 恢复 文件 配置 TOML apply",
            ),
            Item(
                History,
                "策略历史与恢复",
                "Policy history",
                "撤回 回滚 历史 版本 回退 恢复 history revert",
            ),
        ],
    ),
    Group(
        "维护与更新",
        "Maintenance",
        [
            Item(
                Repair,
                "检查与修复",
                "Check & repair",
                "修复 规则 异常 漂移 恢复 防火墙 repair",
            ),
            Item(
                Update,
                "检查程序更新",
                "Check updates",
                "升级 程序 版本 update upgrade",
            ),
            Item(
                Rollback,
                "回退程序版本",
                "Restore program",
                "回滚 恢复 版本 rollback",
            ),
            Item(
                Advanced,
                "高级命令",
                "Advanced command",
                "命令行 管理地址 rotate 高级 cli",
            ),
            Item(
                Uninstall,
                "卸载程序",
                "Uninstall",
                "清理 删除 卸载 purge remove",
            ),
        ],
    ),
];
fn items() -> impl Iterator<Item = &'static Item> {
    GROUPS.iter().flat_map(|g| &g.2)
}
fn number(task: Task) -> usize {
    items()
        .position(|item| item.0 == task)
        .expect("registered task")
        + 1
}
fn item(n: usize) -> Option<&'static Item> {
    items().nth(n.checked_sub(1)?)
}
impl Item {
    fn matches(&self, query: &str) -> bool {
        let terms = format!("{} {} {}", self.1, self.2, self.3).to_ascii_lowercase();
        query
            .split_whitespace()
            .all(|word| terms.contains(&word.to_ascii_lowercase()))
    }
}
struct Console<'a> {
    db: &'a Db,
    lang: &'a str,
    exe: PathBuf,
    ansi: bool,
    color: bool,
}
enum Choice {
    Run(Task),
    Pending(bool),
    Help,
    Refresh,
    Exit,
}
impl Console<'_> {
    fn tr<'a>(&self, zh: &'a str, en: &'a str) -> &'a str {
        if self.lang == "en" { en } else { zh }
    }
    fn label(&self, t: Task) -> &'static str {
        let i = item(number(t)).unwrap();
        self.tr(i.1, i.2)
    }
    fn paint(&self, style: &str, s: &str) -> String {
        if self.color {
            format!("\x1b[{style}m{s}\x1b[0m")
        } else {
            s.into()
        }
    }
    fn clear(&self) {
        if self.ansi {
            print!("\x1b[2J\x1b[H")
        } else {
            println!();
        }
    }
    fn heading(&self, title: &str) {
        self.clear();
        println!(
            "  {}   /   {}\n",
            self.paint("1;36", "VPS Security"),
            self.paint("1", title)
        );
    }
    fn help(&self) {
        self.heading(self.tr("快捷操作", "Quick help"));
        println!(
            "{}",
            self.tr(
                "  编号     输入 2 或 02 均可查询 IP，切换页面后编号不变。
  搜索     直接输入关键词，例如 误封、网站、Docker、AS31898。
  导航     方向键选中，回车打开。PgUp / PgDn 翻页，Esc 清空搜索。
  输入     首页直接粘贴 IP 可查询。在操作步骤中输入 0 取消。
  变更     核对范围后输入 y 才应用。未确认的更改可在首页用 X 撤销。
  SSH      需要确认时，保留当前窗口，在独立 SSH 连接中按 C 确认。
  退出     首页输入 0 或 q。使用 --lang en 切换英文。",
                "  Number    2 or 02 opens IP diagnostics. IDs are stable on all pages.
  Search    Type a term such as Docker, SSH, AS31898, port or unban.
  Navigate  Arrows select, Enter opens, PgUp / PgDn page, Esc clears.
  Input     Enter an IP on the home screen. Use 0 to cancel a form.
  Changes   Review scope before typing y. X cancels a pending change.
  SSH       Keep this window open. Use C in a fresh SSH connection.
  Exit      Enter 0 or q at home. Use --lang zh for Chinese."
            )
        );
    }
}

pub fn menu(db: &Db, lang: &str) -> Result<()> {
    ensure!(
        io::stdin().is_terminal() && io::stdout().is_terminal(),
        "interactive terminal required"
    );
    let ansi = std::env::var("TERM").as_deref() != Ok("dumb");
    let console = Console {
        db,
        lang,
        exe: std::env::current_exe()?,
        ansi,
        color: ansi && std::env::var_os("NO_COLOR").is_none(),
    };
    let mut page = 0;
    let mut seed = None;
    loop {
        let selected = console.navigate(&mut page, &mut seed)?;
        match selected {
            Choice::Exit => return Ok(()),
            Choice::Refresh => continue,
            Choice::Help => console.help(),
            _ => {
                let result = match selected {
                    Choice::Run(task) => {
                        console.heading(&format!("{:02}  {}", number(task), console.label(task)));
                        console.run(task, seed.take())
                    }
                    Choice::Pending(keep) => console.pending(keep),
                    _ => unreachable!(),
                };
                match result {
                    Ok(forms::After::Exit) => return Ok(()),
                    Ok(forms::After::Back) => continue,
                    Ok(forms::After::Pause) => {}
                    Err(e) => eprintln!(
                        "\n  {}  {e:#}",
                        console.tr("操作未完成", "Action incomplete")
                    ),
                }
            }
        }
        if console
            .input(console.tr("回车返回首页", "Enter to return home"))?
            .is_none()
        {
            return Ok(());
        }
    }
}
#[test]
fn ordered_catalog() {
    let mut labels = std::collections::HashSet::new();
    for (i, entry) in items().enumerate() {
        assert_eq!(number(entry.0), i + 1);
        assert!(labels.insert(entry.1));
        let listed = format!("{:02} {}", i + 1, entry.1);
        assert!(
            include_str!("../docs/operations.md").contains(&listed),
            "undocumented shortcut {listed}"
        );
    }
    assert_eq!(labels.len(), 30);
    for (q, t) in [
        ("误封", Explain),
        ("Podman", Scope),
        ("网站", Services),
        ("AS31898", Feeds),
        ("端口", Services),
        ("黑名单", Lists),
        ("回滚", History),
    ] {
        assert!(items().any(|i| i.0 == t && i.matches(q)));
    }
}
