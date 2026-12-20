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
    Score,
    Daily,
    Center,
    Timed,
    Ban,
    Unban,
    Lists,
    Escalate,
    Trust,
    Access,
    Keys,
    AllowSSH,
    Logins,
    Scope,
    Services,
    Containers,
    Counters,
    Observe,
    Feeds,
    Intel,
    Refresh,
    Online,
    ReviewFeeds,
    Audit,
    Baseline,
    Harden,
    Behavior,
    Profile,
    Export,
    Import,
    History,
    Telegram,
    Notify,
    Repair,
    Update,
    Rollback,
    Advanced,
    Uninstall,
}
#[derive(Clone, Copy)]
struct Item(Task, &'static str, &'static str, &'static str);
struct Group(&'static str, &'static str, [Item; 5]);
const GROUPS: [Group; 8] = [
    Group(
        "状态与排查",
        "Overview",
        [
            Item(
                Health,
                "健康检查",
                "Health",
                "核验 故障 异常 自检 状态 检测 health status",
            ),
            Item(
                Explain,
                "查IP原因",
                "Explain IP",
                "查询 误封 解封 网站 连不上 IP 端口 原因 为何 check why blocked",
            ),
            Item(Score, "安全体检", "Security scan", "风险 建议 评分 score"),
            Item(
                Daily,
                "今日报告",
                "Daily report",
                "日报 趋势 统计 流量 今日 report",
            ),
            Item(
                Center,
                "事件中心",
                "Incidents",
                "告警 高危 详情 审阅 导出 日志 events",
            ),
        ],
    ),
    Group(
        "封禁与放行",
        "IP access",
        [
            Item(
                Timed,
                "当前封禁",
                "Active bans",
                "临时封禁 已封 禁止 解封 到期 临时信任 黑名单 bans",
            ),
            Item(
                Ban,
                "封禁IP或网段",
                "Block IP/CIDR",
                "永久封禁 临时封禁 永久黑名单 permanent temporary CIDR 拉黑 屏蔽 禁止 ip ban",
            ),
            Item(
                Unban,
                "解除封禁",
                "Unblock",
                "永久解封 临时解封 黑名单 误封 解封 解除 放行 恢复 unban",
            ),
            Item(
                Lists,
                "黑白名单",
                "Access lists",
                "黑名单 白名单 黑白名单 永久 封禁 放行 拉黑 加白 入口 allowlist blocklist whitelist blacklist",
            ),
            Item(
                Escalate,
                "SSH自动防御",
                "SSH defense",
                "永久 递进封禁 自动封禁 恶意登录 爆破 登录失败 时长 限速 推荐 guard strict stable",
            ),
        ],
    ),
    Group(
        "SSH 安全",
        "SSH security",
        [
            Item(
                Trust,
                "端口与信任",
                "Port & trust",
                "更换端口 修改端口 sshd 临时信任 例外 免封 取消信任 撤销 trust port",
            ),
            Item(
                Access,
                "登录加固",
                "Lock down",
                "密钥 详细日志 verbose 公钥失败 仅公钥 修改密码 轮换 凭据 生成密码 迁移 设备 空闲 超时 禁止 Root 还原 登录 ssh access password credentials",
            ),
            Item(Keys, "公钥与权限", "Key audit", "指纹 密钥 authorized keys"),
            Item(
                AllowSSH,
                "来源限制",
                "Allowed IPs",
                "仅允许 管理来源 SSH 白名单 ssh allow",
            ),
            Item(
                Logins,
                "登录记录",
                "SSH logins",
                "失败 成功 公钥 密钥 指纹 日志 records events",
            ),
        ],
    ),
    Group(
        "服务与容器",
        "Services",
        [
            Item(
                Scope,
                "转发范围",
                "Forwarding",
                "Docker Podman DNAT 端口 转发 网络 容器 scope",
            ),
            Item(
                Services,
                "端口规则",
                "Port rules",
                "网站 端口 入口 服务 豁免 跳过 AS31898 ASN DROP Docker Podman UDP TCP HTTP HTTPS 443 DNAT 观察 service",
            ),
            Item(
                Containers,
                "容器发现",
                "Find ports",
                "Docker Podman 外网 映射 补齐 端口 containers",
            ),
            Item(
                Counters,
                "命中统计",
                "Counters",
                "丢包 流量 端口 趋势 观察 入口 网站 counters",
            ),
            Item(
                Observe,
                "观察或拦截",
                "Observe mode",
                "停止拦截 开始拦截 模式 开关 observe enforce",
            ),
        ],
    ),
    Group(
        "在线情报",
        "Threat feeds",
        [
            Item(
                Feeds,
                "名单与重试",
                "Feed health",
                "过期 名单 来源 缓存 ASN AS31898 DROP DShield 重试 sources",
            ),
            Item(
                Intel,
                "来源与动作",
                "Feed policy",
                "AS31898 DROP4 DROP6 DShield 单独 停用 观察 拦截 命中 来源 sources",
            ),
            Item(
                Refresh,
                "刷新名单",
                "Refresh",
                "更新 下载 同步 名单 来源 refresh",
            ),
            Item(
                Online,
                "默认来源",
                "Default feeds",
                "离线 联网 启用 名单 ASN AS31898 DROP online",
            ),
            Item(
                ReviewFeeds,
                "复核变化",
                "Review feeds",
                "差异 候选 审批 名单 网段 candidate approve",
            ),
        ],
    ),
    Group(
        "主机防护",
        "Protection",
        [
            Item(
                Audit,
                "巡检与变更",
                "Audit drift",
                "巡检 权限 用户 监听 对比 检查 记录 audit",
            ),
            Item(
                Baseline,
                "基线文件",
                "Baseline",
                "文件完整性 导出 校验 指纹 baseline",
            ),
            Item(
                Harden,
                "内核加固",
                "Kernel",
                "sysctl 内核 安全 加固 恢复 harden",
            ),
            Item(
                Behavior,
                "行为检测",
                "Detections",
                "SSH 慢速 分布式 监听 身份 失败 场景 defense",
            ),
            Item(
                Profile,
                "防护等级",
                "Preset",
                "轻量 标准 严格 限速 自愈 profile",
            ),
        ],
    ),
    Group(
        "策略与通知",
        "Configuration",
        [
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
                "历史与恢复",
                "Revisions",
                "撤回 回滚 历史 版本 回退 恢复 history revert",
            ),
            Item(
                Telegram,
                "通知与队列",
                "Telegram",
                "通知 消息 测试 TG 告警 机器人 bot",
            ),
            Item(
                Notify,
                "通知级别",
                "Min severity",
                "告警 阈值 级别 通知 notify",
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
                "Repair",
                "修复 规则 异常 漂移 恢复 防火墙 repair",
            ),
            Item(
                Update,
                "检查更新",
                "Update",
                "升级 程序 版本 update upgrade",
            ),
            Item(Rollback, "回退程序", "Roll back", "回滚 恢复 版本 rollback"),
            Item(
                Advanced,
                "高级命令",
                "Advanced",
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
    Credentials,
    Run(Task),
    Pending(bool),
    Help,
    Web,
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
            Choice::Web => {
                console.heading(console.tr("私有 Web 控制台", "Private web console"));
                let mut cmd = Command::new(&console.exe);
                cmd.arg("web");
                if console.confirm(console.tr(
                    "允许短时 IP 管理？需经已验证的 SSH 连接，默认只读。",
                    "Allow temporary IP changes? Requires verified SSH. Default read-only.",
                ))? {
                    cmd.arg("--manage");
                }
                cmd.status()?;
            }
            _ => {
                let result = match selected {
                    Choice::Run(task) => {
                        console.heading(&format!("{:02}  {}", number(task), console.label(task)));
                        console.run(task, seed.take())
                    }
                    Choice::Pending(keep) => console.pending(keep),
                    Choice::Credentials => {
                        console.heading(console.tr("SSH 凭据管理", "SSH credentials"));
                        console.credentials()
                    }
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
    assert_eq!(labels.len(), 40);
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
