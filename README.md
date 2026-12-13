# VPS Security 4.0

给单台 Linux VPS 用的防护工具。一个 Rust 程序管理 nftables、SSH 防护、在线名单和主机审计。无需管理账号或 Web 端口。

**仅支持全新部署和本代格式。** 不接管已有程序、规则表或未知数据库。下方命令固定使用 [v4.0.0 正式版附件](https://github.com/baispig/vps-security/releases/tag/v4.0.0)，请先确认附件可用。测试源码请看[构建与验收](docs/development.md)。

## 一键安装

在使用 systemd 的 Linux 主机上打开 Bash，准备好 curl、系统 CA 和 sudo 或 root 权限。**保留当前 SSH 窗口**，并确认自己能打开第二条独立连接。

```bash
(s=$(curl -qfsSL https://github.com/baispig/vps-security/releases/download/v4.0.0/install.sh) && bash -c "$s" --)
```

默认保护本机入站，启用 AS31898 和双栈 Spamhaus DROP。整段 ASN 包含正常用户，公开网站建议[先观察或单独设置入口](docs/install.md)。默认不接管容器转发，不修改 SSH 登录方式。

1. 看到确认码后，在 **120 秒内新建 SSH 连接**，执行屏幕打印的 `confirm` 命令。复用原连接的新标签页无法确认。
2. 运行 `sudo vps-security health` 检查实际规则。没有确认会自动撤销。首次加载名单失败时防护未启用，修复网络后重跑原命令。
3. 日常管理用 `sudo vps-security menu`。如果改错且还在等待确认，在原窗口运行 `sudo vps-security cancel`。

[Docker、Podman、离线与校验](docs/install.md) · [误封与恢复](docs/troubleshooting.md) · [升级和卸载](docs/operations.md)

## 我想做什么

| 目标 | 菜单 | 直接运行 |
| --- | --- | --- |
| 确认防护是否正常 | 01 健康检查 | `sudo vps-security health` |
| 同一 IP 对比 SSH、网站和转发入口 | 02 查 IP 拦截原因 | `sudo vps-security check 192.0.2.9 --compare` |
| 永久封禁 IP 或网段 | 07 → 永久封禁 → 选范围 | `sudo vps-security list block add 192.0.2.9 --preview` |
| 换 SSH 登录端口 | 09 → 更换 SSH 端口 | `sudo vps-security ssh-port 22442` 只预览 |
| 解除临时或永久封禁 | 08 解除封禁 | `sudo vps-security check 192.0.2.9 --compare` 先查原因 |
| 只给网站跳过 AS31898 | 12 端口规则 | `sudo vps-security service host/tcp/443 --skip AS31898`，先预览 |
| 只给特定入口加白名单 | 10 黑名单与白名单 | `sudo vps-security list allow add 192.0.2.9 --entry host/tcp/443 --preview` |
| 查看系统与基线差异 | 21 主机审计与基线 | `sudo vps-security audit` |
| 看各入口的丢包和观察计数 | 13 入口命中统计 | `sudo vps-security status` |

首页直接输入 IP 就能排查误封。也可键入 `网站`、`Podman`、`AS31898` 搜索，用方向键选择并按回车。`?` 打开帮助，`0` 退出。窄屏翻页时编号保持不变。[查看全部 30 个入口和键盘操作](docs/operations.md)

## 只封 SSH，保留网站访问

进入 `07` → `2 永久封禁` → `1 仅 SSH`，核对界面显示的 SSH 端口，输入 IP 或网段。检查预览后输入 `y`。出现确认倒计时就保留原会话，另开独立 SSH 连接，用菜单 `C` 确认。已确认的规则重启后仍保留，不会在 30 天后自动解除。

误封时通过原有会话或主机控制台进入 `08`，输入 IP，选择要解除的那条规则。需要限时封禁时用 `07` → `1`，最长 30 天，作用于所有受管入口。[封禁类型和恢复步骤](docs/operations.md#选择封禁方式)

## 更换 SSH 登录端口

先在云安全组和其他防火墙放行新 TCP 端口，保留旧端口和当前连接。打开 `09 SSH 端口与信任 → 1 更换 SSH 端口`，输入新端口并核对预览。启用后有 120 秒用新端口独立登录，在新连接打开菜单，按 `C` 确认。新连接失败时，在原窗口按 `X` 撤销。

只处理默认 22 或此前通过本工具设置的端口。使用 SELinux、自定义监听配置、端口转发或外部防火墙时，先看[适用条件与恢复步骤](docs/operations.md#更换-ssh-端口)。工具不会自动修改密码、密钥或云端防火墙。

## 只对网站放宽规则

1. 打开 `12 端口规则`。若已有规则，选择“按端口设置规则”。选“本机 TCP”，输入 `443`。
2. 在来源列表中选择 AS31898 对应的编号，或输入 `AS31898`。已有其他例外时要一并选中。观察选项按回车保留。
3. 核对预览中的入口、仍生效的来源和 SSH 影响。确认后输入 `y`。若出现倒计时，保留原会话，在新建的独立 SSH 连接中打开菜单，输入 `C` 核对并确认。HTTP/3 需要另外选择“本机 UDP”并设置 `443`。

| 网站访问者同时命中 | 本机 SSH | 上述 TCP 443 |
| --- | --- | --- |
| 只有 AS31898 | 拦截 | 本工具不拦截 |
| AS31898 与 DROP | 拦截 | DROP 仍拦截 |
| AS31898 与全局手动封禁 | 拦截 | 手动封禁仍生效 |

表格假设正在拦截，且没有管理地址或白名单例外。仅描述本机可见来源的新连接。其他防火墙、CDN、代理和上游网络仍可能影响访问。

## 进阶文档

- [入口、来源与策略文件](docs/policy.md) 解释优先级、端口映射和预览摘要。
- [日常操作](docs/operations.md) 涵盖封禁、加固、通知、历史和卸载。
- [命令与状态](docs/reference.md) 说明核验范围、计数口径、日志与文件。
- [构建、测试和 CI](docs/development.md) 区分原生架构、发行版容器与整机测试。[版本说明](docs/releases/v4.0.0.md)

面向 AMD64、ARM64 的 Debian、Ubuntu 和 openSUSE。实际可用性取决于内核、nftables、网络权限和对应平台测试结果。
