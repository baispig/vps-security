# VPS Security 4.0

给单台 Linux VPS 用的防护工具。一个 Rust 程序管理 nftables、SSH 防护、在线名单和主机审计。无需管理账号或 Web 端口。

**当前是 v4 开发分支。** 下方一键命令只在 [v4.0.0 正式发布](https://github.com/baispig/vps-security/releases) 后可用。现在要测试请看[构建与验收](docs/development.md)。仅支持全新部署和本代格式，不接管已有程序、规则表或未知数据库。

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
| 确认防护是否正常 | 1 健康检查 | `sudo vps-security health` |
| 同一 IP 对比 SSH、网站和转发入口 | 18 查 IP 拦截原因 | `sudo vps-security check 192.0.2.9 --compare` |
| 只给网站跳过 AS31898 | 25 服务与转发范围 → 2 设置入口 | `sudo vps-security service host/tcp/443 --skip AS31898`，先预览 |
| 只给特定入口加白名单 | 17 编辑黑白名单 | `sudo vps-security list allow add 192.0.2.9 --entry host/tcp/443 --preview` |
| 查看系统与基线差异 | 3 巡检与审计基线 | `sudo vps-security audit` |
| 看实时计数和上次深检 | 25 → 4 查看入口计数 | `sudo vps-security status` |

菜单保留 30 个数字快捷键、关键词搜索、每日丢包趋势、确认倒计时和异常提示。输入 `0` 退出。用 `--lang en` 切换英文。

## 只对网站放宽规则

在菜单 25 选择 2，输入 `host/tcp/443`，跳过来源填 `AS31898`，观察选项回车保留。预览中检查仍生效的名单和 SSH 影响，确定后再应用。使用 HTTP/3 时另设 `host/udp/443`。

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
