# VPS Security 5.2

给单台 Linux VPS 用的防护工具。一个 Rust 程序管理 nftables、SSH 防护、在线名单和主机审计。无需管理账号或 Web 端口。

**使用公钥登录**　打开 `sudo vps-security menu`，先看 **10 SSH自动防御**。如果提示“公钥记录 部分”，到 **12 → 6** 增强日志。安装时不会自动更改登录方式和日志级别。

## 一键安装

**下方命令固定安装 [v5.2.0 正式版](https://github.com/baispig/vps-security/releases/tag/v5.2.0)。** 在使用 systemd 的 Linux 主机上打开 Bash，准备好 curl、系统 CA 和 sudo 或 root 权限。**保留当前 SSH 窗口**，并确认自己能打开第二条独立连接。

```bash
(s=$(curl -qfsSL https://github.com/baispig/vps-security/releases/download/v5.2.0/install.sh) && bash -c "$s" --)
```

默认保护本机入站，启用 AS31898 和双栈 Spamhaus DROP。整段 ASN 包含正常用户，公开网站建议[先观察或单独设置入口](docs/install.md)。默认不接管容器转发，不修改 SSH 登录方式。

1. 看到确认码后，在 **120 秒内新建 SSH 连接**，执行屏幕打印的 `confirm` 命令。复用原连接的新标签页无法确认。
2. 运行 `sudo vps-security health` 检查实际规则。没有确认会自动撤销。首次加载名单失败时防护未启用，修复网络后重跑原命令。
3. 日常管理用 `sudo vps-security menu`。如果改错且还在等待确认，在原窗口运行 `sudo vps-security cancel`。

[Docker、Podman、离线与校验](docs/install.md) · [误封与恢复](docs/troubleshooting.md) · [升级和卸载](docs/operations.md)

## SSH 自动防御

新装确认后默认限速。同一来源 **10 分钟内失败 5 次** 或 **24 小时内失败 12 次**，自动封禁本机 SSH 新连接。处罚按 1 小时、1 天、7 天、30 天递进，90 天内第 5 次处罚起永久封禁单 IP。切换方案不会提前解封。聚合 IPv6 网段仍有期限。

- **确认是否工作**　首页看日志监听、今日失败（UTC）、当前自动封禁与其中永久条数。运行 `sudo vps-security defense` 查看生效条件。全局或 SSH 入口仅观察时不会新增自动封禁。
- **担心误封**　多人共用出口可在初装命令最后一个 `--` 后加 `--no-auto-ban`，保留限速。也可在菜单 **10 → 2** 选择最长 30 天的限时方案。
- **已经误封**　在首页输入 IP 核对原因。**08** 可解封，**11** 可临时信任。暂停只阻止新处罚，不清除历史。

[触发条件、例外和排查](docs/protection.md) · [安装选项](docs/install.md)

### 公钥登录怎么保护

1. **看日志覆盖**　运行 `sudo vps-security defense`。`INFO` 可能漏记错误公钥。已暂停自动封禁的主机可选择 **10 → 1** 启用推荐方案。
2. **增强日志**　用已登记的管理账号通过公钥登录，在 **12 → 6** 预览并应用。保留当前窗口，新建独立 SSH 连接，在 120 秒内确认。**12 → 7** 只撤销本工具的日志配置。
3. **看结果**　**15 登录记录** 分开显示密码、公钥和其他认证。多把密钥轮流尝试后成功，不累计公钥失败。同一连接有明确的拒绝和认证前结束记录，最多计一次公钥失败。网络断开本身不会触发封禁。
4. **核对成功登录**　**13 公钥与权限** 对比已审阅的授权文件，**05 事件中心** 查新指纹或基线外指纹。有效私钥被盗仍可能成功登录。管理出口固定时，可用 **14 来源限制** 缩小访问范围。

[公钥日志、指纹告警和适用范围](docs/protection.md#公钥登录防护) · [为何失败数为零](docs/troubleshooting.md#公钥被拒绝但失败数没有增加)

## 我想做什么

| 目标 | 菜单 | 直接运行 |
| --- | --- | --- |
| 确认防护是否正常 | 01 健康检查 | `sudo vps-security health` |
| 同一 IP 对比 SSH、网站和转发入口 | 02 查IP原因 | `sudo vps-security check 192.0.2.9 --compare` |
| 永久封禁 IP 或网段 | 07 → 永久封禁 → 选范围 | `sudo vps-security list block add 192.0.2.9 --preview` |
| 换 SSH 登录端口 | 11 → 更换 SSH 端口 | `sudo vps-security ssh-port 22442` 只预览 |
| 解除临时或永久封禁 | 08 解除封禁 | `sudo vps-security check 192.0.2.9 --compare` 先查原因 |
| 只给网站跳过 AS31898 | 17 端口规则 | `sudo vps-security service host/tcp/443 --skip AS31898`，先预览 |
| 只给特定入口加白名单 | 09 黑白名单 | `sudo vps-security list allow add 192.0.2.9 --entry host/tcp/443 --preview` |
| 查看系统与基线差异 | 26 巡检与变更 | `sudo vps-security audit` |
| 看各入口的丢包和观察计数 | 19 命中统计 | `sudo vps-security status` |
| 查看高危事件 | 05 事件中心 | `sudo vps-security events --level high --open` |
| 启用或暂停自动防御 | 10 SSH自动防御 | `sudo vps-security defense` |
| 查看成功指纹和失败原因 | 15 登录记录 | `sudo vps-security logins` |
| 核验公钥登录、限制 Root | 12 登录加固、13 公钥与权限 | `sudo vps-security ssh-access` |
| 找出容器端口遗漏 | 18 容器发现 | `sudo vps-security containers` |
| 只观察一个来源 | 22 来源与动作 | `sudo vps-security sources AS31898 observe` |
| 查看登录异常检测规则 | 29 行为检测 | `sudo vps-security defense` |

首页直接输入 IP 就能排查误封。也可键入 `网站`、`Podman`、`AS31898` 搜索，用方向键选择并按回车。`?` 打开帮助，`0` 退出。窄屏翻页时编号保持不变。[查看全部 40 个入口和键盘操作](docs/operations.md)

## 只封 SSH，保留网站访问

进入 `07` → `2 永久封禁` → `1 仅 SSH`，核对界面显示的 SSH 端口，输入 IP 或网段。检查预览后输入 `y`。出现确认倒计时就保留原会话，另开独立 SSH 连接，用菜单 `C` 确认。已确认的规则重启后仍保留，不会在 30 天后自动解除。

误封时通过原有会话或主机控制台进入 `08`，输入 IP，选择要解除的那条规则。需要限时封禁时用 `07` → `1`，最长 30 天，作用于所有受管入口。[封禁类型和恢复步骤](docs/operations.md#选择封禁方式)

## 更换 SSH 登录端口

先在云安全组和其他防火墙放行新 TCP 端口，保留旧端口和当前连接。打开 `11 端口与信任 → 1 更换 SSH 端口`，输入新端口并核对预览。启用后有 120 秒用新端口独立登录，在新连接打开菜单，按 `C` 确认。新连接失败时，在原窗口按 `X` 撤销。

只处理默认 22 或此前通过本工具设置的端口。使用 SELinux、自定义监听配置、端口转发或外部防火墙时，先看[适用条件与恢复步骤](docs/operations.md#更换-ssh-端口)。工具不会自动修改密码、密钥或云端防火墙。

## 只对网站放宽规则

1. 打开 `17 端口规则`。若已有规则，选择“按端口设置规则”。选“本机 TCP”，输入 `443`。
2. 在来源列表中选择 AS31898 对应的编号，或输入 `AS31898`。已有其他例外时要一并选中。观察选项按回车保留。
3. 核对预览中的入口、仍生效的来源和 SSH 影响。确认后输入 `y`。若出现倒计时，保留原会话，在新建的独立 SSH 连接中打开菜单，输入 `C` 核对并确认。HTTP/3 需要另外选择“本机 UDP”并设置 `443`。

| 网站访问者同时命中 | 本机 SSH | 上述 TCP 443 |
| --- | --- | --- |
| 只有 AS31898 | 拦截 | 本工具不拦截 |
| AS31898 与 DROP | 拦截 | DROP 仍拦截 |
| AS31898 与全局手动封禁 | 拦截 | 手动封禁仍生效 |

表格假设正在拦截，且没有管理地址或白名单例外。仅描述本机可见来源的新连接。其他防火墙、CDN、代理和上游网络仍可能影响访问。

[查看八项防护功能的使用方法和恢复步骤](docs/protection.md)

## 大名单部署

全局手工黑白名单合计最多 **100 万条**，单份策略文件最多 64 MiB。单地址按段组织，修改一个地址无需整体替换。批量加载网段时 nft 可能短时占用大量内存。整机测试在 3 GiB 客机加载 100 万条、在 512 MiB 客机加载 10 万条。小内存主机应先验证自己的规则规模。[百万条测试和内存口径](docs/development.md#百万条规则测试)

## 进阶文档

- [入口、来源与策略文件](docs/policy.md) 解释优先级、端口映射和预览摘要。
- [日常操作](docs/operations.md) 涵盖封禁、加固、通知、历史和卸载。
- [命令与状态](docs/reference.md) 说明核验范围、计数口径、日志与文件。
- [构建、测试和 CI](docs/development.md) 区分原生架构、发行版容器与整机测试。[版本说明](docs/releases/v5.2.0.md)

面向 AMD64、ARM64 的 Debian、Ubuntu 和 openSUSE。实际可用性取决于内核、nftables、网络权限和对应平台测试结果。
