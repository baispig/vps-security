# VPS Security 2.0 · Rust

[![Rust CI](https://github.com/baispig/vps-security/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/baispig/vps-security/actions/workflows/ci.yml?query=branch%3Amain)

面向 Linux VPS 和容器宿主机的本地入站防护工具。核心为一个静态 Rust 二进制，含终端仪表盘、SQLite、SSH 日志分析、双栈封禁和系统巡检。无需 Python、Fail2ban 或 Web 管理端口。程序按需调用系统提供的 nftables、systemd、OpenSSH 及运维工具。

**[v2.0.0 正式版](https://github.com/baispig/vps-security/releases/tag/v2.0.0)** · [一键安装](#一键安装-v200) · [发布说明](docs/releases/v2.0.0.md)

**从 v1 切换前**，先备份配置，确认云控制台可用，再参照[旧版说明](https://github.com/baispig/vps-security/blob/v1.3.0/README.md)卸载旧版。v2 使用全新的命令、服务、数据目录和策略格式，不读取旧版状态，不支持原地升级或两个版本同时运行。请在新策略中重新核对白名单、管理地址和转发端口。

[安装](#安装) · [防误封](#防误封) · [日常管理](#日常管理) · [防护等级](#防护等级) · [名单](#名单与更新) · [策略](#策略与迁移) · [SSH](#ssh-防护) · [巡检](#巡检和通知) · [诊断](#诊断和恢复) · [开发与测试](#开发与测试)

## 安装

目标发行版为 Debian 12 / 13、Ubuntu 22.04 / 24.04 / 26.04 和 openSUSE Leap 16.0 / 16.1。构建架构为 x86_64 和 aarch64。完整安装需要运行中的 systemd、可用的 systemd journal、具有网络管理权限的 Linux 内核和 nftables。受限容器通常没有这些权限。建议安装 iproute2、coreutils、ca-certificates。SSH 防护依赖 OpenSSH 的认证日志。

### 一键安装 v2.0.0

在普通 Linux VPS 的空目录中执行。需要 Bash、curl、系统证书和 root 或 sudo 权限。安装器会根据架构下载[正式版](https://github.com/baispig/vps-security/releases/tag/v2.0.0)，校验二进制的 SHA-256，并在缺少 nftables 时尝试通过 apt 或 zypper 安装。

```bash
curl -fsSL --proto '=https' --proto-redir '=https' https://github.com/baispig/vps-security/releases/download/v2.0.0/install.sh -o vps-security-install.sh && bash vps-security-install.sh --mode host
```

**保留原 SSH 窗口，120 秒内新开一条独立 SSH 连接。** 检查访问正常后，在新连接中执行以下命令。超时未确认时，恢复定时器会尝试撤销本次策略。详见[防误封](#防误封)。

```bash
sudo vps-security status
sudo vps-security confirm
sudo vps-security health
```

默认拦截 Oracle AS31898 和 Spamhaus DROP 双栈名单。AS31898 也有正常用户。如果你的管理、代理、监控或业务流量经过该网络，可在首次安装命令末尾加 `--observe`，先观察命中情况。SSH 自动封禁、主机加固、推送和自愈默认关闭。

- Docker 或 Podman 宿主机可将 `--mode host` 替换为 `--mode docker` 或 `--mode podman`，额外保护经过 DNAT 的 TCP 80 和 443。请先确认实际端口映射。
- `--mode auto` 依据本地容器引擎套接字选择模式，无法识别时使用 host。
- 安装器在 `/usr/local/sbin/vps-security` 部署程序和受管服务，首次执行 `init --safe`。已有 v2 策略会保留。安装后运行 `sudo vps-security` 进入菜单。

### 核验构建来源后安装

如需在运行安装脚本前校验来源，可使用下面这组命令**替代**上方的一键安装。准备支持 [gh attestation verify](https://cli.github.com/manual/gh_attestation_verify) 和 `--source-ref` 的 GitHub CLI 并登录。第一步校验脚本，安装器随后也会校验二进制的构建来源。安装后仍需按上方步骤确认。

```bash
curl -fsSL --proto '=https' --proto-redir '=https' https://github.com/baispig/vps-security/releases/download/v2.0.0/install.sh -o vps-security-install.sh && \
  gh attestation verify vps-security-install.sh --repo baispig/vps-security --signer-workflow baispig/vps-security/.github/workflows/release.yml --source-ref refs/tags/v2.0.0 && \
  VPS_VERIFY_ATTESTATION=1 bash vps-security-install.sh --mode host
```

### 从源码安装

准备 Rust 1.91.1 或更新版本、C 编译器、Git 和常规 Linux 开发工具。使用普通用户编译。安装脚本在需要时通过 sudo 提权，缺少 nftables 时尝试通过 apt 或 zypper 安装。

```bash
git clone --branch v2.0.0 --single-branch https://github.com/baispig/vps-security.git
cd vps-security
cargo build --release --locked
VPS_LOCAL_BINARY="$PWD/target/release/vps-security" bash scripts/install.sh --mode host
```

已有可信二进制时可将 `VPS_LOCAL_BINARY` 指向该文件，跳过编译。只对自行构建或已核实来源的文件使用此变量。源代码构建默认使用本机 libc，CI 发布构建使用 musl。Docker 宿主机将 `--mode host` 换成 `--mode docker`。离线试用可加 `--offline`，此时不会下载或启用任何外部名单。

## 防误封

**保留原 SSH 连接以及云控制台入口。** 初次安装或远程策略变更显示 `pending: true` 后，务必在 120 秒内再开一条独立 SSH 连接。请勿使用同一连接的复用通道。新连接先检查访问，再确认。

```bash
sudo vps-security status
sudo vps-security confirm
sudo vps-security health
```

- 通过 OpenSSH 会话祖先进程的创建时间判断新连接。推荐直接使用 SSH 登录，在通过 sudo 运行时保留 `SSH_CONNECTION`。多层跳板、tmux、会话代理和特殊 SSH 实现可能无法识别。控制台本地变更可显式加 `--safe` 开启确认流程。
- 原会话可执行 `sudo vps-security cancel`。超过时限后恢复定时器会尝试回退，正常调度间隔约 3 秒。等待确认时重启也会回退。网络、硬件、外部防火墙或 systemd 故障可能影响恢复。
- `install` 单独部署二进制及服务。`init` 才加载初始策略。首次确认超时会撤回策略，已安装的程序保留。`sudo vps-security init --mode host --safe` 可重试。
- 手动临时封禁、信任和解封直接生效。变更前会拒绝封禁已识别的管理来源及白名单内的来源。`--dry-run` 可用于预览临时封禁。
- 配置变更由 SQLite 保存待确认事务。内核规则和数据库分别提交，异常退出时通过待确认记录、状态校验和定时恢复处理。升级程序、策略回退、临时名单各自独立。

## 日常管理

```bash
sudo vps-security
sudo vps-security --lang en menu
vps-security status
sudo vps-security --json health
sudo vps-security score
sudo vps-security report
sudo vps-security report --date 2026-12-01
sudo vps-security events
sudo vps-security --help
```

默认打开中文终端菜单。`--lang en` 切换英文显示，底层日志、部分参数名和诊断保留英文。`--json` 用于机器读取，`export` 和 `template` 输出 TOML。普通用户 `status` 读取最近一次监控时写入的摘要，首次采样前可能尚无数据。root 查看实时状态。`health` 发现异常返回退出码 2。

## 防护等级

预设只更改限速、内置 SSH 防护、内核基线、执行模式和自愈开关。三个预设均打开有条件自愈，并退出观察模式。已有名单、主机模式和转发端口保留。

| 预设 | SSH 连接限速 | 自动封禁 | 内核基线 |
| --- | --- | --- | --- |
| light | 关闭 | 关闭 | 关闭 |
| standard | 开启 | 关闭 | 关闭 |
| strict | 开启 | 开启 | 开启 |

```bash
sudo vps-security profile standard
sudo vps-security profile standard --commit
```

默认预览，`--commit` 提交。严格模式确认时才应用受管 sysctl。切回较低等级会尝试撤销本工具设置的内核参数，遇到外部修改时停止。可以用 `harden on`、`harden off` 单独预览，再加 `--commit` 确认。不会改写 SSH 端口、认证方式、账号或 IP 转发配置。限速按来源地址统计每分钟 12 个新 SSH SYN 包，允许突发 10 个，共用 NAT 时请谨慎启用。

## 名单与更新

```bash
sudo vps-security check 192.0.2.8 --port 22
sudo vps-security check 2001:db8::5 --port 443 --dnat
sudo vps-security list allow add 192.0.2.0/28
sudo vps-security list allow del 192.0.2.0/28
sudo vps-security list block add 2001:db8:10::/48
sudo vps-security ban 192.0.2.42 --for 1h --dry-run
sudo vps-security ban 192.0.2.42 --for 1h
sudo vps-security bans
sudo vps-security unban 192.0.2.42
sudo vps-security observe on
sudo vps-security observe off
sudo vps-security refresh
```

示例地址仅用于说明。一次只提交一项远程策略变更，重连确认后再改下一项。`check` 解释本机保存的策略对新 TCP 连接的预期决策，不保证外部防火墙放行。手动白名单对所有受管端口生效，自动管理地址仅豁免宿主机 SSH 端口。既有连接、出站回复、回环和必要的 IPv6 邻居发现流量保留。观察模式只记录本工具的命中，不影响其他防火墙。已启用内核加固时请先单独撤销加固再启用观察模式。

- [RIPEstat](https://stat.ripe.net/docs/data-api/api-endpoints/ris-prefixes.html) 按 ASN 获取 BGP 前缀。可在 TOML 中修改或清空 `asns`。
- [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) 分别校验 IPv4 和 IPv6。请遵守[使用条款](https://www.spamhaus.org/blocklists/drop-fair-use-policy/)。同一地址族自动请求至少间隔一小时。
- [DShield](https://feeds.dshield.org/block.txt) 可选，20 个高风险 IPv4 /24 网络，标注 [CC BY-NC-SA 2.5](https://creativecommons.org/licenses/by-nc-sa/2.5/)。先核对许可，再配置 `dshield = true` 并显式传入 `--accept-dshield`。严格模式也不会自动启用它。
- 每天自动刷新，失败来源沿用最近有效快照并标记异常。新源必须校验通过。检查发布时间、地址族及覆盖范围。RIPEstat 和 DShield 接受 3 天内的新快照，DROP 接受 7 天内的新快照。覆盖量或聚合前缀数低于一半或超过两倍时暂停替换，人工核实后可执行 `refresh --accept-change`。更新时间见 `health`。
- 公网流量到达主机前已占用的带宽无法通过本工具恢复。经过 CDN、NAT 或反向代理时，内核可能只能看见代理地址。

## 策略与迁移

```bash
umask 077
vps-security template > example.toml
sudo vps-security export > policy.toml
sudo vps-security plan policy.toml
sudo --preserve-env=SSH_CONNECTION vps-security apply policy.toml --commit
sudo vps-security history
sudo vps-security revert 1
sudo vps-security revert 1 --commit
```

`import` 是 `apply` 的同义命令。已提交状态保存在 SQLite。TOML 是可编辑的声明式导入和导出格式。未知字段直接报错，遗漏字段按默认值填充。`export` 不包含 Telegram 凭据、SSH 管理地址、动态封禁、日志或原始规则，导出的手动名单仍需保密。远程导入时按检测到的新连接重新设置管理员地址及本机端口，`rotate` 可以单独更换管理来源。策略历史最多保存 5 份，不含动态封禁。回退需替换示例编号并确认。

Docker 和 Podman 模式仅附加对经过 DNAT 的原始 TCP 目标端口的过滤，默认 80、443，也会覆盖相同端口的其他 DNAT 服务。修改 `ports` 即可指定范围。host 模式需要 `ports = []`。用户态代理、rootless 转发和不经 DNAT 的 IPv6 直路由需要按实际入口验证。程序不修改容器引擎的配置或规则表。

## SSH 防护

`guard = true` 时内置监听器基于 journal 中 OpenSSH 的认证事件工作。10 分钟内累计至少 5 条匹配的失败日志触发 SSH 专用封禁。按近 31 天的记录，依次封禁 1 小时、6 小时、1 天、7 天、30 天。日志匹配次数与登录会话次数可能不同。`ipv6_prefix` 默认 128，可设为 64 到 128，范围越大越容易影响共享用户。信任例外只针对自动封禁，不会解除基础名单或 SSH 限速。

```bash
sudo vps-security trust 192.0.2.10 --for 6h
sudo vps-security trust 192.0.2.10 --revoke
sudo vps-security unban 192.0.2.42 --auto
```

临时期限支持整数 s、m、h、d，范围 1 秒至 30 天。自动封禁与手动封禁互相独立。观察、封禁和信任信息保存在本机，过期时间以 UTC 时间戳为准。保持系统时钟同步。

## 巡检和通知

```bash
sudo vps-security audit
sudo vps-security audit --record
sudo vps-security telegram enable
sudo vps-security telegram status
sudo vps-security telegram test
sudo vps-security telegram disable
```

`audit --record` 仅在已确认主机可信时执行。后续比较账号、SSH 授权密钥、sudo、系统服务、定时任务、监听端口和关键配置的变化。巡检还显示磁盘、负载、内存、权限、近期登录及可用更新线索。数据来自有限的本机文件和缓存，无法证明系统没有入侵。评分按可用检查项等权计算，未知项不计入分母。敏感本地输出请勿公开。

UTC 日报保留当天及最近 30 个有数据的日期。拦截量统计包数，观察模式记录命中，日志缺失、重启或采样跨日会造成偏差。事件记录按 31 天和最近 50,000 条限制清理。默认不外发。Telegram 在交互终端输入 Chat ID 和隐藏的令牌，保存于 `/etc/vps-security/telegram.json`，模式 0600。`test` 会真实发消息。推送仅含分类和统计，失败消息本地重试最多 48 小时，同类通知冷却一小时。`disable` 清除凭据和队列。

## 诊断和恢复

```bash
sudo vps-security health
sudo vps-security health --repair
sudo journalctl -u vps-security-monitor -u vps-security-refresh -n 50 --no-pager
sudo nft list table inet vps_guard
```

只管理 `inet vps_guard`。单 IP 更新由 Rust 通过 NETLINK_NETFILTER 操作。静态集合批量增量替换，结构变更使用 `nft -c` 检查后原子提交，按 JSON 读取状态。自愈开关 `heal` 默认关闭。开启后，表完全缺失且无其他活动防火墙管理器冲突时，监控最多每小时自动尝试一次。外部修改规则或同名表冲突时停止覆盖。`health --repair` 可从经过校验的副本恢复损坏的活动记录、重建缺失表或同步动态集合。磁盘故障、数据库文件整体损坏及 root 篡改需从可信备份恢复。

后台包含开机恢复、确认期限检查、SSH journal 监听、每分钟监控和每日刷新。HTTP 子进程以非特权 UID/GID 65534 运行，下载时不持有防火墙写锁。受管程序位于 `/usr/local/sbin/vps-security`，状态在 `/var/lib/vps-guard`，内核设置写入 `/etc/sysctl.d/94-vps-security.conf`。不会开启额外监听端口。

```bash
sudo vps-security update v2.0.0
sudo vps-security rollback
sudo vps-security uninstall --confirm
```

`update` 仅适用于已发布的 v2 标签，要求 root 环境的 GitHub CLI 能下载发布附件并验证构建来源。`rollback` 恢复上次保存的二进制，策略使用 `revert`。卸载移除程序、受管服务和规则、通知凭据，尝试撤销受管内核设置。默认将原策略归档到本机数据库，保留历史记录，清除临时封禁和临时信任。重装后重新初始化并确认，必要时用 `history` 查看旧版本，再用 `revert` 恢复。卸载时加 `--purge` 会清除数据库和状态快照。请先解决待确认的变更。

## 开发与测试

```bash
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
sudo bash tests/traffic.sh target/release/vps-security
```

流量测试依赖 Bash、iproute2、nftables、util-linux、procps 和 netcat-openbsd，在临时的网络和挂载命名空间内使用文档地址及基准测试网段。测试会在 SSH 模拟端口持续传输数据，验证自动封禁阻止新连接、保留已建立连接，同时核对临时信任和 DNAT 端口范围。`tests/container.sh` 只在一次性容器中运行。不要将宿主机网络命名空间或状态目录挂入容器。

[CI](.github/workflows/ci.yml) 在 v2、main 和 PR 运行格式检查、Clippy、单元测试、RustSec 审计、原生双架构 musl 构建、内核和流量测试、七个发行版容器测试。容器共享宿主内核，不能替代真实系统的开机和管理连接测试。[发布工作流](.github/workflows/release.yml) 仅匹配 v2 版本标签，复用 CI 产物并生成 SPDX SBOM、校验文件和 GitHub 构建来源证明。构建来源证明用于核对源码和工作流，不代表软件没有缺陷。
