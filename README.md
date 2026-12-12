# VPS Security 3

给 Linux VPS 使用的独立入站防护工具。默认拦截 Oracle AS31898 和 Spamhaus DROP 双栈名单。支持 Debian、Ubuntu 和 openSUSE 的 AMD64、ARM64 主机。

## 一键安装

在有 systemd 和 nftables 管理权限的 VPS 上使用 Bash。root 或有 sudo 权限的普通账号均可。**只需 curl，无需 GitHub 账号、令牌或 gh。** 缺少 nftables 时会通过 apt 或 zypper 补装。

**先保留当前 SSH 窗口。** 默认立即试用本机入站拦截，120 秒内未确认会自动回滚。AS31898 也有正常用户。业务、代理或监控可能经过该网络时，请先用下面的观察模式。已安装旧主版本的主机请先备份并用原版本卸载，没有自动迁移。

```bash
curl -fsSL https://raw.githubusercontent.com/baispig/vps-security/cf6bbcf24b638ecdbecc4402a217ae145081e5db/scripts/install.sh | bash
```

**安装后只需确认一次。** 新建一个独立 SSH 连接，把终端输出的整行 `confirm … && … health` 命令复制到新窗口执行，命令里已带本次确认码。看到 `"ok":true` 和 `"firewall":"enforce"` 表示拦截已生效，`"observe"` 表示仅观察。丢失确认码时重跑安装命令即可查看剩余时间，不会重置倒计时。

| 你想做什么 | 怎么操作 |
| --- | --- |
| 先观察，不拦截 | 将安装命令末尾的 `\| bash` 换成 `\| bash -s -- --observe` |
| 保护 Docker / Podman | 换成 `\| bash -s -- --mode docker` 或 `\| bash -s -- --mode podman`，默认额外覆盖 TCP DNAT 80、443 |
| 查看当前状态和管理菜单 | `sudo vps-security status` 或 `sudo vps-security menu` |
| 撤销待确认的规则 | 原窗口运行 `sudo vps-security cancel` |
| 从观察切到实际拦截 | `sudo vps-security observe off`，新建 SSH 连接确认本次变更 |
| 检查环境，不安装 | 换成 `\| bash -s -- --check` |
| 查看全部安装选项 | 换成 `\| bash -s -- --help` |

root 可省略 `sudo`。如果系统找不到命令，请用完整路径 `/usr/local/sbin/vps-security`。再次运行安装器会保留已有配置，初始化参数只在首次配置时生效。

<details>
<summary>安装遇到问题、SSH 连接复用或无法访问 GitHub</summary>

- 已有连接不能确认。使用 `ssh -o ControlMaster=no -o ControlPath=none user@host` 创建独立连接，把用户名和地址换成你的。无法重新连接时，在原窗口撤销，或等待自动回滚。由本地控制台发起的变更可在控制台确认。
- SSH 端口会自动读取。需要手动指定时，在安装命令末尾将 `bash` 换成 `bash -s -- --ssh-port 2222`，按实际端口填写。
- 提示找不到 curl 时，Debian / Ubuntu 运行 `sudo apt-get update && sudo apt-get install -y curl ca-certificates`，openSUSE 运行 `sudo zypper install curl ca-certificates`。
- 下载失败或初始化中断时，修复网络后重跑原命令。若已安装同版本，安装器只继续初始化或显示状态。不会覆盖不同版本的程序。
- 无法从 VPS 访问 GitHub 时，用另一台机器下载[固定版本安装器](https://raw.githubusercontent.com/baispig/vps-security/cf6bbcf24b638ecdbecc4402a217ae145081e5db/scripts/install.sh)和[对应架构的正式程序](https://github.com/baispig/vps-security/releases/tag/v3.0.0)，上传到同一目录，运行 `bash install.sh --binary "./vps-security-$(uname -m)-linux-musl"`。哈希仍须匹配。完全离线时先装好 nftables，再加 `--offline`。**离线初始化不包含 AS31898 或 DROP**，之后需编辑策略启用来源。
- 受限容器或共享内核实例可能没有 NET_ADMIN 权限。请在能管理防火墙的宿主机运行。保留云控制台作为备用管理通道。

</details>

<details>
<summary>下载校验、额外验签及版本说明</summary>

快速安装固定到[安装器提交 cf6bbcf](https://github.com/baispig/vps-security/blob/cf6bbcf24b638ecdbecc4402a217ae145081e5db/scripts/install.sh)，从 [v3.0.0 正式版](https://github.com/baispig/vps-security/releases/tag/v3.0.0) 获取二进制。两个架构的 SHA-256 已写入安装器。下载后和复制到 root 专用目录后分别校验，随后核对程序版本。普通安装信任此处的固定链接及 GitHub HTTPS 内容，不要求本机登录。

如需在本机另验 GitHub 构建证明，把最后的 `bash` 换成 `bash -s -- --verify`。此选项需要已登录且支持 `--source-digest` 的 GitHub CLI。验证包含发布锁定状态、来源提交、标签和签发工作流，失败即停止。也可先将安装器下载到本地审阅。已锁定的 v3.0.0 附件 `install.sh` 保留最初的 gh 流程，本文顶部的固定链接提供新版安装体验。

</details>

<details>
<summary>从源码构建</summary>

准备 Git、Rust 1.91.1、C 编译器、系统 CA、nftables、iproute2。核对提交再提权。

```bash
git clone --depth 1 --branch v3.0.0 https://github.com/baispig/vps-security.git
cd vps-security
cargo build --locked --release
sudo ./target/release/vps-security install
sudo --preserve-env=SSH_CONNECTION /usr/local/sbin/vps-security init --mode host --safe
```

首次 `init` 后，请按上面的说明确认变更。从源码构建的文件哈希可能不同，快捷安装器不会接管它。

</details>

## 策略与作用范围

| 模式 | 处理范围 |
| --- | --- |
| `host` | 本机入站。配置中的 `ports` 应为空 |
| `docker`、`podman` | 增加转发链，只处理指定原始目的端口的 TCP DNAT 流量。初始化默认 80、443 |
| `auto` | 仅初始化可选，根据本地套接字选择模式。请复核实际网络路径 |

程序只管理 `inet vps_guard3`，不会清空整机规则、开放端口或修改 SSH 登录设置。保留已建立和相关连接、回包、回环及必要的 IPv6 邻居发现。白名单优先于拦截，管理地址例外仅对本机 SSH 端口生效。反代、CDN、用户态转发和 rootless 容器可能只暴露代理地址，请核对实际入口。主机规则无法解决上游带宽拥塞。

| 预设 | SSH 限速 | SSH 自动封禁 | 内核加固 | 表丢失自愈 |
| --- | --- | --- | --- | --- |
| `light` 默认 | 关 | 关 | 关 | 关 |
| `standard` | 开 | 关 | 关 | 开 |
| `strict` | 开 | 开 | 开 | 开 |

三种预设均进入拦截模式。观察模式、单独加固等调整使用 `custom`。观察模式与加固互斥。限速按来源限制新 SSH SYN，每分钟 12 个，允许突发 10 个。多人共用 NAT 时应谨慎。

```bash
sudo vps-security menu
sudo vps-security profile strict
sudo vps-security profile strict --commit
sudo vps-security harden on
sudo vps-security harden on --commit
```

以上变更按需单独执行。加固在提交时提高受管 sysctl 基线，覆盖链接和特殊文件保护、ASLR、内核指针及日志访问、SYN cookies 和广播回显。撤销时仅恢复本工具管理的值，发现外部修改会停止。无需变更 SSH 密钥、账号或 IP 转发。

### 编辑配置

`vps-security template` 生成首次安装用的 TOML。已有策略用 `export` 获取当前版本。以下为新机器上的最小离线示例。

```toml
schema = 3
base_generation = 0
profile = "light"
mode = "host"
asns = []
drop_feed = false
```

预设禁止再填写功能开关。选择 `profile = "custom"` 时必须明确填写 `rate`、`guard`、`harden`、`heal`、`observe` 五个布尔值。未知字段、非规范网段、过期版本及与预览不一致的提交都会被拒绝。最多 10 万条手动名单、32 个 ASN，文件上限 8 MiB。

```bash
umask 077
sudo vps-security export >policy.toml
# 编辑 policy.toml 后预览。下面的示例需要 jq。
sudo --preserve-env=SSH_CONNECTION vps-security --json plan policy.toml >plan.json
jq . plan.json
# 核对变更，确认无误后再运行
digest=$(jq -er .policy_digest plan.json)
sudo --preserve-env=SSH_CONNECTION vps-security apply policy.toml --commit --digest "$digest" --safe
```

摘要绑定规范化策略与起始版本。提交时在线数据会独立校验。远程导入使用当前连接的管理地址和端口。`rotate` 可从新的 SSH 来源重新登记。导出不含管理地址、动态名单或通知令牌，手动名单和预览仍需保密。人工修订保留最近 5 份，后台刷新不占用名额。`history` 列出修订，`revert 1` 预览，`revert 1 --commit` 暂存回退，优先复用当前有效来源。请替换示例编号。

## 名单与 SSH 防护

- 默认由 [RIPEstat](https://stat.ripe.net/docs/data-api/api-endpoints/ris-prefixes.html) 获取 AS31898 的路由前缀。可在 `asns` 中增删 ASN，按本机业务评估误伤。
- [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) 分别处理 IPv4 和 IPv6，保留来源版权元数据。请遵守[使用条款](https://www.spamhaus.org/blocklists/drop-fair-use-policy/)。同一地址族请求至少间隔一小时。
- [DShield](https://feeds.dshield.org/block.txt) 为可选的 20 个 IPv4 /24。先核对 [CC BY-NC-SA 2.5](https://creativecommons.org/licenses/by-nc-sa/2.5/)，再设置 `dshield = true`，首次启用时在提交命令中加入 `--accept-dshield`。
- 每日刷新。在线请求由降权子进程发送。检查发布时间、缓存年龄、地址族、前缀和总量，拒绝发布时间倒退。DROP 发布时间上限 7 天，其他来源 3 天，缓存抓取时间上限 48 小时。单源最多 20 万条，合计 30 万条。部分失败可用有效快照并标记异常，全部失败保留原规则。
- 聚合段数变化过大，或同族地址交集不足两版中较大覆盖量的一半时，刷新暂停。用 `sudo vps-security candidate AS31898` 检查对应来源的 CIDR 增删及摘要，核对全部异常来源后运行 `sudo vps-security refresh --approve <刷新返回的整体摘要>`。候选变化或起始版本改变需重新检查。

```bash
sudo vps-security list allow add 192.0.2.10
sudo vps-security list block add 198.51.100.0/24
sudo vps-security list block del 198.51.100.0/24
sudo vps-security check 198.51.100.42 --port 443 --dnat
sudo vps-security ban 192.0.2.55 --for 1h --dry-run
sudo vps-security ban 192.0.2.55 --for 1h
sudo vps-security unban 192.0.2.55
sudo vps-security trust 192.0.2.66 --for 30m
sudo vps-security trust 192.0.2.66 --revoke
sudo vps-security bans
sudo vps-security events
```

示例使用文档地址。`list` 修改持久策略，远程变更逐次确认。`ban`、`unban`、`trust` 立即操作动态集合，时长支持 1 秒至 30 天。`check` 解释本工具对新 TCP 连接的判断，不能模拟其他防火墙、限速历史或上游网络。

`guard` 依据 journal 中 OpenSSH 认证日志，10 分钟内至少 5 条匹配的失败记录触发 SSH 专用封禁。根据最近 31 天处罚次数依次封禁 1 小时、6 小时、1 天、7 天和 30 天。`ipv6_prefix` 默认 128，可选 64 至 128，放宽网段可能连带其他用户。`unban IP --auto` 按实际有效前缀解除。`trust` 只豁免 SSH 自动封禁。候选策略待确认期间暂停处理新的 SSH 决策，之后继续读取日志。

## 状态与恢复

| 命令 | 用途 |
| --- | --- |
| `status` | root 读取当前结构、阶段、计数、上一份深检和回执。普通用户读取去除确认码的快照，超过 125 秒或跨启动会报过期 |
| `health` | 深检全部静态集合、动态到期时间、SSH 索引、备份、名单和后台服务。问题返回 2，执行失败返回 1 |
| `health --repair` | 核对后重建派生索引或丢失的表，校正动态成员及期限。外部修改的静态规则需要管理员检查 |
| `audit --record`、`audit` | 记录和对比文件、监听、权限及 UID 0 账号基线，单独报告不可读取项 |
| `score`、`report` | 查看已核实检查项和 UTC 日报。计数按包统计，重启或跨日采样可能造成偏差 |
| `telegram enable`、`status`、`test`、`disable` | 可选通知，均以 `telegram` 为子命令前缀。`test` 实际发信，默认关闭 |

以上管理命令通常需要 `sudo vps-security` 前缀。使用 `--lang en` 切换语言，`--json` 获取结构化状态。Telegram 令牌通过终端输入，保存于 `/etc/vps-security-v3/telegram.json`，权限 0600。通知队列最长重试 48 小时，网络异常时可能重复。

程序安装到 `/usr/local/sbin/vps-security`，状态目录为 `/var/lib/vps-security-v3`。SQLite 使用 WAL 和完整同步，备份需包含一致的日志和快照，切勿只复制运行中的主数据库。策略回执、索引和恢复槽指针一起提交。动态名单先记录变更，内核更新失败后可通过深检重放。内核参数写入 `/etc/sysctl.d/94-vps-security-v3.conf`。启动恢复依赖本地状态，先等待系统清理完成，再于网络预备阶段前恢复规则。

```bash
sudo systemctl status vps-security-recovery.path vps-security-monitor.timer vps-security-refresh.timer vps-security-journal.service
sudo journalctl -b -u vps-security-boot -u vps-security-recovery -u vps-security-monitor
sudo vps-security --json health
```

监控每分钟深检。自动重建缺失的表还需启用 `heal`，受频率及其他防火墙检测限制。可疑漂移应先检查服务日志和 `sudo nft list table inet vps_guard3`，避免盲目重装。

### 更新、回退和卸载

`sudo vps-security update v3.x.y` 中填入更高的正式版本。执行用户的 GitHub CLI 必须具备读取公开发布和验证构建证明的能力。`sudo vps-security rollback` 显式换回已保存且通过校验的上一套程序与服务文件。策略回退请使用 `revert`。

`sudo vps-security uninstall --confirm` 恢复受管设置并撤销本工具的防护，保留本地历史。若想同时删除本地数据库，首次卸载时加 `--purge`，此操作无法撤销。卸载前确认或取消暂存策略，发现外部文件冲突时先核对归属。

## 验证与 CI

```bash
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --locked --release
bash tests/installer.sh
sudo bash tests/traffic.sh target/release/vps-security
sudo bash tests/regression.sh target/release/vps-security
sudo env VPS_BENCH=1 bash tests/regression.sh target/release/vps-security
bash tests/boot.sh target/release/vps-security ubuntu
```

在可丢弃的 Linux 测试机运行。流量和故障测试使用独立命名空间，需 root、unshare、nft、iproute2、netcat-openbsd、Python 3、GNU time。安装器测试以普通用户运行，模拟验证失败并拦截提权。整机测试需普通用户、QEMU、cloud-localds、SSH、curl 和可用网络，参数可选 `debian`、`ubuntu` 或 `opensuse`。它只在临时客机中安装、重启和卸载。

[CI](.github/workflows/ci.yml) 包含 Rust 质量检查、依赖审计、AMD64 与 ARM64 原生构建、双栈流量、故障注入及性能数据。容器覆盖 Debian 12/13、Ubuntu 22.04/24.04/26.04、openSUSE Leap 16.0/16.1。另用三种 x86_64 系统镜像验证 systemd 和远程回滚。压测使用 10 万个合成 IPv6 地址、并发深检及 200 次临时封禁，输出 JSON。云盘、CPU 配额和内核版本均会影响结果。

[发布工作流](.github/workflows/release.yml) 仅由版本标签触发，复用通过测试的二进制，生成 SPDX SBOM、校验清单及构建来源证明。更多内容见[版本说明](docs/releases/v3.0.0.md)。
