# VPS Security

[![CI](https://github.com/baispig/vps-security/actions/workflows/ci.yml/badge.svg)](https://github.com/baispig/vps-security/actions/workflows/ci.yml) · [下载 v1.3.0](https://github.com/baispig/vps-security/releases/tag/v1.3.0) · [校验文件](./SHA256SUMS)

一个可独立运行的 Linux VPS 安全脚本，提供 IPv4 / IPv6 入站过滤、可选 SSH 限速、主机巡检及可回滚的内核加固。支持 Debian、Ubuntu 和 openSUSE Leap。

**默认过滤 Oracle AS31898 和 Spamhaus DROP 中的来源。** 整个 AS31898 内的正常用户也会受到影响。如果管理入口、监控或业务依赖这些地址，请先阅读[白名单与端口](#白名单与端口)。

[一键安装](#一键安装) · [检查状态](#检查状态) · [管理与防护](#管理与防护) · [名单与更新](#名单与更新) · [主机加固](#主机加固) · [排查与卸载](#排查与卸载)

> **远程安装建议**　准备好云控制台并保留当前 SSH 会话。需要防误封回滚时，在下方安装命令末尾加上 `--safe`。从另一条独立 SSH 连接进入同一目录，在 120 秒内执行 `bash ./vps-security.sh confirm`。详见[中文菜单与防误封](#中文菜单与防误封)。

## 一键安装

在服务器的 SSH 会话中，进入自己有写权限的空目录，按场景**选一条**运行。命令会将固定版本保存在当前目录，校验 SHA-256 成功后再安装。已有同名文件时请先换目录。

**普通 VPS** 默认保护宿主机的入站流量。

```bash
curl -fsSL --proto '=https' --proto-redir '=https' https://github.com/baispig/vps-security/releases/download/v1.3.0/vps-security.sh -o vps-security.sh && echo 'efcd781c151beefba4bc65d0f4635f7cfe6fba4c9ce9e0d7c8af514f7602d5cd  vps-security.sh' | sha256sum -c - && bash ./vps-security.sh --mode vps
```

**Docker 主机** 额外过滤经 DNAT 转发的 TCP 80、443，同端口的其他转发服务也在范围内。

```bash
curl -fsSL --proto '=https' --proto-redir '=https' https://github.com/baispig/vps-security/releases/download/v1.3.0/vps-security.sh -o vps-security.sh && echo 'efcd781c151beefba4bc65d0f4635f7cfe6fba4c9ce9e0d7c8af514f7602d5cd  vps-security.sh' | sha256sum -c - && bash ./vps-security.sh --mode docker
```

> **保留原 SSH 会话，另开一个会话验证可以重新登录。** 安装时会给识别到的当前 SSH 来源 IP 和本机实际 SSH 端口添加例外。检查输出中的 `SSH exemption`。来源会变化或经跳板登录时，预先准备云控制台和必要的白名单。

安装启用防火墙、开机恢复、每日刷新和本地日报。执行 `bash ./vps-security.sh menu` 打开中文管理菜单。SSH 限速和主机加固需另行开启。日后可在此目录使用 `bash ./vps-security.sh --help` 查看命令。

### 环境要求

- 下载命令需要 Bash、curl、CA 证书和 `sha256sum`。也可手动下载 [脚本](https://github.com/baispig/vps-security/releases/download/v1.3.0/vps-security.sh) 和 [SHA256SUMS](https://github.com/baispig/vps-security/releases/download/v1.3.0/SHA256SUMS)，在同一目录运行 `sha256sum -c SHA256SUMS`，核对文件后再使用。
- 安装需要 root 或 `sudo`、支持 nftables 的内核、管理网络规则的权限，以及可访问的软件源和名单数据源。`install` 和 `apply` 会按需用 apt 或 zypper 安装 Python 3、nftables 和 CA 证书。
- 一键命令使用 systemd。没有 systemd 时，先手动下载并校验，再运行 `bash ./vps-security.sh apply --mode vps` 或 `bash ./vps-security.sh apply --mode docker`。此时需自行安排开机恢复和更新。
- 已有其他防火墙管理脚本时，请先检查现有规则、白名单和定时任务。本程序只管理自己的表和文件，没有自动迁移功能。

### 安装前预览

已校验脚本、有 Python 3 和 CA 证书时，可在加载规则前预览。示例按普通 VPS 的默认设置生成规则文件。

```bash
bash ./vps-security.sh preview --mode vps > preview.nft
```

`preview` 会联网并按本次选项生成规则，不读取已有设置。已有安装请用 `status` 核对当前配置。不要短时间反复下载名单。

## 检查状态

```bash
bash ./vps-security.sh status
bash ./vps-security.sh audit
```

| 输出 | 如何判断 |
| --- | --- |
| `inet vps_security: present` | 内核中存在脚本的规则表。显示 `missing` 时，即使有缓存也需要恢复规则 |
| `Installed mode`、`DNAT TCP ports` | 默认分别为 `vps` 和 `[]`，Docker 模式默认端口为 `[80, 443]` |
| `Spamhaus DROP: on` | 已启用双栈 DROP，数字是合并前的记录数 |
| `Automatic SSH exemption` | 应与服务器看到的 SSH 来源和本机 SSH 端口一致 |
| `Last successful update` | 上一次成功生成规则的时间。`status` 中的 `counter packets` 计数在规则重载后重置 |
| `vps-security-refresh.timer` 和 `vps-security-restore.service` | 使用 systemd 安装后，分别应为 `active` 和 `enabled` |

## 管理与防护

[中文菜单与防误封](#中文菜单与防误封) · [防护等级](#防护等级) · [诊断与自愈](#诊断自愈和名单更新) · [配置迁移](#配置迁移与历史版本) · [巡检](#增强巡检) · [临时封禁](#临时封禁) · [自动封禁](#自动封禁) · [安全评分与日报](#安全评分与日报) · [Telegram 通知](#telegram-通知) · [来源查询](#查询某个来源会不会被拦截)

`install` 会同时启用本机统计和每日报告，**不会自动启用 Fail2ban 或向 Telegram 发送消息**。SSH 自动封禁、手动临时封禁和永久名单分别管理。

### 从旧版升级

推荐先读下节的自动回滚步骤。将新版脚本与配套的 `SHA256SUMS` 放到独立目录。先在原 SSH 会话内核对 `status`，然后在新目录运行下面的命令。它会更新 systemd 使用的程序副本和本地缓存，保留原有模式、白名单、额外 ASN 和限速设置。首次升级需要联网获取名单来源。没有 systemd 时请将 `install` 改为 `apply`。

```bash
echo 'efcd781c151beefba4bc65d0f4635f7cfe6fba4c9ce9e0d7c8af514f7602d5cd  vps-security.sh' | sha256sum -c - && bash ./vps-security.sh install
```

旧版缓存只有合并后的规则，无法准确反查来源。仅复制脚本不会升级后台任务。若提示服务版本不一致或缺少来源信息，请用同一份新版脚本重新安装。

### 中文菜单与防误封

在有终端的 SSH 会话中执行 `bash ./vps-security.sh menu`。菜单可以安装、查看状态、维护名单、管理 SSH、查看报告、配置告警、回滚、迁移和卸载。后台任务继续使用非交互命令，脚本不开放 Web 管理端口。

**远程安装推荐使用 120 秒确认模式。** 普通安装命令仍然立即生效。先核对可信来源并准备云控制台，保留原 SSH 连接。在解压目录中执行下面的命令。新装需要 systemd。

```bash
sha256sum -c SHA256SUMS && bash ./vps-security.sh install --safe
```

看到 `Safe mode` 后，用另一个独立 SSH 连接登录，进入同一目录，在 120 秒内执行 `bash ./vps-security.sh confirm`。使用连接复用的客户端可用 `ssh -o ControlMaster=no -o ControlPath=none` 加上原连接参数重新连接。检查从公网到管理端口和业务端口的可达性。原会话直接确认会被拒绝。从本地控制台发起时允许在控制台确认。

- 无法重新登录时等待超时回滚，或从原会话执行 `bash ./vps-security.sh cancel`。等待期间避免其他变更。重启时优先回退未确认的配置。定时任务调度、进程锁和系统故障可能影响实际恢复时间，始终保留云控制台入口。
- `install`、`apply`、`policy`、`ban` 和 `unban` 支持 `--safe`。首次使用先执行 `install --safe`。升级回滚会还原之前的程序副本、受管服务和防火墙状态，不卸载系统依赖。
- `profile`、`import`、`revert` 默认预览。加 `--confirm` 暂时应用防火墙变更，仍需另开连接执行 `confirm`。示例 `bash ./vps-security.sh policy --add-block 192.0.2.20 --safe`。
- 只回退本脚本的变更。发现外部同名表时会停止，请从控制台核对所有权。`rollback` 单独用于内核参数快照。

### 防护等级

先安装，再选择等级。主机模式 `vps` 或 `docker`、手动名单及其他 ASN 保留。三个预设都开启执行模式、AS31898、Spamhaus DROP 和有条件的缺表恢复。升级不会自动切换预设。

| 预设 | 预览命令 | 应用内容 |
| --- | --- | --- |
| 轻量 | `bash ./vps-security.sh profile light` | 关闭 SSH 连接限速和 DShield |
| 标准 | `bash ./vps-security.sh profile standard` | 开启当前本机 SSH 端口的连接限速，关闭 DShield |
| 严格 | `bash ./vps-security.sh profile strict` | 开启 SSH 限速和 DShield，重连确认时启用独立 Fail2ban 并执行内核基线加固 |

标准模式可执行 `bash ./vps-security.sh profile standard --confirm`。严格模式先阅读下方条款和[自动封禁](#自动封禁)的依赖要求，确认适用后执行 `bash ./vps-security.sh profile strict --accept-dshield --confirm`。确认连接应使用受信任的相同管理地址和 SSH 服务端口。留存输出中的内核快照编号。

严格模式和单独的 `install --dshield` 使用 [DShield 推荐名单](https://feeds.dshield.org/block.txt)，包含 20 个 IPv4 /24 网段，来源标注 [CC BY-NC-SA 2.5](https://creativecommons.org/licenses/by-nc-sa/2.5/)。商业用途请先核对许可，可采用标准模式并单独选择 SSH 防护和加固。共享网段可能有正常用户。使用 `bash ./vps-security.sh install --no-dshield` 可关闭这一来源。

切回轻量或标准模式不会自动解除此前已启用的 SSH 自动封禁或撤销已应用的内核加固。需要关闭时用 `autoban disable` 和 `rollback` 分别操作。预设也不会改写系统原有的 Fail2ban 服务或 SSH 配置。

### 诊断、自愈和名单更新

| 操作 | 命令 |
| --- | --- |
| 核对缓存、内核规则、受管服务、来源时间 | `bash ./vps-security.sh health` |
| 尝试恢复损坏的缓存或缺失的表 | `bash ./vps-security.sh health --repair` |
| 允许监控自动重建缺失的表 | `bash ./vps-security.sh install --heal` |
| 关闭自动重建 | `bash ./vps-security.sh install --no-heal` |

`health` 有异常时返回非零状态。校验包含缓存摘要、所有权标记、实际规则、静态集合和活动临时封禁。正常变化的包计数及限速桶不计入静态摘要。自动重建默认关闭，启用后监控最多每小时尝试一次。遇到启用中的 UFW、firewalld、规则冲突、缓存损坏或同名表时只报告问题。核对现场后可使用 `health --repair` 从已验证的本地副本恢复缓存。若现有受管表被修改，先检查 `sudo nft list table inet vps_security`，确认可以覆盖后再使用 `restore`。本机校验用于发现损坏，不能抵御获得 root 权限后的篡改。

脚本分别记录每个 ASN、DROPv4、DROPv6 和 DShield 的发布时间和下载时间。首次安装必须有完整有效数据。刷新时如果某一来源异常，沿用它上次验证过的版本，并更新其他可用来源。所有来源都不可用时保留现有规则。请检查 `health` 输出中的 `stale or cached`，缓存可能已经过期。

- 拒绝发布时间在未来超过一小时、RIPEstat 或 DShield 早于 3 天、DROP 早于 7 天的新数据。每个 DROP 地址族的自动下载请求至少间隔一小时。预览不会写入持久缓存，请避免频繁预览。
- 相对上次数据，单个地址族的前缀数或覆盖地址数低于一半或超过两倍时暂停该来源替换。人工核对后可用 `bash ./vps-security.sh refresh --accept-change` 仅放宽该次幅度检查，时间和格式检查仍然有效。

### 配置迁移与历史版本

在源主机导出后，通过可信通道把 JSON 复制到目标主机。导出前请设置文件权限，文件包含手动名单和端口等运维信息。

```bash
umask 077
bash ./vps-security.sh export > policy.json
```

目标主机先安装同版脚本，在 SSH 连接中预览，再暂时应用并另开连接确认。

```bash
bash ./vps-security.sh import < policy.json
bash ./vps-security.sh import --confirm < policy.json
```

包含 DShield 的备份需在应用时增加 `--accept-dshield`。迁移白名单、黑名单、ASN、DNAT、限速开关和来源选项。目标主机会重新识别当前 SSH 管理来源和端口，保留目标机临时封禁。不会导出 Telegram 凭据、自动信任地址、Fail2ban 数据库、临时名单、原始规则、内核快照或日志。

本机保留最近 5 份先前校验通过的策略快照。`bash ./vps-security.sh history` 列出编号，`bash ./vps-security.sh revert REVISION_ID` 预览，`bash ./vps-security.sh revert REVISION_ID --confirm` 离线恢复。将 `REVISION_ID` 替换为完整编号。恢复后另开连接执行 `confirm`。旧快照中的名单可能较旧，请检查 `health` 并按需刷新。软件版本回退应在 `install --safe` 的确认期限内操作。

### 增强巡检

`bash ./vps-security.sh inspect` 在本机检查 SSH 配置和密钥权限、UID 0 账号、最近成功 SSH 登录、磁盘与 journal 占用、监听端口、Docker TCP 管理端口、其他防火墙服务、软件更新及安全更新线索。APT 根据模拟升级结果的来源标签估算，zypper 使用本机安全补丁分类。缓存过旧时数据可能不完整，`None` 表示无法判断。

确认当前主机状态可信后执行 `bash ./vps-security.sh inspect --record`。后续巡检和监控会比较非回环监听端口、账号配置、sudo、SSH、Docker 和受管内核配置的摘要。文件范围限定为指定路径中不超过 1 MiB 的 root 所有普通文件。再次记录会替换原基线。基线中不保存私钥内容或登录日志，巡检命令的本地输出可能含地址、用户名等敏感信息。

### 临时封禁

将示例中的地址替换成要处理的单个 IPv4 或 IPv6。默认执行模式下，临时规则覆盖宿主机和已配置的 DNAT 端口。观察模式下仅计数。脚本拒绝临时封禁当前 SSH 来源、保存的 SSH 管理来源和手动白名单内的地址。

| 操作 | 命令 |
| --- | --- |
| 预演封禁一小时 | `bash ./vps-security.sh ban 192.0.2.42 --for 1h --dry-run` |
| 封禁一小时 | `bash ./vps-security.sh ban 192.0.2.42 --for 1h` |
| 封禁 IPv6 地址一天 | `bash ./vps-security.sh ban 2001:db8::42 --for 24h` |
| 按到期时间查看临时名单 | `bash ./vps-security.sh bans` |
| 提前解除临时封禁 | `bash ./vps-security.sh unban 192.0.2.42` |

`--for` 支持整数加 `s`、`m`、`h` 或 `d`，范围 1 秒至 30 天。重复封禁同一地址会从本次命令开始重新计时。内核自动移除到期条目。脚本保存 UTC 到期时间，重启或刷新时仅恢复剩余时长，请保持系统时间准确。`unban` 不会解除其他规则或 Fail2ban 的拦截。

### 自动封禁

可选功能，需要 systemd、OpenSSH、Fail2ban 的 `sshd` 过滤器和 nftables 动作，以及对应 Python 的 systemd 日志绑定。先查看 `sudo fail2ban-client status`。如果系统已有 `sshd` 保护，建议继续使用现有配置，避免同一个端口被两套规则重复处理。

缺少依赖时，可使用发行版软件包。Debian、Ubuntu 通常为 `sudo apt-get install fail2ban python3-systemd`。openSUSE Leap 16.0 可用 `sudo zypper install fail2ban python313-systemd`，其他版本请先用 `zypper search systemd` 核对对应 Python 版本。安装软件包可能启动发行版自带服务，请先保留原 SSH 会话和云控制台入口。

| 操作 | 命令 |
| --- | --- |
| 启用，默认识别当前 SSH 端口或唯一的 sshd 端口 | `bash ./vps-security.sh autoban enable` |
| 手动指定本机已配置的 SSH 端口 | `bash ./vps-security.sh autoban enable --port 2222` |
| 查看失败和自动封禁统计 | `bash ./vps-security.sh autoban status` |
| 关闭并移除独立防护服务 | `bash ./vps-security.sh autoban disable` |

同一来源在 10 分钟内触发 5 次 [Fail2ban](https://manpages.debian.org/bookworm/fail2ban/jail.conf.5.en.html) SSH 失败匹配后，只封禁其访问所选 SSH 端口的流量，首次持续 1 小时。单独的 `vps-security-autoban.service` 使用 `vps-sshd` 规则、独立套接字和 `inet vps_security_ssh` 表，不改系统的 Fail2ban 配置。

- 使用 [Fail2ban 的递增封禁](https://github.com/fail2ban/fail2ban/blob/master/config/jail.conf) 和独立持久数据库，按有效历史依次封禁 1 小时、6 小时、24 小时、7 天、30 天，最长 30 天。数据库清理周期配置为 31 天。重启后恢复仍有效的自动封禁。手动解封可能一并清除该 IP 的历史。关闭独立服务保留数据库，卸载时清除。使用过早期无数据库开发版的主机，请先关闭独立服务，升级后再重新启用。
- 自动防护忽略回环、保存的管理来源、手动白名单和主动添加的临时信任。切换管理 IP 后从新 SSH 会话运行 `bash ./vps-security.sh trust rotate`，更新管理来源与端口并同步防护例外。手动白名单独立保留，旧地址若仍在该列表中，请按需移除。
- `bash ./vps-security.sh trust list` 显示信任范围。`bash ./vps-security.sh trust add 192.0.2.8 --for 1h` 只添加自动封禁例外，不绕过基础名单。`bash ./vps-security.sh trust revoke 192.0.2.8` 可提前撤销。到期后由下一次监控同步，通常有最多约 5 分钟延迟，需保持监控服务运行。同步会重启独立服务。
- `bash ./vps-security.sh autoban history` 查看本机最近 100 条记录，`bash ./vps-security.sh autoban unban 192.0.2.8` 手动解除自动封禁。
- 启用期间不能切换到观察模式。先执行 `autoban disable`。外部 Fail2ban、云防火墙和其他规则仍独立生效。
- `check` 只解释本脚本的缓存名单和限速策略。遇到 SSH 访问问题时也应核对 `autoban status` 及系统原有的封禁服务。

### 安全评分与日报

```bash
bash ./vps-security.sh score
bash ./vps-security.sh report
```

`score` 可在安装防火墙之前使用。它检查 9 项内核参数、SSH 密码及交互认证、root 登录、规则表与执行模式、非回环监听和本地软件包更新状态。各项等权，得分按通过项占可用项的百分比计算，`UNKNOWN` 不计入分母。请同时查看覆盖项数和 `REVIEW` 项目。

监听检查列出非回环 TCP/UDP 端口，提示复核 TCP 23、2375、3306、5432、6379 和 27017。监听不代表公网可达。软件包检查只使用本机元数据，不会联网更新索引或安装补丁。分数仅用于对照本机配置。

| 需求 | 命令 |
| --- | --- |
| 查看评分明细的 JSON | `bash ./vps-security.sh score --json` |
| 查看今天的统计 | `bash ./vps-security.sh report --json` |
| 查看已归档的 UTC 日期，请替换日期 | `bash ./vps-security.sh report --date 2026-12-01` |
| 手动采样并处理已启用的告警 | `bash ./vps-security.sh monitor` |

`vps-security-monitor.timer` 每 5 分钟采样一次。在 UTC 换日后的首次采样时归档前一天的报告，保留最近 30 份。安装当天从启用时开始统计。手动 `apply` 不创建定时器，需自行定期执行 `monitor` 才能自动归档。

报告区分本脚本的丢包和观察命中，列出 SSH 成功、失败日志数、生成报告时的临时名单数量与评分。计数不包括外部规则或独立 Fail2ban 的丢包。按采样时间归日，跨日、宕机和规则被外部清空都可能带来偏差。SSH 统计依赖本地 journal，读取最多最近 10,001 行，`limited` 为真时仅代表抽样范围。日志中的失败行数与 Fail2ban 匹配次数可能不同。

### Telegram 通知

仅在安装本脚本的 systemd 定时器后可开启。准备一个机器人的令牌和目标会话数字 ID。请在可信的交互式终端运行配置命令，按提示输入会话 ID 和隐藏的令牌。不要把令牌写入命令行、代码库或聊天记录。

| 操作 | 命令 |
| --- | --- |
| 配置并开启后续推送 | `bash ./vps-security.sh telegram enable` |
| 检查是否已配置，不显示令牌 | `bash ./vps-security.sh telegram status` |
| 向配置的会话实际发送一条测试消息 | `bash ./vps-security.sh telegram test` |
| 停止推送并删除本地凭据 | `bash ./vps-security.sh telegram disable` |

启用后，脚本通过 [Telegram Bot API](https://core.telegram.org/bots/api#sendmessage) 发送每日汇总和异常告警。触发条件包括采样窗口内至少 10 条 SSH 失败日志、规则或缓存异常、主机基线变化、自动防护停止或名单刷新失败。默认查看最近 5 分钟，定时任务延迟时从上次成功读取时间补查，最多追溯 24 小时。同类告警成功发送后冷却 1 小时。正文只包含事件类别、日期、统计数字或评分，不附带原始日志、用户名或来源 IP。

发送失败的摘要会进入本机队列。定时器按 5 分钟至 1 小时的递增间隔重试，遇到接口限流时尊重建议等待时间。待发送摘要最多保留 48 小时，关闭或重新配置会清空队列。网络超时可能导致重复通知。

凭据保存在 `/var/lib/vps-security/telegram.json`，权限为 `0600`。不要分享或公开该目录的备份。通知失败时检查 `sudo journalctl -u vps-security-monitor.service -n 30 --no-pager`。`remove` 会清除本脚本的自动防护、监控、通知凭据和报告，保留内核加固设置和对应快照。

### 查询某个来源会不会被拦截

`check` 不下载名单，也不会尝试连接目标。把示例 IP 换成实际来源，`--port` 填服务器接收请求的 TCP 端口。检查 Docker 映射时加 `--dnat`，使用映射前的端口。

```bash
bash ./vps-security.sh check 192.0.2.10 --port 22
bash ./vps-security.sh check 2001:db8::10 --port 443 --dnat
```

输出会列出命中的 ASN、DROP 或手动网段及判定。`EXEMPT` 表示命中了例外，`OUT OF SCOPE` 表示端口不在转发过滤范围内，`RATE LIMITED` 表示取决于近期连接频率。`NO MATCH` 仅表示这套名单没命中。结果根据本地缓存模拟新的 TCP 入站请求，实际访问还取决于当前加载的规则、云防火墙和其他服务。

### 先观察再拦截

**观察模式会暂停本脚本的全部丢包动作，包含手动黑名单和 SSH 限速。** 适合在新主机上评估误封风险。首次安装可用 `bash ./vps-security.sh install --observe`，已安装的主机可离线切换。

```bash
bash ./vps-security.sh policy --observe
bash ./vps-security.sh status
```

观察期间可让正常客户端访问服务，再次查看 `status` 中的 `counter packets`。计数器统计匹配的数据包，同一来源可能多次命中。规则重载后计数清零。模式会在重启、刷新和重装后保留，不会自动恢复拦截。

检查好 SSH、业务来源和白名单后，执行下方命令恢复拦截。若识别到当前 SSH 来源会被封锁，脚本会拒绝切换。请先核对登录来源或从当前 SSH 会话重新安装以更新端口例外。

```bash
bash ./vps-security.sh policy --enforce
```

### 离线增删单个地址

`policy` 使用上次成功更新的名单，不访问数据源，也不改变名单更新时间。支持单个 IPv4、IPv6 和 CIDR。先用 `--dry-run` 检查变更，去掉该选项才会立即生效。

```bash
bash ./vps-security.sh policy --add-allow 192.0.2.10 --add-block 2001:db8:42::/48 --dry-run
```

| 需要的调整 | 示例命令 |
| --- | --- |
| 新增可信来源，保留其他白名单条目 | `bash ./vps-security.sh policy --add-allow 192.0.2.10` |
| 移除这条白名单 | `bash ./vps-security.sh policy --del-allow 192.0.2.10` |
| 新增手动拦截网段 | `bash ./vps-security.sh policy --add-block 2001:db8:42::/48` |
| 移除这条手动拦截 | `bash ./vps-security.sh policy --del-block 2001:db8:42::/48` |

删除时必须写出原条目的完整地址或网段。白名单和自动 SSH 例外优先于黑名单。删除手动拦截后，如果同一地址仍命中其他黑名单，可以再用 `check` 核对。手动增删会保存到本机，后续刷新继续有效。

## 名单与更新

[RIPEstat](https://data.stat.ripe.net/docs/data-api/api-endpoints/ris-prefixes) 提供 AS31898 的 BGP 前缀。[Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) 提供高风险 [IPv4](https://www.spamhaus.org/drop/drop_v4.json) 和 [IPv6](https://www.spamhaus.org/drop/drop_v6.json) 网段，涵盖被劫持或用于恶意活动的地址段。使用前请阅读 [DROP 使用条款](https://www.spamhaus.org/blocklists/drop-fair-use-policy/)。

脚本校验并合并前缀后，在独立的 `inet vps_security` 表中应用规则。它保留已有连接、出站回包和本地 IPv6 邻居发现，不清空其他防火墙规则。若网站经 CDN 或外部代理访问，宿主机可能只看到代理地址，请在代理侧按真实访客地址过滤。流量抵达主机前已占用的带宽仍需上游防护。

systemd 每日更新名单，开机时先从本地缓存恢复。安装或刷新时会复用一小时内已保存的 DROP 数据。定时器只更新名单，升级程序时请使用新版本的已校验脚本重新执行 `install`。

| 需求 | 命令 |
| --- | --- |
| 立即刷新名单 | `bash ./vps-security.sh refresh` |
| 关闭 DROP，保留 ASN 规则 | `bash ./vps-security.sh install --no-spamhaus-drop` |
| 重新开启 DROP | `bash ./vps-security.sh install --spamhaus-drop` |
| 清除额外 ASN，保留 AS31898 和当前 DROP 开关 | `bash ./vps-security.sh install --asn 31898` |
| 切换至 Docker 模式 | `bash ./vps-security.sh install --mode docker` |
| 切换至普通模式并取消转发过滤 | `bash ./vps-security.sh install --mode vps --host-only` |

无参数执行会安装并沿用已保存选项，首次默认 `vps`。切换模式会重置默认转发端口。同一模式重装保留原有选项。**列表参数会整组替换**，传入 `--allow`、`--asn` 或 `--dnat-port` 时应重复指定该组要保留的所有值。`--asn` 可添加其他 ASN，始终包含 AS31898。

## 白名单与端口

自动 SSH 例外只覆盖最近一次安装或应用时识别到的来源和 SSH 端口。固定管理地址可加入手动白名单。请把下面的示例地址替换为自己的可信地址，再运行。

```bash
bash ./vps-security.sh install --allow 192.0.2.10 --allow 2001:db8:20::/64
```

手动白名单会跳过本脚本对全部受管端口的封锁和 SSH 限速。其他防火墙仍然生效。运行 `bash ./vps-security.sh install --clear-allow` 可清空手动白名单，保留自动 SSH 例外。

两种模式均可自定义 DNAT 转发范围。使用映射前的**宿主机 TCP 端口**。例如同时保护 80、443 和 8443。

```bash
bash ./vps-security.sh install --mode docker --dnat-port 80 --dnat-port 443 --dnat-port 8443
```

可选 SSH 限速按来源 IPv4 或 IPv6 地址统计新 TCP SYN 包，速率每分钟 12 个，突发量 10 个。多人共用 NAT 和批量运维时请谨慎启用。把 22 换成实际监听端口。

| 操作 | 命令 |
| --- | --- |
| 开启限速 | `bash ./vps-security.sh install --ssh-limit 22` |
| 关闭限速 | `bash ./vps-security.sh install --no-ssh-limit` |

## 主机加固

可以只使用巡检和加固，无需安装防火墙。需要 Python 3 和管理权限。加固不会调整 SSH 端口、认证方式、登录账号、Docker 配置或 IP 转发。

```bash
bash ./vps-security.sh audit
bash ./vps-security.sh harden
```

`harden` 和 `rollback` 默认只预演，`--dry-run` 可强制预演。脚本跳过缺失的参数，保留更高的现有值。需要内核日志或地址信息的监控、调试工具可能受影响。

| 范围 | 最低目标值 |
| --- | --- |
| [文件系统](https://docs.kernel.org/admin-guide/sysctl/fs.html) | `fs.protected_hardlinks`、`fs.protected_symlinks`、`fs.protected_fifos`、`fs.protected_regular` 均为 1 |
| [内核](https://docs.kernel.org/admin-guide/sysctl/kernel.html) | `kernel.dmesg_restrict=1`、`kernel.kptr_restrict=2`、`kernel.randomize_va_space=2` |
| [网络](https://docs.kernel.org/networking/ip-sysctl.html) | `net.ipv4.tcp_syncookies=1`、`net.ipv4.icmp_echo_ignore_broadcasts=1` |

确认预演结果后再应用。若有改动，请保存输出中的 `Rollback snapshot` 编号。脚本会先保存快照，再写入并核对参数，持久化到 `/etc/sysctl.d/99-vps-security.conf`。

```bash
bash ./vps-security.sh harden --confirm VPS-HOST-HARDEN
```

需要回滚时，用包含 `vps-` 前缀的完整编号替换 `SNAPSHOT_ID`，先预演。

```bash
bash ./vps-security.sh rollback SNAPSHOT_ID
```

确认后执行回滚。如果配置或参数与快照记录冲突，脚本会停止，避免覆盖其他改动。

```bash
bash ./vps-security.sh rollback SNAPSHOT_ID --confirm VPS-HOST-ROLLBACK
```

## 排查与卸载

| 情况 | 建议 |
| --- | --- |
| 下载或校验失败 | 首次安装不加载部分名单，刷新遇到异常来源时尽可能保留该来源的已验证版本。检查网络、系统时间、CA 证书和软件源 |
| 有缓存但规则表丢失 | `bash ./vps-security.sh restore` 从上次成功的缓存离线恢复 |
| 自动更新异常 | `sudo journalctl -u vps-security-refresh.service -n 30 --no-pager` 查看日志 |
| 无法使用 nftables | 确认服务商允许管理防火墙，检查内核和 `CAP_NET_ADMIN` 权限 |
| 误拦截需要紧急撤销 | 在保留的 SSH 会话或云控制台执行下方卸载命令 |

```bash
bash ./vps-security.sh remove
```

`remove` 移除本程序的规则表、缓存和 systemd 单元，保留主机加固设置、快照、依赖包和下载的脚本文件。快照保存在 `/var/lib/vps-security/`。如需撤销主机加固，请使用 `rollback`。

## 测试

离线测试可在源码目录执行 `python3 -I tests/test_security.py`。真实 nftables 测试需要专用的隔离容器，日常使用不要在生产机上直接运行容器测试脚本。外部接口使用模拟数据。

GitHub Actions 在 Debian、Ubuntu 和 openSUSE Leap 的隔离容器内使用模拟数据测试双栈名单处理、白名单、真实 nftables 规则加载、更新失败保护、离线恢复和卸载。加固测试写入临时目录。容器共享宿主机内核。具体版本和测试结果见 [CI 记录](https://github.com/baispig/vps-security/actions/workflows/ci.yml)。
