# VPS Security

[![CI](https://github.com/baispig/vps-security/actions/workflows/ci.yml/badge.svg)](https://github.com/baispig/vps-security/actions/workflows/ci.yml) · [下载 v1.0.0](https://github.com/baispig/vps-security/releases/tag/v1.0.0) · [校验文件](./SHA256SUMS)

一个可独立运行的 Linux VPS 安全脚本，提供 IPv4 / IPv6 入站过滤、可选 SSH 限速、主机巡检及可回滚的内核加固。支持 Debian、Ubuntu 和 openSUSE Leap。

**默认过滤 Oracle AS31898 和 Spamhaus DROP 中的来源。** 整个 AS31898 内的正常用户也会受到影响。如果管理入口、监控或业务依赖这些地址，请先阅读[白名单与端口](#白名单与端口)。

[一键安装](#一键安装) · [检查状态](#检查状态) · [名单与更新](#名单与更新) · [主机加固](#主机加固) · [排查与卸载](#排查与卸载)

## 一键安装

在服务器的 SSH 会话中，进入自己有写权限的空目录，按场景**选一条**运行。命令会将固定版本保存在当前目录，校验 SHA-256 成功后再安装。已有同名文件时请先换目录。

**普通 VPS** 默认保护宿主机的入站流量。

```bash
curl -fsSL --proto '=https' --proto-redir '=https' https://github.com/baispig/vps-security/releases/download/v1.0.0/vps-security.sh -o vps-security.sh && echo '9e904bdad21c4385a3933725733bed55915824a1068f6d42b3b142309eef5e80  vps-security.sh' | sha256sum -c - && bash ./vps-security.sh --mode vps
```

**Docker 主机** 额外过滤经 DNAT 转发的 TCP 80、443，同端口的其他转发服务也在范围内。

```bash
curl -fsSL --proto '=https' --proto-redir '=https' https://github.com/baispig/vps-security/releases/download/v1.0.0/vps-security.sh -o vps-security.sh && echo '9e904bdad21c4385a3933725733bed55915824a1068f6d42b3b142309eef5e80  vps-security.sh' | sha256sum -c - && bash ./vps-security.sh --mode docker
```

> **保留原 SSH 会话，另开一个会话验证可以重新登录。** 安装时会给识别到的当前 SSH 来源 IP 和本机实际 SSH 端口添加例外。检查输出中的 `SSH exemption`。来源会变化或经跳板登录时，预先准备云控制台和必要的白名单。

安装启用防火墙、开机恢复和每日刷新。SSH 限速和主机加固需另行开启。日后可在此目录使用 `bash ./vps-security.sh --help` 查看命令。

### 环境要求

- 下载命令需要 Bash、curl、CA 证书和 `sha256sum`。也可手动下载 [脚本](https://github.com/baispig/vps-security/releases/download/v1.0.0/vps-security.sh) 和 [SHA256SUMS](https://github.com/baispig/vps-security/releases/download/v1.0.0/SHA256SUMS)，在同一目录运行 `sha256sum -c SHA256SUMS`，核对文件后再使用。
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
| 下载或校验失败 | 首次安装不加载部分名单，更新失败时保留原有规则。检查网络、系统时间、CA 证书和软件源 |
| 有缓存但规则表丢失 | `bash ./vps-security.sh restore` 从上次成功的缓存离线恢复 |
| 自动更新异常 | `sudo journalctl -u vps-security-refresh.service -n 30 --no-pager` 查看日志 |
| 无法使用 nftables | 确认服务商允许管理防火墙，检查内核和 `CAP_NET_ADMIN` 权限 |
| 误拦截需要紧急撤销 | 在保留的 SSH 会话或云控制台执行下方卸载命令 |

```bash
bash ./vps-security.sh remove
```

`remove` 移除本程序的规则表、缓存和 systemd 单元，保留主机加固设置、快照、依赖包和下载的脚本文件。快照保存在 `/var/lib/vps-security/`。如需撤销主机加固，请使用 `rollback`。

## 测试

GitHub Actions 在 Debian、Ubuntu 和 openSUSE Leap 的隔离容器内使用模拟数据测试双栈名单处理、白名单、真实 nftables 规则加载、更新失败保护、离线恢复和卸载。加固测试写入临时目录。容器共享宿主机内核。具体版本和测试结果见 [CI 记录](https://github.com/baispig/vps-security/actions/workflows/ci.yml)。
