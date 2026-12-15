# 入口和策略

[首页](../README.md) · [日常操作](operations.md) · [命令与诊断](reference.md)

## 先核对保护范围

默认安装的 `ssh` 模式只处理本机受管 SSH TCP 端口。其他网站、面板和容器端口显示未覆盖。全局黑白名单中的“全局”也只限受管入口。

| 模式 | 处理的入口 |
| --- | --- |
| `ssh` | 仅指定的本机 SSH TCP 端口 |
| `host` | 本机入站，包括本机终止的反向代理 |
| `docker`、`podman` | 本机入站，另加选中的 DNAT 外部端口 |

用 `sudo vps-security scope host` 预览扩大范围。先检查管理地址、所有在线来源和现有业务，再按提示提交。切换范围会保留原有来源的动作。切回 `scope ssh` 前请移除非 SSH 的独立入口设置。共享同一地址、协议和端口的多个域名不能在这里分别放行。仅维护独立的 `inet vps_guard6` 表仍可能影响其他业务，变更前后应从外部验证实际可达性。

## 按服务调整来源

以下示例适用于已覆盖本机网站的主机。

```bash
sudo vps-security service
sudo vps-security service host/tcp/443 --skip AS31898
sudo vps-security service host/tcp/443 --skip AS31898 --commit
sudo vps-security check 192.0.2.9 --compare
```

第二行预览，第三行才应用。需要保证提交与预览完全一致时，加 `--digest` 和预览中的 `policy_digest`，或从菜单确认。远程变更若提示待确认，先在新的 SSH 连接完成确认再做下一次修改。

| 入口 | 覆盖范围 |
| --- | --- |
| `host/tcp/443` | 本机 TCP 443，包括在这个端口终止的反向代理 |
| `host/udp/443` | 本机 UDP 443，独立于 TCP |
| `dnat/tcp/443` | 经过内核 DNAT 的转发连接，匹配转换前的外部 TCP 443，内部可为 8443 |
| `dnat/udp/53` | 独立选择的 UDP 转发入口 |

`host` 模式下，未分配独立规则的流量沿用默认策略。要增加转发，先预览 `scope docker --ports 80,443` 或 `scope podman --ports 80,443`，确认后加 `--commit`。`--ports` 是默认 TCP 范围，独立的 DNAT 入口也会纳入防护。删除独立规则用 `service 入口 --remove`。若仍在默认范围，删除后恢复继承。切回 `scope host` 前须移除独立 DNAT 入口。

`--skip AS31898,DROP4` 替换入口跳过的来源，`--skip none` 恢复全部。`--observe on` 使该入口只记录，`--observe off` 恢复跟随全局。全局观察不能被入口覆盖。每个入口只能有一条定义，最多 32 个。无法按同一协议和端口上的域名、容器或进程区分。

## 判断顺序

1. 保留回环、已建立和相关连接、回包及必要的 IPv6 邻居发现。本机管理地址例外只适用于指定的 SSH TCP 端口。
2. 设置了 SSH 来源限制时，非管理地址必须先符合该地址族的许可范围。然后全局白名单和当前入口白名单优先于手动封禁、在线来源及 SSH 守卫。
3. 依次检查全局黑名单、手动临时封禁、当前入口黑名单、该入口未跳过的在线来源。每个匹配来源各计一次命中，丢包只计一次。仅观察的来源不作拦截决定，其余检查继续。
4. 本机 SSH 继续检查自动封禁与限速。临时信任只跳过自动封禁。每个来源的 SSH 新连接限速为每分钟 12 次，突发额度为 10 个包。限速取决于实时新连接速率，离线查询只显示是否适用。

观察模式记录本应拦截的包。`check` 解释本机可见来源的新连接。`verification_scope=address` 表示按地址核验，`full` 表示待确认期间核验完整候选，`verified` 指本次是否通过对应范围的核验。全面检查请运行 `sudo vps-security health`。CDN、rootless、用户态转发或代理可能隐藏真实来源。不能由“未命中”推导端到端可达。

## 导出、编辑、预览、提交

```bash
umask 077
sudo vps-security export > policy.toml
# 编辑后运行
sudo vps-security --json plan policy.toml
# 将下一行的摘要替换为上一步返回的 policy_digest
sudo vps-security apply policy.toml --commit --digest 预览摘要
```

始终从本机导出开始。保留 `schema = 6` 和 `base_generation`。管理地址不写入文件，无法通过导入指定。预览可能下载、校验并缓存名单，但不激活新规则。策略版本、候选或名单快照变化会让旧摘要失效。下例适用于 `mode = "host"` 或容器模式。将独立入口追加到文件末尾，若已有同名入口应原地修改。

```toml
[[services]]
entry = "host/tcp/443"
skip = ["AS31898"]
observe = false
allow = []
block = []

[[services]]
entry = "host/udp/443"
observe = true
```

初装和 `template` 使用 `custom`，开启 SSH 限速与自动封禁，默认关闭自愈。推荐方案在 `[defense]` 中明确给出快速和低频封禁以及第 5 次处罚起永久封禁单 IP。不含该表的导入文件不会隐式套用新方案。

`light` 关闭 SSH 限速、自动封禁和自愈。`standard` 开启限速与自愈。`strict` 再启用 SSH 自动封禁。`custom` 必须写明 `rate`、`guard`、`heal` 三个布尔值。预设不接受这些字段。全局观察 `observe` 和内核加固 `harden` 始终独立。单份 TOML 不超过 64 MiB。手工全局黑白名单合计上限 100 万条，入口合计 4096 条，不接受 /0 或主机位非零的网段。

## 来源、缓存和变化审批

- SSH 模式新装默认加载 [RIPEstat](https://stat.ripe.net/) 的 AS31898 公告前缀并仅观察。来源归属不能证明地址有恶意。要改为拦截，先运行 `sudo vps-security sources AS31898 block` 预览。直接编辑 TOML 移除来源时，同时清理 `watch_sources` 和入口中对应的 `skip`。
- [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) 分为 `DROP4` 和 `DROP6`。请先了解[使用条件](https://www.spamhaus.org/blocklists/drop-fair-use-policy/)。同一地址族抓取至少间隔一小时。
- [DShield](https://feeds.dshield.org/block.txt) 默认关闭。请先核对 [CC BY-NC-SA 2.5 使用条件](https://creativecommons.org/licenses/by-nc-sa/2.5/)。仅在适用并接受条款时使用菜单 `22` 选择 `DShield`。命令行可执行 `sudo vps-security sources DShield observe --accept-dshield` 预览。首次启用时预览和提交都需带 `--accept-dshield`，包括通过 TOML 设置 `dshield = true` 的操作。

每日刷新，最多两路并行，来源分别记录失败原因和重试时间。单源最多 20 万条，合计 30 万条。缓存采集时间不超过 48 小时，DROP 发布时间上限 7 天，其他来源 3 天。部分失败时只复用仍合格的缓存，全部失败或缺少必要数据时保留原规则。健康检查会报告异常。

内容和策略均未改变的计划刷新可以仅更新元数据，`metadata_only=true` 表示这次未重写防火墙。刷新时间和当前加载的名单内容应分开核对。

覆盖范围异常时先用 `sudo vps-security candidate AS31898` 等检查提示的来源。确认合理后才执行 `sudo vps-security refresh --approve 审批摘要`。审批只适用于当次候选，不能代替策略预览摘要。
