# 防护范围、名单与主机加固

[返回首页](../README.md) · [操作指南](operations.md)

## 策略与作用范围

| 模式 | 处理范围 |
| --- | --- |
| `host` | 本机入站。配置中的 `ports` 应为空 |
| `docker`、`podman` | 增加转发链，只处理指定原始目的端口的 TCP DNAT 流量。初始化默认 80、443 |
| `auto` | 初始化或调整范围时根据本地套接字选择模式。请复核实际网络路径 |

程序只管理 `inet vps_guard3`，不会清空整机规则、开放端口或修改 SSH 登录设置。保留已建立和相关连接、回包、回环及必要的 IPv6 邻居发现。白名单优先于拦截，管理地址例外仅对本机 SSH 端口生效。反代、CDN、用户态转发和 rootless 容器可能只暴露代理地址，请核对实际入口。主机规则无法解决上游带宽拥塞。

| 预设 | SSH 限速 | SSH 自动封禁 | 内核加固 | 表丢失自愈 |
| --- | --- | --- | --- | --- |
| `light` 默认 | 关 | 关 | 关 | 关 |
| `standard` | 开 | 关 | 关 | 开 |
| `strict` | 开 | 开 | 开 | 开 |

三种预设均进入拦截模式。观察模式、单独加固等调整使用 `custom`。观察模式与加固互斥。限速按来源限制新 SSH SYN，每分钟 12 个，允许突发 10 个。多人共用 NAT 时应谨慎。

| 操作 | 先预览 | 核对后应用 |
| --- | --- | --- |
| 切到严格模式 | `sudo vps-security profile strict` | `sudo vps-security profile strict --commit` |
| 单独开启内核加固 | `sudo vps-security harden on` | `sudo vps-security harden on --commit` |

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

### SSH 临时封禁

`guard` 依据 journal 中 OpenSSH 认证日志，10 分钟内至少 5 条匹配的失败记录触发 SSH 专用封禁。根据最近 31 天处罚次数依次封禁 1 小时、6 小时、1 天、7 天和 30 天。`ipv6_prefix` 默认 128，可选 64 至 128，放宽网段可能连带其他用户。`unban IP --auto` 按实际有效前缀解除。`trust` 只豁免 SSH 自动封禁。候选策略待确认期间暂停处理新的 SSH 决策，之后继续读取日志。
