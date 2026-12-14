# VPS Security 5 防护配置与验收

[返回首页](../README.md) · [40 个菜单入口](operations.md) · [排查与恢复](troubleshooting.md)

从 `sudo vps-security menu` 开始。第一次操作先看 `01` 和 `03`。怀疑误封时在首页直接输入 IP。观察模式仍会计算命中，切换拦截之前先检查管理来源、入口和转发范围。

下文的策略修改示例均为预览。使用命令行时，在同一命令后附加 `--commit --digest 摘要` 提交。摘要取自本次预览，策略、名单或受检查的对象发生变化时重新预览。远程变更若显示确认码，应保留原窗口，另开独立 SSH 连接，在 120 秒内执行 `sudo vps-security confirm 确认码` 或在新连接打开菜单按 C。原窗口可用 X 或 `sudo vps-security cancel` 撤销待定变更。

## 先用菜单 10 检查当前设置

新装默认启用推荐方案。可用 **10 → 1** 恢复推荐设置。不想永久封禁可选 **10 → 2**，只暂停新增处罚可选 **10 → 3**。预览时核对端口和共享出口风险。**06** 查动态列表，**08** 可解除已有条目。

`sudo vps-security defense` 显示日志服务、规则和统计。首页的自动封禁数为当前仍有效的自动条目，永久数是其中的子集，均不含手工黑名单和信任条目。今日失败按 UTC 日期统计 SSH 认证失败事件，包含受信任来源。监听异常时用 `sudo systemctl status vps-security-journal.service` 排查。待确认期间暂缓处理新日志。

## 公钥登录防护

### 先确认看得到失败

`sudo vps-security defense` 同时显示自动封禁模式、日志监听状态和 `sshd -T` 读到的全局日志级别。这三项要分开看。监听进程运行时，OpenSSH 仍可能省略部分失败。例如 [OpenSSH 9.6 的认证日志处理](https://github.com/openssh/openssh-portable/blob/V_9_6_P1/auth.c#L252-L285) 在默认 `INFO` 下可能只留下断开记录。`Match`、服务启动参数、日志限流和转发方式都可能影响实际记录。

1. 用登记过的管理来源和公钥登录，保留原终端。打开 **12 登录加固**，核对全局设置和当前会话。已有 `VERBOSE` 时直接去 **15** 看记录。
2. 全局和本次会话均为 `INFO` 时，选择 **6 增强公钥日志**。只调整 [LogLevel](https://man.openbsd.org/sshd_config#LogLevel)。系统日志会增加，可能包含来源、账号和指纹。若有自定义日志策略，先由管理员核对。
3. 核对预览后提交。程序检查托管文件、`sshd -t`、全局及指定账号的有效配置，确认能够安全重载。打开新的 SSH 连接，用同一管理员账号和公钥登录，120 秒内确认。原窗口可撤销。超时会回滚。
4. 再看 **10** 和 **15**。可按 **12 → 7** 恢复系统日志设置，其他托管选项保持不变。已确认的片段在卸载后仍保留，需要恢复时先撤销。

命令行可分别使用下列查询和预览命令。只提交自己需要的那一项。

```bash
sudo vps-security ssh-access
sudo vps-security ssh-access verbose
sudo vps-security ssh-access log-default
sudo vps-security logins --limit 30
```

### 区分拒绝、失败与成功

| 记录 | 是否累计失败 |
| --- | --- |
| 明确的密码或交互式认证失败 | 每条去重后的失败各计一次 |
| 一次 SSH 连接先拒绝若干把公钥，再用正确密钥登录 | 公钥失败为 0，成功记 1 次 |
| 明确拒绝公钥，随后在同一连接认证前断开或耗尽认证次数 | 公钥失败计 1 次，和密码失败共用快速、低频阈值 |
| 只有断开、认证协商、等待签名或多因素认证完成了其中一步 | 不增加失败 |
| 只有公钥拒绝，缺失终止记录或缺少必要的进程信息 | 只统计被拒的公钥提议，未决记录到期后清理 |

按启动标识、进程、来源地址与客户端端口关联连接，最长等 10 分钟。其他认证结果也会清除该连接待判断的公钥拒绝。相同来源的并发连接独立计算。`invalid_user` 是已计入失败的无效账号子集。认证前断开数和公钥拒绝数可以重叠，不能与失败数相加。

**15** 按新到旧列出认证结果，成功时可显示本机账号及 SHA-256 指纹。明细与本地认证事件一起轮换，最多保留 31 天、5 万条事件。聚合 IPv6 策略显示相应网段。请保护本地日志和导出文件。

### 核对陌生的成功登录

- **13** 查看传统 `~/.ssh/authorized_keys`。在 **26** 审阅并记录基线后，**13** 和巡检结果会列出指纹的增加和移除。文件不可读时不推断密钥已删除。授权选项、权限或注释有变化，即使指纹相同也应核对。
- **05** 查看事件。保留期内首次见到某个账号使用一枚可解析的 SHA-256 指纹时，程序核对该账号的已审阅文件。无可比基线时发出 `new_key` 提醒，已核对文件未包含该指纹时发出 `key_mismatch` 高危告警。命中基线的指纹不产生这两类提醒。文件变化另由定时巡检报告。三者使用 **29 → 账号与权限** 的动作设置。
- 指纹比对适用于本机账号、常规授权文件和可解析的普通公钥。证书、外部密钥服务、其他摘要算法或自定义路径需要管理员单独核对。成功使用一枚已知密钥不能证明操作者的身份。若怀疑私钥泄露，先保留安全管理通道，核对来源，轮换或撤销相应授权。可通过 **14** 限制来源。
- 程序不会据此移除公钥或自动拉黑成功来源。事件通知仅携带类别与级别，不发送指纹或账号。系统原始日志仍按主机的日志策略管理。

## 1. 选择行为检测场景

`29` 可以逐项设为停用、仅记录、告警。只有快速失败和低频尝试能选择自动封禁。SSH 日志来自本机 journal，日志不可用或上游代理改写来源会影响结论。不要把未知 IP 或登录失败直接认定为攻击者。

| 场景 | 推荐方案触发条件 | 推荐动作 |
| --- | --- | --- |
| `fast` | 同一来源 10 分钟内失败 5 次 | 守卫启用后封禁，否则记录模拟结果 |
| `slow` | 同一来源 24 小时内失败 12 次 | 自动封禁 |
| `distributed` | 5 分钟内 10 个不同来源失败 | 告警，不连带封禁 |
| `after_failure` | 同来源 10 分钟内至少 2 次失败后成功 | 高危，核对是否本人 |
| `new_login` | 留存记录中首次出现的成功来源 | 提醒 |
| `identity` | 账号、权限或授权密钥变化 | 紧急，核对变更人 |
| `listener` | 监听地址、协议、端口发生变化 | 新增高危，移除记为信息 |

`sudo vps-security defense` 显示实际参数。`sudo vps-security defense slow observe` 预览将低频尝试设为仅记录。全局或该 SSH 入口处于观察模式时，不写入新的自动封禁。管理 IP、全局或 SSH 入口白名单、有效的 SSH 临时信任会豁免自动封禁。其他规则仍可拦截。

## 2. 调整封禁期限

`07` 手工永久封禁会持续到管理员移除规则。`10` 管理自动封禁的递进期限，以过去 90 天内同一来源的实际处罚计数。`06` 查动态条目，`08` 解封。误封时不必等待到期。

| 预览命令 | 效果 |
| --- | --- |
| `sudo vps-security defense recommended` | 恢复推荐阈值、限速、快速和低频自动封禁，90 天内第 5 次处罚起永久封单 IP |
| `sudo vps-security defense limited` | 同样启用限速和两类检测，封禁最长 30 天 |
| `sudo vps-security defense pause` | 暂停新增自动封禁。已有封禁、限速配置不变 |
| `sudo vps-security defense resume` | 恢复已有封禁场景，保留原阈值和期限 |
| `sudo vps-security defense stable` | 启用守卫，按 1 小时、1 天、7 天、30 天递增，此后保持 30 天 |
| `sudo vps-security defense strict` | 只修改期限与守卫开关，保留场景动作。前四次同上，第五次起永久封禁单 IP。聚合 IPv6 网段仍有期限 |
| `sudo vps-security defense custom 'ladder=[600,3600,86400]'` | 以秒为单位传入整组检测参数，未写字段恢复默认 |

菜单自定义期限会保留其他场景设置。高级用户可编辑导出的 TOML，在文件末尾添加或修改唯一的 `[defense]` 表，保留原有根字段和 `[[services]]`。示例为 5 分钟 6 次快速失败，期限逐级递增，重复触发 6 次才永久封禁。仅当守卫启用且场景动作为封禁时才会执行。

```toml
[defense]
attempts = 6
window = 300
slow = "alert"
ladder = [3600, 86400, 604800, 2592000]
permanent_after = 6
```

## 3. 用证据安排主机加固

`03` 或 `sudo vps-security score` 列出未通过或无法核实的检查、证据、建议和恢复入口。评分只覆盖有结果的检查。软件更新读取本地缓存，索引陈旧或没有权限时需另行核实。容器项只检查转发策略是否启用，实际映射请看 `18`。端口绑定不等于外网可达。

先核对非预期的 UID 0 用户、公钥变动、外部监听和 SSH 登录方式。处理内核参数前到 `28` 查看具体差异。`sudo vps-security harden off` 可预览撤销本工具托管的参数。不会替你修改账号、升级系统软件或清理第三方防火墙。

## 4. 建立可信基线

1. 在可信主机上打开 `26`，检查监听地址、UID 0 账号、授权密钥、权限、不可读文件和服务，再决定是否记录。命令行先运行 `sudo vps-security audit`，核对后执行 `sudo vps-security audit --record --digest 基线确认摘要`。内容变动会使摘要失效。
2. 用 `27` 或 `sudo vps-security baseline --export /root/host-baseline.json` 导出已保存基线。将导出文件和 SHA-256 分开保管，建议保留离线副本。导出采用新文件和 0600 权限。
3. 用 `sudo vps-security baseline --verify /root/host-baseline.json --sha256 可信摘要` 对比当前主机。只读对比不会覆盖本地基线。

监控约每 5 分钟比对文件属性，内容未变时复用哈希，约每 24 小时重新读取全部受检文件。手工巡检执行全检。区分新增、移除、内容、所有者和权限变化，检查 SSH、sudoers、cron、systemd 单元、部分系统配置和标准用户密钥路径。范围有限，单文件上限 2 MiB。符号链接记录指向，不跟随目标。不可读项需人工核对。经确认的变更请重新建立基线。

## 5. 管理 SSH 登录和来源

- `11` 负责[双端口切换及临时信任](operations.md#更换-ssh-端口)。`13` 或 `sudo vps-security keys` 检查常规 authorized_keys 文件的指纹及权限，不输出公钥正文。自定义密钥路径、外部认证服务请单独核对。
- `12` 或 `sudo vps-security ssh-access` 查看默认配置、当前连接、托管片段与上一次备份。优先使用有 sudo 权限的普通账号以公钥登录。必须能核验当前管理连接和本次启动的公钥认证日志。禁止 Root 登录时必须由非 Root 管理员操作。
- `ssh-access keys` 仅允许公钥。`ssh-access no-root` 禁止 Root 直接登录。`ssh-access idle 15` 关闭空闲 15 分钟的 session 通道，不保证关闭整条传输或所有转发。不支持 [ChannelTimeout](https://man.openbsd.org/sshd_config#ChannelTimeout) 的系统拒绝该项。
- 程序只写 `/etc/ssh/sshd_config.d/00-vps-security-access.conf`，检查语法和实际配置，再执行重载。请在新连接中用**同一管理员公钥登录**并确认。`ssh-access restore` 恢复上次托管设置，`ssh-access reset` 移除本工具的认证片段。不要把 reset 当成恢复系统出厂值。卸载保留已确认的 SSH 设置，需恢复时先在卸载前完成。
- `14` 或 `sudo vps-security ssh-allow 192.0.2.4,2001:db8::/64` 设置 SSH 来源，示例地址要换成实际管理网段。非空时，已登记管理 IP 始终保留，未列入的地址族默认拒绝。允许范围仍受其他封禁规则约束。`ssh-allow none` 清除限制。

## 6. 按来源决定动作

`21` 查看下载和重试，`22` 对单个来源设置 `off`、`observe` 或 `block`。`23` 刷新，`24` 恢复默认来源，`25` 查看候选变化。只有核对本批全部异常来源后才使用刷新返回的整批审批摘要。`sudo vps-security sources` 显示提供方、缓存年龄、条目总数、上次更新增减量和当前规则加载以来的命中。只有到达该检查阶段的包才计数，多个来源重叠会各计一次。全局和入口观察模式仍然优先。

```bash
sudo vps-security sources AS31898 observe
sudo vps-security check 192.0.2.9 --compare
sudo vps-security candidate AS31898
```

AS31898 按路由起源划分，可能包含正常用户。单独观察 AS31898 时，同一地址若还匹配 DROP 仍可被拦截。禁用来源会清除该来源的入口例外，再次开启时需重新核对。候选快照只有在有本地缓存时才能检查。DShield 需显式接受非商业使用条件。详见[名单授权和异常审批](policy.md#来源缓存和变化审批)。

## 7. 查看容器发布端口

`18` 读取本地 rootful Docker 和 Podman 的端口发布信息。每行显示引擎、容器 ID、绑定地址、外部入口、内部端口、地址类型和当前策略覆盖。`missing` 表示 DNAT 入口未纳入策略。通配绑定包含所有本地接口，不能据此确定公网可达。

```bash
sudo vps-security containers
sudo vps-security containers docker --protect
sudo vps-security containers podman --protect
```

选择一个引擎预览。仅补齐通配或外部地址的 TCP、UDP 映射。回环和内网地址不会自动纳入。规则按原始协议和外部端口生效，可能覆盖同端口其他地址的 DNAT。扫描在本地完成，最多 128 个容器，扫描失败、结果不完整或预览后映射变化均停止提交。容器重建后需重新检查。rootless、host 网络、外部代理和非 DNAT 路径需单独验证。本工具不会修改容器配置或云安全组。

## 8. 处理和保存事件

`05` 从待审事件开始。风险级别从低到高依次是 `info`、`warning`、`high`、`critical`。按来源、类型、最低风险或 ID 查看。事件详情可包含本机路径和 IP，导出请妥善保管。`--resolve` 只标记审阅，不能解除封禁或恢复文件。

```bash
sudo vps-security events --open --level high
sudo vps-security events --kind failed --subject 192.0.2.9/32
sudo vps-security events --id 123
sudo vps-security events --limit 500 --export /root/events.json
sudo vps-security report
```

同类、同来源且同级别的未结事件在 5 分钟内合并计数，一组最长约 1 小时。事件保留最多 31 天、5 万组。`sudo vps-security events --resolve 123` 立即标记指定事件。

`34` 配置可选 Telegram 并查看队列，`35` 或 `sudo vps-security notify high` 立即修改最低通知级别，初始为 warning。普通认证流水和模拟记录不会外发。事件推送只包含类别和级别，按类别和级别合并、限频。另有独立的健康、恢复与 UTC 日报通知。日报包括丢包、认证失败和检查得分。默认不配置外发渠道。
