# 命令、状态与服务日志

[返回首页](../README.md) · [私有 Web](web.md) · [故障排查](troubleshooting.md)

| 命令 | 用途 |
| --- | --- |
| `status` | root 读取当前结构、阶段、计数、上一份深检和回执。普通用户读取去除确认码的快照，超过 125 秒或跨启动会报过期 |
| `web`、`web --manage` | 在交互终端启动按需控制台，前者只读，后者需核验受管 SSH 会话。`--port` 指定电脑本地端口，默认 18769 |
| `scope ssh`、`scope host` | 预览仅保护 SSH 或覆盖全部本机入站，提交前核对[生效范围](policy.md) |
| `health` | 深检全部静态集合、动态到期时间、SSH 索引、备份、名单和后台服务。问题返回 2，执行失败返回 1 |
| `health --repair` | 核对后重建派生索引或丢失的表，校正动态成员及期限。外部修改的静态规则需要管理员检查 |
| `defense`、`logins --limit 20` | 查看自动封禁动作和公钥日志范围，或查看最近认证和今日分类统计。`--limit` 可选 1–500 |
| `ssh-access`、`ssh-access verbose`、`ssh-access log-default` | 查看全局与当前会话配置，预览开启或撤销详细日志。提交前请看[公钥防护](protection.md#公钥登录防护) |
| `keys` | 查看本机授权文件、指纹、权限和相对基线的指纹增删 |
| `ssh-port 22442` | 预览登录端口切换，配合 `--commit --digest` 暂时并行监听新旧端口。[确认与恢复](operations.md#更换-ssh-端口) |
| `audit --record --digest HASH`、`audit` | 记录和对比文件、监听、权限及 UID 0 账号基线，单独报告不可读取项 |
| `score`、`report` | 查看已核实检查项和 UTC 日报。计数按包统计，重启或跨日采样可能造成偏差 |
| `telegram enable`、`status`、`test`、`disable` | 可选通知，均以 `telegram` 为子命令前缀。`test` 实际发信，默认关闭 |

[行为检测、SSH 认证、事件、名单、容器和基线命令](protection.md) 包含选项、风险、例外和恢复方式。

## 按入口诊断

| 字段 | 含义 |
| --- | --- |
| `ssh_logging.publickey` | `defense`、`logins`、`ssh-access` 的公钥日志范围。`partial` 可能漏记，`detailed` 详细，`minimal` 日志不足，`disabled` 全局关闭公钥认证，`unknown` 未能核实 |
| `ssh_today`、`ssh_signals` | `logins`、`defense` 提供 UTC 当日分类，`report` 提供对应日期的分类。`invalid_user` 包含在各类失败中。`key_rejections` 和 `preauth_closed` 单独统计日志，不参与阈值相加 |
| `logins[].key_review` | 成功登录时核对当前密钥基线的结果，见[公钥登录防护](protection.md#公钥登录防护) |
| `logins[].policy_generation`、`pending_fast`、`pending_slow` | 采集时的策略代号，以及两条检测规则是否因待确认变更暂缓 |
| `logins[].action_id`、`action_state` | 该失败产生的自动处罚编号及回执，无对应处罚时为空。处罚当时成功不能说明今天仍有效 |
| `generation`、`pending_until`、`receipt` | 策略代号、待确认截止时间和最近一次结果 |
| `entry_count`、`entry_counters` | 独立入口数，以及默认链和独立入口的重载后包计数。`drop` 是实际丢弃，`observe` 是观察命中 |
| `source_errors`、`next_refresh` | 每个失败来源的原因和下次重试时间，以及计划刷新时间 |
| `decision`、`reason`、`policy_action` | 策略判断、优先命中的理由、考虑观察模式后的动作 |
| `matching_feeds`、`excluded_feeds` | 命中的生效来源与命中但被当前入口跳过的来源 |
| `comparison`、`checked_at`、`verified` | `check --compare` 的多入口结果、本次核验时间和本次核验是否通过 |
| `verification_scope` | `address` 按查询地址检查受管结构、名单匹配和动态集合。待确认时 `full` 核对完整候选。两者都不表示端到端可达 |

时间字段使用 Unix 秒。默认计数汇总未独立配置的入口，重载规则后重新开始。丢包数量不能换算为攻击者人数。`status` 是快速结构检查和最近一次深检的组合，当前显示的动作不保证其他防火墙放行。待确认时先完成确认或撤销，再做深检。

```bash
sudo vps-security --json status
sudo vps-security --json check 192.0.2.9 --compare
sudo vps-security service --help
sudo vps-security --lang en menu
```

## SSH 采集与执行回执

运行 `sudo vps-security --json status`，核对 `ssh_pipeline` 对象。

| 字段 | 读法 |
| --- | --- |
| `last_event`、`last_processed`、`ingest_lag_seconds` | 最近解析的认证日志时间、处理时间及两者的秒差。没有新事件时不会递增，不能代替实时队列长度或服务状态 |
| `effective_generation`、`paused_by_change` | 上条事件对应的策略代号，以及当前是否有规则因变更暂缓处罚 |
| `kernel_sync`、`last_applied` | `pending` 等待动态操作回执，`synced` 已收到回执，`unknown` 暂无回执。时间为最近一次回执时间。整表一致性请另查 `health` |
| `capacity_warning` | 近期计数达到容量上限，部分新失败可能未计入阈值。查看 `events --kind capacity` |

## 文件和日志

以上管理命令通常需要 `sudo vps-security` 前缀。使用 `--lang en` 切换菜单语言，`--json` 获取结构化状态。Telegram 令牌通过终端输入，保存于 `/etc/vps-security-v6/telegram.json`，权限 0600。通知队列最长重试 48 小时，网络异常时可能重复。

程序安装到 `/usr/local/sbin/vps-security`，状态目录为 `/var/lib/vps-security-v6`。普通用户的只读快照在 `/run/vps-security-v6/status.json`。SQLite 使用 WAL 和完整同步，备份需包含一致的日志和快照，切勿只复制运行中的主数据库。策略回执、索引和恢复槽指针一起提交。动态名单先记录变更，内核更新失败后可通过深检重放。内核参数写入 `/etc/sysctl.d/94-vps-security-v6.conf`。启动恢复依赖本地状态，先等待系统清理完成，再于网络预备阶段前恢复规则。

```bash
sudo systemctl status vps-security-v6-recovery.path vps-security-v6-monitor.timer vps-security-v6-refresh.timer vps-security-v6-journal.service
sudo journalctl -b -u vps-security-v6-boot -u vps-security-v6-recovery -u vps-security-v6-monitor
sudo vps-security --json health
```

监控每分钟深检。自动重建缺失的表还需启用 `heal`，受频率及其他防火墙检测限制。可疑漂移应先检查服务日志和 `sudo nft list table inet vps_guard6`，避免盲目重装。
