# 命令、状态与服务日志

[返回首页](../README.md) · [故障排查](troubleshooting.md)

| 命令 | 用途 |
| --- | --- |
| `status` | root 读取当前结构、阶段、计数、上一份深检和回执。普通用户读取去除确认码的快照，超过 125 秒或跨启动会报过期 |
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
| `generation`、`pending_until`、`receipt` | 策略代号、待确认截止时间和最近一次结果 |
| `entry_count`、`entry_counters` | 独立入口数，以及默认链和独立入口的重载后包计数。`drop` 是实际丢弃，`observe` 是观察命中 |
| `source_errors`、`next_refresh` | 每个失败来源的原因和下次重试时间，以及计划刷新时间 |
| `decision`、`reason`、`policy_action` | 策略判断、优先命中的理由、考虑观察模式后的动作 |
| `matching_feeds`、`excluded_feeds` | 命中的生效来源与命中但被当前入口跳过的来源 |
| `comparison`、`checked_at`、`verified` | `check --compare` 的多入口结果、本次核验时间、是否与内核一致 |

时间字段使用 Unix 秒。默认计数汇总未独立配置的入口，重载规则后重新开始。丢包数量不能换算为攻击者人数。`status` 是快速结构检查和最近一次深检的组合，当前显示的动作不保证其他防火墙放行。待确认时先完成确认或撤销，再做深检。

```bash
sudo vps-security --json status
sudo vps-security --json check 192.0.2.9 --compare
sudo vps-security service --help
sudo vps-security --lang en menu
```

## 文件和日志

以上管理命令通常需要 `sudo vps-security` 前缀。使用 `--lang en` 切换菜单语言，`--json` 获取结构化状态。Telegram 令牌通过终端输入，保存于 `/etc/vps-security-v5/telegram.json`，权限 0600。通知队列最长重试 48 小时，网络异常时可能重复。

程序安装到 `/usr/local/sbin/vps-security`，状态目录为 `/var/lib/vps-security-v5`。SQLite 使用 WAL 和完整同步，备份需包含一致的日志和快照，切勿只复制运行中的主数据库。策略回执、索引和恢复槽指针一起提交。动态名单先记录变更，内核更新失败后可通过深检重放。内核参数写入 `/etc/sysctl.d/94-vps-security-v5.conf`。启动恢复依赖本地状态，先等待系统清理完成，再于网络预备阶段前恢复规则。

```bash
sudo systemctl status vps-security-recovery.path vps-security-monitor.timer vps-security-refresh.timer vps-security-journal.service
sudo journalctl -b -u vps-security-boot -u vps-security-recovery -u vps-security-monitor
sudo vps-security --json health
```

监控每分钟深检。自动重建缺失的表还需启用 `heal`，受频率及其他防火墙检测限制。可疑漂移应先检查服务日志和 `sudo nft list table inet vps_guard5`，避免盲目重装。
