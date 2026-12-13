# 日常管理

[首页](../README.md) · [策略规则](policy.md) · [恢复指引](troubleshooting.md)

运行 `sudo vps-security menu`，输入编号或关键词。首页显示当前防护、SSH 端口、转发范围、名单异常、上次深检和丢包趋势。输入期间保留内容。对需要预览的操作，确认前核对变化范围和 SSH 提示。

| 分组 | 快捷键 |
| --- | --- |
| 状态与诊断 | 1 健康检查，18 查 IP，4 日报，24 修复，13 高级命令 |
| 服务防护 | 25 入口和转发，16 防护等级，27 观察开关，23 SSH 信任，15 解除临时封禁 |
| 名单与来源 | 17 编辑，14 临时封禁，5 限时名单，6 刷新，26 启用默认来源 |
| 主机审计 | 2 评分，3 巡检与基线，20 内核加固，7 导出策略，21 导入策略 |
| 事件与通知 | 8 SSH 记录，10 通知状态，19 设置通知，9 历史，22 回退策略 |
| 变更与维护 | 11 确认，12 撤销，28 更新，29 回退程序，30 卸载 |

## 处理误封

先查实际入口。把文档示例地址换成服务器实际看见的来源。

```bash
sudo vps-security check 192.0.2.9 --port 443 --compare
sudo vps-security check 192.0.2.9 --dnat --udp --port 53
sudo vps-security bans
```

- 手动临时封禁用 `unban 192.0.2.9`。SSH 自动封禁用 `unban 192.0.2.9 --auto`。两者会重新解释 SSH 的剩余规则。
- 需要临时免除 SSH 自动封禁时用 `trust 192.0.2.9 --for 30m`，提前取消用 `trust 192.0.2.9 --revoke`。
- 只想让网站跳过单个来源时用菜单 25。只有确实需要优先于所有黑名单时才用菜单 17 的入口白名单。清空入口输入代表修改全局名单。
- 长期名单用 `list allow|block add|del`，可用空格或逗号批量输入 IP、CIDR。**list 默认立即执行**，先用 `--preview`，核对后带 `--digest 摘要` 执行。批次中有无效项时整批拒绝。

## SSH 防护与加固

```bash
sudo vps-security ban 192.0.2.9 --for 1h --dry-run
sudo vps-security profile strict
sudo vps-security audit
sudo vps-security harden on
```

上述命令只做检查或预览。临时封禁去掉 `--dry-run` 才生效，时长从 1 秒到 30 天。切换等级和加固需加 `--commit`。管理地址变动后从实际管理连接执行 `sudo vps-security rotate`，需要新连接确认。

严格模式下 SSH 守卫根据本机 SSH 日志统计失败事件，达到 10 分钟内 5 次失败时可自动封禁。重复违规按记录递增，最长 30 天。只影响本机 SSH。IPv6 封禁前缀默认为 /128，可在策略中指定 /64 至 /128。扩大范围前请确认共享网络的影响。

在可信状态下运行 `sudo vps-security audit --record` 保存基线，再用 `audit` 对比监听、敏感文件、权限和管理员账号。评分只反映工具能检查的项目。`harden on` 单独预览受管 sysctl，涉及链接保护、内存随机化、内核信息访问、SYN cookies 等。`harden off` 预览恢复原值。外部修改引起冲突时先人工核对。不会自动修改 SSH 认证、用户或密码。

## 通知与历史

`telegram enable` 在终端交互配置，`telegram test` 发送真实测试通知，`telegram status` 查看状态，`telegram disable` 关闭。默认不发送。令牌不要放进命令行、策略或公开问题。

`history` 列出历史策略。`revert 编号` 预览，确认后加 `--commit`。优先复用当前已核验的名单，需要重新确认。动态封禁不会随策略回退重新计时。

## 程序维护

| 命令，前置 `sudo vps-security` | 作用 |
| --- | --- |
| `update --check` | 查询可用的 v4 正式构建 |
| `update` | 校验不可变发布、构建证明和摘要后更新 |
| `rollback` | 恢复本机已核验的同代程序备份，要求备份存在 |
| `uninstall --confirm` | 移除受管程序、服务、规则、通知令牌，恢复加固参数，保留历史 |
| `uninstall --confirm --purge` | 同时删除受管数据库和历史，无法通过工具撤销 |

卸载前先完成待确认的变更。卸载不清空系统防火墙，不移除系统软件包。
