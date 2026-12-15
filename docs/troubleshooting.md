# 故障排查与恢复

[首页](../README.md) · [状态与日志](reference.md) · [安装](install.md) · [私有 Web](web.md)

## SSH 连不上或无法确认

保留原窗口。先运行 `sudo vps-security status` 查看待确认时间。若希望撤销，运行 `sudo vps-security cancel`。无法操作时，等 120 秒让恢复任务撤销，必要时使用云控制台。首次撤销后防护未启用。

要保留变更，请建立全新 SSH 连接，替换下方用户名和主机。原连接、连接复用的新标签页或变更前已存在的会话不能确认。

```bash
ssh -o ControlMaster=no -o ControlPath=none user@host
```

在新连接粘贴安装器给出的确认命令，或在新连接打开菜单，输入 `C` 并核对变更。随后运行 `sudo vps-security health`。重复运行相同安装器可重新显示待确认信息，不会延长期限。若提示恢复服务不可用，检查 `vps-security-v6-recovery.path` 和 `vps-security-v6-recovery.service` 的日志。

## Web 无法打开或没有写入按钮

- 在服务器交互式终端中运行 `sudo vps-security web`，也可在菜单首页输入 `W`。保留窗口，在电脑另开终端执行打印的转发命令，替换用户名、主机和需要映射的外部 SSH 端口。
- 电脑端口被占用时改用 `sudo vps-security web --port 18770` 重新生成命令和地址。配对码只能使用一次，2 分钟失效，过期后重开会话。不要把配对码放进网址或聊天记录。
- 服务器不允许相应转发时，保留原 SSH 访问策略并继续使用终端菜单。不要为排查管理面板开放公网 Web 端口。
- 默认只读。`web --manage` 只开放受限的临时单 IP 操作，要求真实的受管 SSH 管理连接。更多限制见[私有 Web](web.md)。

## 公钥被拒绝但失败数没有增加

运行 `sudo vps-security defense` 和 `sudo vps-security logins`，按下面的顺序排查。

1. **日志监听异常**　检查 `sudo systemctl status vps-security-v6-journal.service`。待确认期间继续采集，受变更影响的规则暂缓处罚。`sudo vps-security --json status` 中 `ssh_pipeline` 显示最近采集延迟和暂缓状态。
2. **日志范围为部分**　用公钥登录的管理员可通过 **12 → 6** 开启详细日志。配置已详细但仍缺记录时，检查 **12** 显示的当前会话、系统的 `Match` 配置以及 journal 是否限流。
3. **公钥拒绝数增加，公钥失败数不变**　查看该连接是否最终成功、完成部分多因素认证或缺失结束记录。单独的断开不足以判断密钥失败。
4. **有失败但没有封禁**　检查 **10** 的阈值、观察模式、暂停状态和来源豁免。登记管理地址的失败也会进入审计总数。暂停、观察或信任期间的失败不会在恢复后追加处罚。不要用自己的管理出口反复试错来验证封禁。
5. **已决定封禁但没有生效**　查看 `sudo vps-security --json logins` 的 `action_state`，以及 `ssh_pipeline.kernel_sync`。若长时间为 `pending`，检查服务日志并运行 `sudo vps-security health`。出现 `capacity_warning` 时查看 `sudo vps-security events --kind capacity`，核对磁盘、内存和来源规模，保留事件证据。

[查看完整计数规则和回滚方法](protection.md#公钥登录防护)

## 显示已安装，防护未启用

1. 确认系统时间、DNS、HTTPS 出站和 CA。查看 `sudo vps-security --json status` 的 `source_errors`、`retry`、`prefetched` 字段。
2. 首装缺少必要来源时可以后台预取。即使预取成功，也需要重跑原安装命令并确认。若主动使用了离线模式，从菜单 24 预览启用默认来源。
3. 运行中部分来源失败时用 `sudo vps-security health` 查看来源和缓存年龄。DROP 同一地址族至少间隔一小时。全部失败时保留已加载的规则。覆盖变化需要[单独检查候选](policy.md)。

## 更换端口后无法建立新连接

保留原 SSH 会话并运行 `sudo vps-security cancel`。若会话丢失，可从主机控制台查看 `sudo vps-security status` 和 `sudo journalctl -u vps-security-v6-recovery.service -n 30`。检查 `sudo sshd -t`、`sudo sshd -T` 和 `sudo ss -lntp`，区分配置声明与实际监听。使用 `ssh.socket` 时还要检查 `systemctl status ssh.socket`。

主机已经监听但外部连不上时，核对云安全组、主机其他防火墙、NAT 和客户端使用的目标端口。若程序报告配置被外部修改，请保留控制台，核对 `/etc/ssh/sshd_config.d/00-vps-security-port.conf` 和其他自定义片段，勿盲目删除。详见[更换 SSH 端口](operations.md#更换-ssh-端口)。

## SSH 来源被误封

从仍可使用的管理会话或云主机控制台运行 `sudo vps-security menu`，选择 `08` 并输入被封的来源 IP。先核对封禁类型和范围，再解除对应规则，无需等待到期。若是入口级或全局永久黑名单，预览后按提示完成确认。`11 → 2` 的临时信任仅跳过 SSH 自动封禁。

## 网站未拦截或 AS31898 只有命中数

运行 `sudo vps-security status` 检查范围。默认 `ssh` 模式不接管网站或容器，且独立来源 AS31898 默认观察。菜单 `16` 可扩大范围，`22` 调整来源动作，`17` 和 `20` 检查入口与全局是否观察。共享同一 TCP 443 的多个域名可能同时受影响，请先预览并分别验证业务。DShield 默认不开启，启用前核对[使用条件](policy.md#来源缓存和变化审批)。

## 解封后仍然被拦截

```bash
sudo vps-security check 192.0.2.9 --compare
sudo vps-security check 192.0.2.9 --dnat --port 443 --compare
sudo vps-security check 192.0.2.9 --udp --port 443 --compare
```

检查是否选对主机或转发、协议和外部端口。解除手动封禁不会删除永久黑名单或 SSH 自动封禁。跳过 AS31898 后若还命中 DROP，DROP 仍然生效。`verified=false` 时先做深检。若为未覆盖或未命中，继续检查其他防火墙、云安全组、服务监听和代理路径。

## 安装冲突、校验失败或版本不符

- 源码中的 `scripts/install.sh` 是发布模板，不能直接安装。校验失败时重新取得同一发布的文件，勿禁用验签。
- 同一路径的程序、服务、内核参数文件、状态库或规则表不是本程序可核验的资源时，先识别归属。请勿清空整个 nftables 或直接删除陌生文件。全新部署请选择独立干净的主机环境。
- 已确认策略需要撤回时，先看 `sudo vps-security history`，再预览 `sudo vps-security revert 编号`。程序更新问题使用 `rollback`，两种恢复各有作用范围。

## 状态未知或规则漂移

```bash
sudo vps-security health
sudo systemctl status vps-security-v6-recovery.path vps-security-v6-monitor.timer
sudo journalctl -b -u vps-security-v6-boot -u vps-security-v6-recovery -u vps-security-v6-monitor
sudo nft list table inet vps_guard6
```

查看是否有其他防火墙服务重载、文件冲突、内核权限不足或磁盘写入失败。普通用户看到的过期快照不能代表当前状态。确认资源归属后可用 `sudo vps-security health --repair` 修复缺失表、派生索引或动态集合。受管静态内容被外部改写时，先从控制台查明并处理冲突。
