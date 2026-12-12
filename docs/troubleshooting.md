# 故障排查

[返回首页](../README.md) · [操作指南](operations.md) · [检查服务和日志](reference.md)

## SSH 无法确认

先保留原窗口。查找确认码和剩余时间可以重跑安装命令，倒计时不会延长。SSH 连接复用会导致程序将新窗口视为原连接。在本地使用以下命令新建独立连接，将用户名和主机地址换成实际值。

```bash
ssh -o ControlMaster=no -o ControlPath=none user@host
```

仍无法连接时，在原窗口运行 `sudo vps-security cancel`，或等待 120 秒超时回滚。首次初始化已回滚时，重跑安装命令即可继续。

## 名单下载失败

1. 运行 `sudo vps-security status`，确认是否已初始化。已安装程序和已启用防护是两个状态。
2. 如果尚未初始化，检查 DNS、系统时间和 HTTPS 出站后，重新运行安装命令。v3.1 会定时预取首次失败的来源，但不会在后台自动启用首次拦截。
3. 如果已经初始化，运行 `sudo vps-security health` 查看具体来源。有效缓存可以暂时沿用。DROP 同一地址族至少间隔一小时，不要反复请求。v3.1 会显示重试等待时间。
4. 如果采用离线初始化，直接刷新不会新增来源。按[离线安装](install.md#离线安装)中的步骤恢复。

提示覆盖范围变化较大时，先核对[来源变化](policy.md#名单与-ssh-防护)再批准。

## 解封后仍被拦截

查询 IP 和实际端口。下方命令以 HTTPS 为例，容器转发入口请加 `--dnat`。

```bash
sudo vps-security check 192.0.2.8 --port 443
```

| 仍然命中的规则 | 如何处理 |
| --- | --- |
| 手动临时封禁 | 菜单 **15**，或 `sudo vps-security unban 192.0.2.8` |
| SSH 自动封禁 | `sudo vps-security unban 192.0.2.8 --auto`。解除前核对是否会影响整个 IPv6 前缀 |
| 永久黑名单或在线来源 | 菜单 **17** 核对具体地址和网段。只需要放行一个地址时先评估单 IP 例外，避免移除整段 |
| 本工具没有命中 | 确认入口、转发端口、云安全组、其他防火墙和反向代理 |

`trust` 只豁免 SSH 自动封禁。`check` 判断本工具对新 TCP 连接的处理，不能代替真实网络连通性测试。

## 规则异常

先运行 `sudo vps-security health`。如果报告动态集合、索引或整张受管表缺失，可用 `sudo vps-security health --repair` 复核并修复。若静态规则已被改写，先[查服务日志](reference.md)，核对其他防火墙管理工具。

## 恢复或卸载

- 更改还没确认，执行 `sudo vps-security cancel`。
- 恢复已确认的策略，使用菜单 **9** 查历史，再用 **22** 选择相应编号。
- 恢复上一版程序，执行 `sudo vps-security rollback`。仅适用于本机已有校验通过的上一版文件。
- 卸载前处理全部待确认变更。以下命令撤销受管防护和加固，移除服务、程序和通知令牌，保留策略历史。

```bash
sudo vps-security uninstall --confirm
```

如需同时永久删除数据库，在首次卸载时额外加 `--purge`。此操作无法撤销。
