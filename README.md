# VPS Security

在 Linux VPS 上拦截来自 Oracle AS31898 和 Spamhaus DROP 名单的新入站连接。支持 IPv4 和 IPv6，默认保护本机，可选 Docker 或 Podman 端口转发。

## 1. 安装

适用于 Debian、Ubuntu、openSUSE 的 AMD64 和 ARM64 主机。需要 Bash、curl、systemd 和 root 或 sudo 权限。安装器会按需安装 nftables，无需登录 GitHub。

**先保留当前 SSH 窗口。** 复制下面一行安装 [v3.1.0 正式版](https://github.com/baispig/vps-security/releases/tag/v3.1.0)。新主机立即试运行，已安装官方 v3.0.0 的主机会保留策略并升级。

```bash
(s=$(curl -qfsSL https://github.com/baispig/vps-security/releases/download/v3.1.0/install.sh) && bash -c "$s" --)
```

如果你的正常用户或监控来自 Oracle 云，建议先用[只观察模式](docs/install.md#只观察)。[Docker / Podman](docs/install.md#容器主机) 和[离线安装](docs/install.md#离线安装)有各自的命令。

## 2. 确认防护生效

已有策略的主机按安装器提示核对结果即可。首次安装请完成以下步骤。

1. 在 **120 秒内**新建一个独立的 SSH 连接，保留原窗口。
2. 将安装器打印的整行 `confirm … && … health` 复制到新窗口执行。确认码已填好。
3. 看到“执行拦截”、健康检查通过，并且名单里有 `AS31898`、`DROP4`、`DROP6`，表示默认防护已启用。看到“仅观察”时只统计命中。

连不上新窗口时不要确认。等待自动回滚，或在原窗口执行 `sudo vps-security cancel`。

## 3. 日常管理

```bash
sudo vps-security menu
```

| 我想做什么 | 菜单编号 |
| --- | --- |
| 核对规则和名单是否正常 | **1** 健康检查 |
| 排查某个 IP 为什么被拦截 | **18** 查询 IP |
| 临时封禁或解封一个 IP | **14** 封禁 · **15** 解封 |
| 修改永久黑白名单 | **17** 编辑名单 |
| 查看今天的防护统计 | **4** 今日报告 |
| 调整防护等级 | **16** 选择等级 |
| 选择主机或容器、切换观察模式 | **25** 防护范围 · **27** 观察与拦截 |
| 检查更新或回退程序 | **28** 检查更新 · **29** 回退程序 |

## 遇到问题

[SSH 无法确认](docs/troubleshooting.md#ssh-无法确认) · [名单下载失败](docs/troubleshooting.md#名单下载失败) · [解封后仍被拦截](docs/troubleshooting.md#解封后仍被拦截) · [恢复或卸载](docs/troubleshooting.md#恢复或卸载)

[新版菜单实测画面](docs/operations.md#菜单实测画面) · [完整操作指南](docs/operations.md) · [策略与加固](docs/policy.md) · [状态和日志](docs/reference.md) · [构建与测试](docs/development.md)

[v3.1.0 更新说明](docs/releases/v3.1.0.md) · [正式发布文件](https://github.com/baispig/vps-security/releases/tag/v3.1.0)
