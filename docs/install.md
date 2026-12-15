# 安装与确认

[首页](../README.md) · [私有 Web 控制台](web.md) · [故障排查](troubleshooting.md)

**当前为 v6.0.0 候选版本。以下命令固定指向正式版附件，发布后才能下载。** 本地构建请看[测试说明](development.md)。首次安装时任选一条，在目标主机的 Bash 运行。请保留现有 SSH 窗口并确认有可用的云控制台。

## 推荐安装，只保护 SSH

适用于普通 VPS 和已有面板、网站或容器的服务器。默认 `--mode ssh`，仅保护识别到的本机 SSH TCP 端口。启用限速和自动封禁，AS31898 先观察，Spamhaus DROP 拦截。未识别到 SSH 会话且未指定端口时先进入全局观察。

```bash
(s=$(curl -qfsSL https://github.com/baispig/vps-security/releases/download/v6.0.0/install.sh) && bash -c "$s" --)
```

确认后运行 `sudo vps-security menu`。首页输入 `W` 打开[私有 Web 控制台](web.md)，默认只读，离开 Web 不会停止防护。若希望拦截 AS31898，先打开菜单 `22`，选中 `AS31898` 并预览改为拦截。命令行步骤见[保护配置](protection.md#6-按来源决定动作)。

## 保护全部本机入站

```bash
(s=$(curl -qfsSL https://github.com/baispig/vps-security/releases/download/v6.0.0/install.sh) && bash -c "$s" -- --mode host)
```

`host` 覆盖本机所有入站服务，不包含 DNAT 转发。首次直接选择 `host`、`docker` 或 `podman` 时，AS31898 默认参与拦截。范围会影响同机业务，建议对共享入口先加 `--observe`。已完成安装后用菜单 `16` 预览范围调整、`22` 逐项核对来源。

## 共用出口，先不开自动封禁

```bash
(s=$(curl -qfsSL https://github.com/baispig/vps-security/releases/download/v6.0.0/install.sh) && bash -c "$s" -- --no-auto-ban)
```

初装默认开启 SSH 限速及自动封禁。上面这条命令保留 SSH 限速和 SSH 入口的名单动作，暂停新增 SSH 自动封禁。以后在菜单 10 选择推荐或限时。若只希望先观察 SSH，请用下方的 `--observe`。要观察本机全部入站，需同时指定 `--mode host --observe`。

## 只检查环境

```bash
(s=$(curl -qfsSL https://github.com/baispig/vps-security/releases/download/v6.0.0/install.sh) && bash -c "$s" -- --check)
```

基础检查不会改系统，也不会验证网络可达性、内核权限或所有资源归属。

## 首次只观察

```bash
(s=$(curl -qfsSL https://github.com/baispig/vps-security/releases/download/v6.0.0/install.sh) && bash -c "$s" -- --observe)
```

观察模式记录命中，不执行本工具的丢包动作。查看 `sudo vps-security status`。准备好后从菜单 20 预览并切换到实际拦截。

## Docker 或 Podman 主机

```bash
(s=$(curl -qfsSL https://github.com/baispig/vps-security/releases/download/v6.0.0/install.sh) && bash -c "$s" -- --mode docker)
```

```bash
(s=$(curl -qfsSL https://github.com/baispig/vps-security/releases/download/v6.0.0/install.sh) && bash -c "$s" -- --mode podman)
```

在本机全部入站的基础上额外覆盖 DNAT 外部 TCP 80 和 443。`--mode auto` 依据本机常用运行时套接字判断，仍需核对实际网络路径。其他端口、UDP、反向代理和 rootless 网络见[入口规则](policy.md)。

## 首次执行会发生什么

1. 脚本先确认 Linux、systemd、CPU 和程序路径。下载当前架构的静态文件并校验固定 SHA-256。缺少依赖时使用 apt 或 zypper 补装 nftables、iproute2 和 CA。普通用户会收到 sudo 提示。
2. 在目标文件系统的 root 私有目录复核摘要与版本，通过程序内置的 Sigstore 验证器检查随安装器分发的构建证明，再安装程序与服务。遇到陌生资源停止，不会自动清理其他防火墙。
3. 默认从 SSH 会话读取管理地址和本机端口。从本机控制台安装可附加 `--ssh-port 2222` 指定本机真实监听端口。SSH 会话中显式指定的端口必须与当前连接的服务端口一致。该参数不更改 OpenSSH，请用[菜单 11 切换端口](operations.md#更换-ssh-端口)。只在理解自动修复限制后使用 `--heal`。
4. 加载规则后保留原终端。在 120 秒内通过受管端口的**全新 SSH 连接**运行安装器打印的确认命令。启用了连接复用时可用 `ssh -o ControlMaster=no -o ControlPath=none 用户@主机`。直接从本机控制台启动的变更可在控制台确认。
5. 运行 `sudo vps-security health`。超时、待确认时重启或主动 `cancel` 都触发撤销。首次撤销后程序仍在，防护没有启用。已有同一构建时重跑原命令会保留策略，等待期间不会延长截止时间。重新运行安装命令不能替代修改范围或在线来源。

## 离线与信任边界

从同一发布页取得 `install.sh` 和本机架构文件，通过独立可信渠道核对附件。预先准备好系统依赖后，可在目标机运行以下命令。

```bash
bash install.sh --binary "./vps-security-$(uname -m)-linux-musl" --offline
```

`--offline` 仅跳过初始化在线名单。没有 `--binary` 时仍要下载程序。离线安装后可从菜单 24 预览启用默认名单。

一键方式信任 GitHub 交付的安装脚本及其内置摘要。程序对自身的证明检查不能替代独立核验安装器。希望独立验证的管理员可在可信机器上用已登录的 GitHub CLI 核验来源，把 `SHA` 设为独立核对的发布提交全长摘要，再执行以下命令。普通安装无需 GitHub 账号。

```bash
gh attestation verify install.sh --repo baispig/vps-security --source-ref refs/tags/v6.0.0 --source-digest "$SHA"
gh attestation verify "./vps-security-$(uname -m)-linux-musl" --repo baispig/vps-security --source-ref refs/tags/v6.0.0 --source-digest "$SHA"
```
