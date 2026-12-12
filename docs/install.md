# 选择安装方式

[返回首页](../README.md) · [安装失败怎么办](troubleshooting.md)

普通 VPS 使用[首页的一行命令](../README.md#1-安装)。下列命令针对 v3.0.0 正式版，首次安装任选一种。请用 Bash，保留原 SSH 会话。

## 只观察

如果服务器经由代理、CDN 或监控节点访问，先统计命中，再决定是否拦截。

```bash
(s=$(curl -qfsSL https://raw.githubusercontent.com/baispig/vps-security/cf6bbcf24b638ecdbecc4402a217ae145081e5db/scripts/install.sh) && bash -c "$s" -- --observe)
```

按提示在新的 SSH 连接确认。确认后运行 `sudo vps-security report` 核对命中，再用 `sudo vps-security observe off` 开启拦截。若显示待确认，请再次按提示验证新连接。

## 容器主机

这两种模式也保护本机入站，额外覆盖目标地址转换（DNAT）之前的 TCP 80 和 443 端口。用户态转发、反向代理或 rootless 容器可能只暴露代理地址。

**Docker**

```bash
(s=$(curl -qfsSL https://raw.githubusercontent.com/baispig/vps-security/cf6bbcf24b638ecdbecc4402a217ae145081e5db/scripts/install.sh) && bash -c "$s" -- --mode docker)
```

**Podman**

```bash
(s=$(curl -qfsSL https://raw.githubusercontent.com/baispig/vps-security/cf6bbcf24b638ecdbecc4402a217ae145081e5db/scripts/install.sh) && bash -c "$s" -- --mode podman)
```

如果只需观察，在命令最后一个 `)` 前加 ` --observe`。重复运行安装器会保留原配置。已有 v3.1 主机可在菜单 **25** 调整范围。

## 检查系统

```bash
(s=$(curl -qfsSL https://raw.githubusercontent.com/baispig/vps-security/cf6bbcf24b638ecdbecc4402a217ae145081e5db/scripts/install.sh) && bash -c "$s" -- --check)
```

此命令只做本地基础检查，不验证下载连通性和内核权限。安装器会在正式安装时检查 nftables 管理权限。若实例不具备该权限，请在宿主机运行。

SSH 端口默认从连接中读取。需要手动指定时，在安装命令最后一个 `)` 前加 ` --ssh-port 2222`，替换为实际端口。

## 离线安装

1. 在能访问 GitHub 的机器下载[固定的安装脚本](https://raw.githubusercontent.com/baispig/vps-security/cf6bbcf24b638ecdbecc4402a217ae145081e5db/scripts/install.sh)和 [v3.0.0 正式程序](https://github.com/baispig/vps-security/releases/tag/v3.0.0)。根据 `uname -m` 选 x86_64 或 aarch64 文件。
2. 上传到 VPS 的同一目录，保留文件名。完全断网时提前装好 nftables 和 iproute2。
3. 在该目录运行下面这行。若只是无法访问 GitHub、仍能下载在线名单，去掉末尾的 `--offline`。

```bash
bash install.sh --binary "./vps-security-$(uname -m)-linux-musl" --offline
```

**离线初始化不会加载 AS31898 或 DROP。** 联网后，v3.0 用户按[策略编辑指南](policy.md#编辑配置)设置 `asns = [31898]` 和 `drop_feed = true`。v3.1 用户可直接选菜单 **26**。

## 下载校验

首页命令固定到安装器提交 `cf6bbcf`。Bash 在 curl 成功后才执行下载的脚本。脚本会在下载后和复制到受管目录后分别核对正式程序 SHA-256，再检查程序版本。

可选的 `--verify` 会额外调用支持 `--source-digest` 且已登录的 GitHub CLI 验证构建来源。v3.0.0 发布附件中的旧安装脚本依赖 gh，首页使用的是上方固定的新版脚本。
