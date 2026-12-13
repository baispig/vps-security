# 构建与测试

[返回首页](../README.md) · [版本说明](releases/v4.0.0.md)

## 构建当前源码

在 Linux 安装 Rust 1.91.1、C 编译器和系统 CA。在已核对来源的仓库根目录运行以下命令。

```bash
cargo build --release --locked
./target/release/vps-security --version
```

## Windows 上用 WSL 开发

项目可以留在 Windows 盘。先在 WSL 安装上面的构建依赖、rsync 和 util-linux。用普通用户，在项目根目录的 PowerShell 中运行以下命令。示例使用 Ubuntu-24.04，发行版名称可用 `wsl.exe -l -q` 查看。

```powershell
wsl.exe -d Ubuntu-24.04 -- bash scripts/wsl-dev.sh
wsl.exe -d Ubuntu-24.04 -- bash scripts/wsl-dev.sh cargo build --release --locked
wsl.exe -d Ubuntu-24.04 -- bash scripts/wsl-dev.sh cargo run --release --locked -- --version
```

第一行默认运行 `cargo test --locked`。每次运行时，脚本先把源码、清单、测试和文档单向同步到 Linux 用户目录下的 `~/.cache/vps-security/ws-*/source`，再在副本中运行命令。每个检出目录有独立的构建缓存。Git 历史、环境文件和 Windows 构建产物不会同步。

**编辑和提交仍在原目录完成。** 副本中的修改不会写回，下一次同步会覆盖。检查格式用 `cargo fmt --all --check`。此入口用于本地开发，VPS 安装仍按[安装指南](install.md)操作。

## SSH 端口切换的设计依据

- [OpenSSH 的 Port 指令](https://man.openbsd.org/sshd_config#Port)支持多端口监听。切换期间把同一套管理地址豁免、限速、自动封禁和入口规则应用到两个端口。
- 参考 [DevSec SSH Hardening 的配置校验](https://github.com/dev-sec/ansible-collection-hardening/blob/master/roles/ssh_hardening/tasks/hardening.yml)，用 `sshd -t` 和 `sshd -T` 验证配置。检查实际监听时，还要把内核套接字与主进程持有的文件描述符对应起来。
- [Ubuntu 的 socket 激活说明](https://discourse.ubuntu.com/t/sshd-now-uses-socket-based-activation-ubuntu-22-10-and-later/30189)解释了 `ssh.socket` 接管端口的情况。普通服务走重载，套接字模式重新生成并加载单元配置。确认时核验连接创建时间和服务器端口。
- [Fail2Ban 的封禁时间配置](https://github.com/fail2ban/fail2ban/blob/master/config/jail.conf)把递增和上限分开。这里的 30 天是自动封禁和手动临时封禁的产品设置。永久黑名单单独保存在策略中，无需续期。

## 在隔离 Linux 上验收

仅在可丢弃的测试机中运行。宿主机需 Rust、musl 工具链、Python 3、ShellCheck、nftables、iproute2、util-linux、netcat-openbsd 与 GNU time。流量测试会检查私有网络和挂载命名空间。安装器模拟测试以普通用户运行，需要 systemd，目标路径须未安装程序。

```bash
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
shellcheck scripts/*.sh tests/installer.sh tests/boot.sh tests/runtime.sh
bash tests/installer.sh
target="$(uname -m)-unknown-linux-musl"
rustup target add "$target"
CC=musl-gcc cargo build --release --locked --target "$target"
app="target/$target/release/vps-security"
sudo bash tests/traffic.sh "$app"
sudo bash tests/regression.sh "$app"
sudo env VPS_BENCH=1 bash tests/regression.sh "$app"
sudo env VPS_BENCH=1 VPS_MIXED=1 bash tests/regression.sh "$app"
```

菜单测试使用真实伪终端，核对按列连续的编号、窗口缩放、窄屏翻页、搜索、方向键、错误输入重试、全局范围确认、临时封禁与解封、策略文件保护和退出后终端恢复。Ubuntu 客机额外验证 SSH 会话中的菜单确认与撤销。

流量测试用独立客户端和服务端，通过 veth 发起真实 IPv4 和 IPv6 连接。数据是隔离的合成样例，不向公网中的示例地址发送探测。普通单元测试跳过的内核用例由 [CI 的 quality 作业](../.github/workflows/ci.yml) 在单独的空命名空间执行。

两种压测各有 10 万条记录，一种是 IPv6 主机地址，一种混合 IPv4、IPv6、主机、网段和 8 个入口。记录全量加载、状态、预览、逐项删除、巡检和并发深检时 200 次临时封禁。巡检峰值只反映单次子进程。比较版本时固定机器、磁盘、工具链和负载，交替跑至少五轮并保留原始 JSON。命名空间中的 tmpfs 数据不能作为真实云盘性能或长稳承诺。

## 整机与运行时

整机需要普通用户、QEMU、cloud-localds、SSH、curl 和网络。可传入第三个参数作为预先校验过的本地 qcow2 镜像绝对路径。只在临时客机里写系统、重启和卸载。

```bash
VPS_SMALL=1 bash tests/boot.sh "$app" ubuntu
VPS_RUNTIME=docker bash tests/boot.sh "$app" ubuntu
VPS_RUNTIME=podman bash tests/boot.sh "$app" ubuntu
```

Ubuntu、Debian 和 openSUSE 的整机测试还从两个转发端口验证 SSH 切换、错误端口确认拒绝、取消和切回 22。openSUSE 客机在 SELinux 强制模式下先验证未授权端口会被拒绝，再由测试环境单独授予目标端口 SSH 标签。Ubuntu 用真实终端操作菜单 09，低配客机额外验证切换中重启和无人确认超时。

客机验证初装、无效证明拒绝、文件冲突、重复运行、独立 SSH 确认、撤销、恢复进程重启后等待满 120 秒、未确认重启、限时名单、状态快照及卸载清理。开发构建没有发行签名，负例通过后只在客机内的安装器副本中替换验签调用。正式安装器没有跳过验签选项。1 核 512 MiB 客机还会实际加载含 10 万条手工记录的待确认策略，在确认倒计时中重启恢复进程，然后验证超时撤销。运行时场景额外安装 Docker 或 Podman，从发行版静态 BusyBox 创建临时镜像，用独立网络客户端测试两个发布端口。

## CI 与发布条件

| 作业 | 验证范围 |
| --- | --- |
| quality、audit | Rust、脚本、安装器、内核测试和依赖审计 |
| build | AMD64 和 ARM64 原生静态构建、流量、故障和两组性能数据 |
| distributions | 双架构容器矩阵，Debian 12/13、Ubuntu 22.04/24.04/26.04、openSUSE Leap 16.0/16.1 |
| systemd | x86_64 的 Debian、Ubuntu、openSUSE 及 ARM64 Ubuntu 客机。另测 1 核 512 MiB、Docker 和 Podman |

此表是配置范围。每项结果以对应提交的 CI 日志为准。容器共用宿主机内核，不替代整机测试。

[发布工作流](../.github/workflows/release.yml) 由版本标签触发。候选标签形如 `v4.0.0-rc.1`，只生成预发布，不作为最新正式版。正式标签须与 Cargo 版本一致。复用测试产物，签发构建证明并嵌入安装器，实际执行离线验签，生成 SPDX 清单和 SHA256SUMS。发布后检查不可变状态、回读附件、核对来源和公开下载地址。

发布前还要查看候选版两架构结果及低配长稳记录。出现入口串用、诊断与实际包处理不符、恢复失败、篡改外部资源、验签失败等情况时停止发布。
