# 构建与测试

[返回首页](../README.md) · [版本说明](releases/v6.1.0.md)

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

仅在可丢弃的测试机中运行。宿主机需 Rust、musl 工具链、Python 3.11 或更新版本、ShellCheck、nftables、iproute2、util-linux、netcat-openbsd 与 GNU time。流量测试会检查私有网络和挂载命名空间。回归测试在独立环境中检查 SSH 默认范围、AS31898 初始观察，以及未识别管理端口时的观察行为。安装器模拟测试以普通用户运行，需要 systemd，目标路径须未安装程序。

```bash
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
shellcheck scripts/*.sh tests/installer.sh tests/boot.sh tests/runtime.sh tests/ssh_keys.sh tests/container.sh
python3 -m compileall -q tests
bash tests/installer.sh
python3 tests/docs.py
target="$(uname -m)-unknown-linux-musl"
rustup target add "$target"
CC=musl-gcc cargo build --release --locked --target "$target"
app="target/$target/release/vps-security"
sudo python3 tests/web.py "$app"
sudo bash tests/traffic.sh "$app"
sudo bash tests/regression.sh "$app"
sudo env VPS_RULES=1000000 VPS_BENCH=1 bash tests/regression.sh "$app"
sudo env VPS_RULES=1000000 VPS_BENCH=1 VPS_MIXED=1 bash tests/regression.sh "$app"
```

菜单测试使用真实伪终端，核对按列连续的编号、窗口缩放、窄屏翻页、搜索、方向键、错误输入重试、全局范围确认、临时封禁与解封、策略文件保护和退出后终端恢复。Ubuntu 客机额外验证 SSH 会话中的菜单确认与撤销。

流量测试用独立客户端和服务端，通过 veth 发起真实 IPv4 和 IPv6 连接。先在仅保护 SSH 的模式下封禁同一个来源，核验模拟管理端口被拦截、本机网站和另一个 IP 上转发的同端口服务均可访问。随后明确切换到 Docker 范围，复测入口规则、临时信任和累计命中。数据是隔离的合成样例，不向公网中的示例地址发送探测。普通单元测试跳过的内核用例由 [CI 的 quality 作业](../.github/workflows/ci.yml) 在单独的空命名空间执行。

隔离环境连续 100 次只更新来源的抓取时间，比较刷新前后的 nftables 句柄、规则和计数器，确认相同内容不会重建表。内核测试还会让临时封禁的剩余时间比数据库记录多 15 秒，验证程序能检测并校正偏差，同时保留永久封禁。整机重启后检查启动服务的退出结果，避免后续自动重试掩盖首次恢复失败。

## 百万条规则测试

上面两次基准各加载 **1,000,000 条全局手工名单记录**。一组为 100 万个不同的 IPv6 主机地址，另一组各有 25 万个 IPv4 主机、IPv4 网段、IPv6 主机和 IPv6 网段，另设 8 个端口规则。这里统计的是名单成员，实际使用 nftables 集合匹配。真实报文测试另用 veth 验证 IPv4 和 IPv6 集合分区边界上的拦截、删除和恢复。

每种数据集执行以下检查。

1. 核验策略摘要、内核完整性和数据库中的实际条数，确认第 1,000,001 条会被拒绝。
2. 读取 100 次状态，测量预览、巡检以及巡检子进程的内存峰值。
3. 从第一条到最后一条跨分区抽取 100 个地址，逐条删除并在内核中复核，再加回每个地址并核验命中。测量 100 次手工封禁和解封，核对每次处置后的实际结果。
4. 执行深检并发的至少 200 次临时封禁，最后再做一次完整检查。

两种架构分别归档 `bench.json` 和 `bench-mixed.json`。Actions 摘要列出各数据集的应用时间、内存、样本数、中位数、P95 和 P99。设置 `VPS_RULES=100000` 可单独运行小样本。

共享运行器上的 CI 负责发现明显性能退化。除条数、操作正确性和样本数外，要求单条静态删除、添加、IP 查询、限时封禁与解封的 P95 各低于 500 毫秒，加载子进程峰值低于 512 MiB，巡检子进程峰值低于 64 MiB。同机优化的目标更严格，查询、解封和静态增删的 P95 目标为 100 毫秒以内，限时封禁为 15 毫秒以内。性能对比应固定机器、磁盘、工具链和背景负载，交替运行至少五轮并保留原始结果。

加载内存取本轮准备与加载所创建子进程 RSS 的最大值，巡检峰值来自单次 monitor。两者均不含进程总和、内核集合和磁盘缓存。首次导入、批量替换和历史快照需要额外内存和磁盘空间。另在 3 GiB 客机加载 100 万条、512 MiB 客机加载 10 万条，不由单次加载的 RSS 推断整机容量。

### 本地候选构建实测

[原始数据及候选二进制 SHA-256](benchmarks/v6.0.0-linux-amd64.json) 来自 WSL2 Ubuntu 24.04 的 AMD64 静态构建。使用隔离网络、真实 nftables 和 tmpfs。表中常用操作为各 100 次的 P95，首次应用为单次数据。另在 3 GiB Ubuntu 24.04 客机上验证了 100 万条配置落盘、末尾地址命中与确认超时撤销。

| 百万条输入 | 首次应用 | 加载子进程最高 RSS | 查 IP | 静态添加 | 静态删除 | 临时封禁 | 解封 |
|---|---:|---:|---:|---:|---:|---:|---:|
| IPv4/IPv6 混合，8 个服务 | 6.52 s | 225.5 MiB | 6.99 ms | 11.41 ms | 56.40 ms | 5.09 ms | 48.43 ms |
| IPv6 单地址 | 5.12 s | 232.5 MiB | 4.88 ms | 6.45 ms | 52.53 ms | 4.26 ms | 47.67 ms |

结果只描述这次测试。更新已生效的大表、需要远程确认的变更和索引压实会有额外开销。发行版镜像和整机测试分开报告，模拟流量通过不能替代特定生产业务的共存验证。

## 整机与运行时

整机需要普通用户、QEMU、cloud-localds、SSH、curl 和网络。可传入第三个参数作为预先校验过的本地 qcow2 镜像绝对路径。只在临时客机里写系统、重启和卸载。

为各发行版选择 `VPS_GUEST_VERSION`。省略变量时，默认使用 Ubuntu 24.04、Debian 13 或 openSUSE Leap 16.0。脚本从 [Ubuntu Cloud Images](https://cloud-images.ubuntu.com/)、[Debian Cloud Images](https://cloud.debian.org/images/cloud/) 或 [openSUSE Leap](https://download.opensuse.org/distribution/leap/) 下载镜像，核对对应的 SHA-256 或 SHA-512 并打印摘要。启动后还会检查客机的系统名称、版本和架构。

```bash
VPS_GUEST_VERSION=12 bash tests/boot.sh "$app" debian
VPS_GUEST_VERSION=16.1 bash tests/boot.sh "$app" opensuse
VPS_GUEST_VERSION=26.04 bash tests/boot.sh "$app" ubuntu
VPS_SMALL=1 bash tests/boot.sh "$app" ubuntu
VPS_LARGE=1 bash tests/boot.sh "$app" ubuntu
VPS_RUNTIME=docker bash tests/boot.sh "$app" ubuntu
VPS_RUNTIME=podman bash tests/boot.sh "$app" ubuntu
```

整机验收显式安装为主机模式，方便测试增设网站、转发服务与管理端口。实际一键安装默认只保护 SSH。Ubuntu AMD64 客机先切换为仅 SSH 模式，通过独立 SSH 会话确认，在管理会话运行 `tests/web.py` 的客机用例。测试通过 Unix 套接字配对、预览、封禁、解封、拒绝重放并退出，再切回主机模式并重新确认。浏览器和用户电脑端的 SSH 转发另需验证。两种原生架构的容器测试都用独立网络、只读挂载和 `NET_ADMIN` 权限运行，检查其他应用已有规则保持不变。

Ubuntu、Debian 和 openSUSE 的整机测试还从两个转发端口验证 SSH 切换、错误端口确认拒绝、取消和切回 22。openSUSE 客机在 SELinux 强制模式下先验证未授权端口会被拒绝，再由测试环境单独授予目标端口 SSH 标签。Ubuntu 用真实终端操作菜单 11，低配客机额外验证切换中重启和无人确认超时。

客机验证初装、无效证明拒绝、文件冲突、重复运行、独立 SSH 确认、撤销、恢复进程重启后等待满 120 秒、未确认重启、限时名单、状态快照及卸载清理。开发构建没有发行签名，负例通过后只在客机内的安装器副本中替换验签调用。正式安装器没有跳过验签选项。1 核 512 MiB 客机加载 10 万条名单。2 核 3 GiB 客机在虚拟磁盘上加载 999,998 个手工封禁地址和 2 条已确认的白名单，核对最后一个分区的地址命中。两者都在确认倒计时中重启恢复进程，等满 120 秒，再核验旧策略和内核规则恢复一致。运行时场景额外安装 Docker 或 Podman，从发行版静态 BusyBox 创建临时镜像，用独立网络客户端测试两个发布端口。

Ubuntu 和 Debian 客机还会验证公钥认证、拒绝原会话确认、禁止 Root、恢复和重置。两者还验证启用和单独撤销详细日志后仍只允许公钥登录。Ubuntu 校验空闲通道设置与撤销。Ubuntu AMD64 客机通过伪终端操作菜单 12，在临时网络命名空间里用一次性密钥验证多把密钥回退、首次使用提醒、监听重启和独立失败统计。`tests/ssh_keys.sh` 仅在这台一次性客机内运行。真实 nftables 封禁阈值由隔离内核测试输入合成日志核验。容器客机使用真实发布端口，通过发现结果预览、应用，再核验数据包。

## CI 与发布条件

[CI 工作流](../.github/workflows/ci.yml) 对 v6 分支、主分支、合并请求和标签执行同一套验证。分支更新自动取消已过时的检查，发布标签的验证不会被新提交打断。

| 作业 | 验证范围 |
| --- | --- |
| quality、audit | Rust 格式和静态检查、脚本、安装器、文档链接与编号、单元和内核测试、依赖审计 |
| build | AMD64 和 ARM64 原生静态构建、Web、真实网络流量、故障和两组百万条基准 |
| distributions | 10 个系统镜像 × 两种原生架构，共 20 个容器作业 |
| systemd | 6 种发行版本、10 个 AMD64 临时客机作业（含 SSH 凭据迁移与超时恢复）。暂时跳过 ARM64 整机 |

| 发行版 | 容器 | AMD64 整机 |
| --- | --- | --- |
| [Debian](https://github.com/docker-library/official-images/blob/master/library/debian) | 12、13、Forky | 12、13 |
| [Ubuntu](https://github.com/docker-library/official-images/blob/master/library/ubuntu) | 22.04、24.04、26.04、26.10 | 24.04、26.04 |
| [openSUSE Leap](https://hub.docker.com/r/opensuse/leap/tags) | 16.0、16.1 | 16.0、16.1 |
| [openSUSE Tumbleweed](https://hub.docker.com/r/opensuse/tumbleweed/tags) | latest | 未覆盖 |

Ubuntu 24.04 拆分为 512 MiB、3 GiB、Docker、Podman 四项。其余标准整机按 1 GiB 测试。容器共用宿主机内核，滚动和测试版本会变动，日志打印本次实际镜像摘要。此表是配置范围，支持情况以对应提交的实际测试结果为准。

[发布工作流](../.github/workflows/release.yml) 由版本标签触发。候选标签形如 `v6.1.0-rc.1`，只生成预发布，不作为最新正式版。正式标签须与 Cargo 版本一致。复用测试产物，签发构建证明并嵌入安装器，实际执行离线验签，生成 SPDX 清单和 SHA256SUMS。发布后检查不可变状态、回读附件、核对来源和公开下载地址。

常规发布前还要查看候选版两架构结果及低配长稳记录。出现入口串用、诊断与实际包处理不符、恢复失败、篡改外部资源、验签失败等情况时停止发布。
