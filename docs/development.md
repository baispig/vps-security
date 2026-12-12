# 构建与测试

[返回首页](../README.md) · [开发版说明](releases/v3.1.0.md)

## 构建当前源码

在 Linux 安装 Rust 1.91.1、C 编译器和系统 CA。在已核对来源的仓库根目录运行以下命令。

```bash
cargo build --release --locked
./target/release/vps-security --version
```

## 在测试机启用

需要 systemd、nftables 和 iproute2。下面的安装命令将写入程序并启用服务。已有 v3 策略会保留，不需要再次初始化。

```bash
sudo ./target/release/vps-security install
```

只在新主机运行下面的初始化命令。保留原 SSH，按终端提示在独立连接中确认。

```bash
sudo --preserve-env=SSH_CONNECTION /usr/local/sbin/vps-security init --safe
```

本地构建的哈希通常不同于正式发布文件。正式安装器不会覆盖未知二进制文件。

## 验证与 CI

```bash
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --locked --release
bash tests/installer.sh
sudo bash tests/traffic.sh target/release/vps-security
sudo bash tests/regression.sh target/release/vps-security
sudo env VPS_BENCH=1 bash tests/regression.sh target/release/vps-security
bash tests/boot.sh target/release/vps-security ubuntu
```

在可丢弃的 Linux 测试机运行。流量和故障测试使用独立命名空间，需 root、unshare、nft、iproute2、netcat-openbsd、Python 3、GNU time。安装器测试以普通用户运行，模拟验证失败并拦截提权。整机测试需普通用户、QEMU、cloud-localds、SSH、curl 和可用网络，参数可选 `debian`、`ubuntu` 或 `opensuse`。它只在临时客机中安装、重启和卸载。

[CI](../.github/workflows/ci.yml) 包含 Rust 质量检查、依赖审计、AMD64 与 ARM64 原生构建、双栈流量、故障注入及性能数据。容器覆盖 Debian 12/13、Ubuntu 22.04/24.04/26.04、openSUSE Leap 16.0/16.1。另用三种 x86_64 系统镜像验证 systemd 和远程回滚。压测使用 10 万个合成 IPv6 地址、并发深检及 200 次临时封禁，输出 JSON。云盘、CPU 配额和内核版本均会影响结果。

[发布工作流](../.github/workflows/release.yml) 仅由版本标签触发，复用通过测试的二进制，生成 SPDX SBOM、校验清单及构建来源证明。详见 [v3.1.0 变更](releases/v3.1.0.md)和 [v3.0.0 说明](releases/v3.0.0.md)。

## 如何复测版本切换

`tests/boot.sh` 的第三个参数可传入已核验的客机镜像绝对路径。第四个参数可传入官方 v3.0.0 AMD64 文件。脚本校验旧文件后，在临时客机里验证规则异常时自动恢复、正常升级和程序回退。每次提交的常规测试无需下载旧版。

`tests/fixtures/v3.0.0.sigstore.json` 是本项目公开发布工作流的实际构建证明。单元测试使用内置公共信任根离线验签，并验证错误架构、错误提交、错误标签、错误摘要和被修改的签名会被拒绝。
