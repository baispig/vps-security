#!/usr/bin/env bash
# Public bootstrap. The README pins the whole file to a Git commit.
# Release builds replace these four fields with the tested artifacts' identities.
set -euo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
repo=baispig/vps-security
tag=v3.1.0
commit=bfc7d74244734c4b91538bafcca1a41f86fba699
sha_x86_64=210902975c47ffd1a386ff81688fa8e7ae70bc20557e8cbf16f23eb68b2b445b
sha_aarch64=1e119d49e45090743f1f3bd508bbebfbc94c54723f19eec7ad0eb1e8b8028533
bin=/usr/local/sbin/vps-security
tmp='' stage='' prefix='' mode=host port='' binary=''
observe=0 offline=0 heal=0 verify=0 check=0 mode_set=0 upgrade=0

usage() {
  cat <<'HELP'
VPS Security 安装助手
  默认保护本机入站，启用 AS31898 和 Spamhaus DROP。新策略须在 120 秒内确认。
  --check                   只检查系统、架构和已有程序，不安装
  --observe                 只统计命中，暂不拦截
  --mode host|docker|podman|auto  容器模式额外保护 TCP DNAT 80 / 443
  --ssh-port 2222           指定服务器实际 SSH 端口，默认从 SSH 连接读取
  --offline                 初始化不取在线名单，单独使用时仍需下载程序
  --binary 文件路径         用本地正式二进制安装，同样强制校验 SHA-256
  --heal                    允许监控在满足条件时恢复丢失的表
  --verify                  额外核验 GitHub 构建证明，需已登录的新版 gh
  --help                    显示此帮助
重复运行保留已有策略。新版安装器可识别并升级官方 v3.0.0，不覆盖未知文件。请保留原 SSH 窗口和云控制台。
HELP
}
die() { printf '安装停止 · %s\n' "$*" >&2; exit 1; }
as_root() {
  if (( EUID == 0 )); then "$@"
  elif [[ -n ${SSH_CONNECTION:-} ]]; then sudo --preserve-env=SSH_CONNECTION -- "$@"
  else sudo -- "$@"
  fi
}
cleanup() {
  if [[ -n $tmp ]]; then
    rm -f -- "$tmp/$file" "$tmp/install.log" || true
    rmdir -- "$tmp" || true
  fi
  if [[ $stage == /usr/local/sbin/.vps-install.???????????? ]]; then
    as_root rm -f -- "$stage/program" || true
    as_root rmdir -- "$stage" || true
  fi
}
digest() {
  local sum
  sum=$(sha256sum -- "$1") || return 1
  [[ ${sum%% *} == "$expected" ]]
}
platform() {
  [[ $(uname -s) == Linux && -d /run/systemd/system ]] ||
    die '需要以 systemd 启动的 Linux VPS。请在宿主机上运行。'
  arch=$(uname -m)
  case "$arch" in
    x86_64) expected=$sha_x86_64 ;;
    aarch64) expected=$sha_aarch64 ;;
    *) die "架构 $arch 暂不支持，请使用 AMD64 或 ARM64。" ;;
  esac
  [[ $expected =~ ^[0-9a-f]{64}$ && $commit =~ ^[0-9a-f]{40}$ && $tag =~ ^v3\.[0-9]+\.[0-9]+$ ]] ||
    die '安装器版本信息不完整。请重新获取。'
  file="vps-security-$arch-linux-musl"
  for tool in sha256sum systemctl mktemp; do
    command -v "$tool" >/dev/null || die "缺少 $tool，请安装后重试。"
  done
  if (( EUID != 0 )); then
    command -v sudo >/dev/null || die '当前账号没有 sudo，请切换到 root 后重试。'
    prefix='sudo '
  fi
  if [[ -L $bin || ( -e $bin && ! -f $bin ) ]]; then
    die "$bin 路径异常，未覆盖。"
  fi
  if [[ -f $bin ]]; then
    if ! digest "$bin"; then
      local old
      old=$(sha256sum -- "$bin")
      case "$arch:${old%% *}" in
        x86_64:36ef30d7d9a223578ebee418faa578a6b5f06f32c11764a2197564777f896f0f|aarch64:303e1634c624f633ddeadf6bfdbada1c4b769a130295399413b6b4cf0a2f4415)
          [[ $tag != v3.0.0 ]] || die "版本或架构不匹配。"
          upgrade=1
          ;;
        *) die "已有其他版本或不同内容的 $bin。请核对来源，已安装新版可运行 ${prefix}$bin update。" ;;
      esac
    fi
    [[ -x $bin ]] || die "$bin 没有执行权限，请先检查文件权限。"
  elif [[ -z $binary ]]; then
    command -v curl >/dev/null || die '缺少 curl。请安装 curl 和 ca-certificates 后重试。'
  fi
}
provenance() {
  command -v gh >/dev/null || die '已指定 --verify，需要安装 GitHub CLI 并运行 gh auth login。'
  local locked
  locked=$(gh api "repos/$repo/releases/tags/$tag" --jq '.immutable and (.draft|not) and (.prerelease|not)') ||
    die '无法读取 GitHub 发布信息。请检查 gh auth status 和网络。'
  [[ $locked == true ]] || die '该版本不是锁定的正式版。'
  gh attestation verify "$1" --repo "$repo" --source-ref "refs/tags/$tag" \
    --source-digest "$commit" --signer-workflow "$repo/.github/workflows/release.yml" ||
    die '构建来源验证失败，未继续安装。请检查 gh 版本、登录和网络。'
}
dependencies() {
  if ! command -v nft >/dev/null; then
    printf '正在安装 nftables 及网络工具…\n'
    # shellcheck disable=SC1091
    . /etc/os-release
    case "$ID" in
      debian|ubuntu)
        as_root apt-get -o Acquire::Retries=3 -qq update </dev/null ||
          die 'apt 更新软件源失败。请检查网络和软件源，再重跑原命令。'
        as_root apt-get -y --no-install-recommends install nftables ca-certificates iproute2 </dev/null ||
          die 'apt 安装失败。请检查软件源和包管理器锁，再重跑原命令。' ;;
      opensuse*|suse)
        as_root zypper --non-interactive install --no-recommends nftables ca-certificates iproute2 </dev/null ||
          die 'zypper 安装失败。请检查软件源，再重跑原命令。' ;;
      *) die '请先安装 nftables 和 iproute2。' ;;
    esac
  fi
  as_root nft list tables >/dev/null ||
    die '无法读取 nftables。请检查主机内核、sudo 和 NET_ADMIN 权限，未写入防护规则。'
}
download() {
  if [[ -n $binary ]]; then
    echo '正在校验本地正式程序…'
    cp -- "$binary" "$tmp/$file" || die '无法读取本地程序。'
  else
    printf '正在下载 %s 的 %s 程序并校验 SHA-256…\n' "$tag" "$arch"
    curl -q -fsSL --proto '=https' --proto-redir '=https' --max-filesize 33554432 \
      --connect-timeout 12 --max-time 180 --retry 3 --retry-delay 2 \
      -o "$tmp/$file" "https://github.com/$repo/releases/download/$tag/$file" ||
      die '下载失败。请检查 GitHub 访问、DNS 和系统时间，再重跑原命令。'
  fi
  digest "$tmp/$file" || die '文件与固定的 SHA-256 不符，未运行下载的程序。'
  if (( verify )); then provenance "$tmp/$file"; fi
}
deploy() {
  local sum version
  # Copy into a root-only directory on the destination filesystem. Never
  # execute as root from a user-writable download directory or a noexec /tmp.
  if [[ ! -d /usr/local/sbin ]]; then as_root install -d -m 0755 /usr/local/sbin; fi
  stage=$(as_root mktemp -d /usr/local/sbin/.vps-install.XXXXXXXXXXXX) ||
    die '无法在 /usr/local/sbin 创建安装目录。请检查权限和可用空间。'
  [[ $stage =~ ^/usr/local/sbin/\.vps-install\.[A-Za-z0-9]{12}$ ]] || die '安装目录异常。'
  as_root install -m 0700 /dev/stdin "$stage/program" <"$tmp/$file"
  sum=$(as_root sha256sum "$stage/program")
  [[ ${sum%% *} == "$expected" ]] || die '提权后复核哈希失败，已停止。'
  version=$(as_root "$stage/program" --version)
  [[ $version == "vps-security ${tag#v}" ]] || die '版本不匹配。'
  if ! as_root "$stage/program" --json install >"$tmp/install.log" 2>&1; then
    cat "$tmp/install.log" >&2
    die '安装失败。请先检查上述冲突、旧版残留或 systemd 错误。'
  fi
}
show_scope() {
  local data=$1 kind ssh_port
  [[ $data =~ \"mode\":\"(host|docker|podman)\" ]] || return 0
  kind=${BASH_REMATCH[1]}
  [[ $data =~ \"ssh\":([0-9]+) ]] || return 0
  ssh_port=${BASH_REMATCH[1]}
  printf '当前模式 %s · SSH 端口 %s\n' "$kind" "$ssh_port"
  if [[ $data == *'"feed_count":0'* ]]; then
    echo '未启用在线名单，AS31898 和 DROP 均未加载。'
    if [[ $tag != v3.0.0 ]]; then printf '预览恢复来源  %s%s online\n' "$prefix" "$bin"; fi
  fi
  if (( mode_set )) && [[ $mode != "$kind" ]]; then
    printf '保留 %s 模式，未按 %s 重新配置。\n' "$kind" "$mode"
    if [[ $tag != v3.0.0 ]]; then printf '预览切换范围  %s%s scope %s\n' "$prefix" "$bin" "$mode"; fi
  fi
  if [[ $kind == host ]]; then echo '本机入站模式，未覆盖容器 DNAT 转发。'; fi
  if (( observe )) && [[ $data != *'"firewall":"observe"'* ]]; then
    printf '当前没有切换到观察模式。切换请用  %s%s observe on\n' "$prefix" "$bin"
  fi
  if [[ -n $port && $port != "$ssh_port" ]]; then echo "保留已有 SSH 端口，未改为 $port。"; fi
  if (( heal )) && [[ $data != *'"heal":true'* ]]; then echo '原有自动修复设置未改变。'; fi
  if (( offline )) && [[ $data != *'"feed_count":0'* ]]; then echo '原有在线来源未关闭。'; fi
}
show_pending() {
  local data=$1 code deadline seconds
  [[ $data =~ \"confirmation_code\":\"([0-9a-f]{12})\" ]] ||
    die "无法读取确认码。请执行 ${prefix}$bin status 查看。"
  code=${BASH_REMATCH[1]}
  [[ $data =~ \"pending_until\":([0-9]+) ]] || die '无法读取确认期限。'
  deadline=${BASH_REMATCH[1]}
  seconds=$((deadline - $(date +%s)))
  (( seconds > 0 )) || die "确认已超时。请执行 ${prefix}$bin status 查看回滚结果。"
  if [[ $data == *'"firewall":"observe"'* ]]; then
    printf '当前仅观察，不拦截。确认后可用 %s%s observe off 开启拦截。\n' "$prefix" "$bin"
  elif [[ $data == *'"firewall":"enforce"'* ]]; then
    echo '拦截规则已临时生效，未确认将回滚。'
  else
    die "防火墙状态异常，请先运行 ${prefix}$bin cancel 并检查。"
  fi
  printf '\n还剩约 %s 秒。保留当前窗口，新建独立 SSH 连接后复制执行\n\n  %s%s confirm %s && %s%s health\n\n' \
    "$seconds" "$prefix" "$bin" "$code" "$prefix" "$bin"
  printf '通过本地控制台发起的变更可在控制台确认。撤销请执行\n  %s%s cancel\n' "$prefix" "$bin"
}
status() {
  state=$(as_root "$bin" --json status) ||
    die "无法读取状态，未重置策略。请执行 ${prefix}$bin health。"
  show_scope "$state"
}
main() {
  while (( $# )); do
    case "$1" in
      --help|-h) usage; return ;;
      --check) check=1 ;;
      --verify) verify=1 ;;
      --observe) observe=1 ;;
      --offline) offline=1 ;;
      --heal) heal=1 ;;
      --binary)
        binary=${2:-}
        [[ -f $binary && -r $binary ]] || die '请提供可读取的本地正式程序文件。'
        shift ;;
      --mode)
        mode=${2:-}
        mode_set=1
        case "$mode" in host|docker|podman|auto) ;; *) die '请指定 --mode host、docker、podman 或 auto。' ;; esac
        shift ;;
      --ssh-port)
        port=${2:-}
        [[ $port =~ ^[1-9][0-9]{0,4}$ && $port -le 65535 ]] || die 'SSH 端口需为 1 到 65535。'
        shift ;;
      *) die "未知参数 $1。用 --help 查看选项。" ;;
    esac
    shift
  done
  platform
  printf 'VPS Security %s · %s\n' "$tag" "$arch"
  local suggested=host
  if [[ -S /run/docker.sock ]]; then suggested=docker
  elif [[ -S /run/podman/podman.sock ]]; then suggested=podman; fi
  if [[ $mode == auto ]]; then mode=$suggested; fi
  if [[ $suggested != host && $mode == host ]]; then
    printf '检测到 %s，默认只防护本机。首次安装可指定 --mode %s。\n' "$suggested" "$suggested"
  fi
  if systemctl is-active --quiet firewalld.service || systemctl is-active --quiet ufw.service; then
    echo '检测到其他防火墙服务。保留现有服务，请核对入站范围。'
  fi
  if (( check )); then
    if (( verify )); then die '--check 只做本地检查。请单独使用 --verify 核验来源。'; fi
    if (( upgrade )); then echo '检测到可升级的官方 v3.0.0。'
    elif [[ -f $bin ]]; then echo '本机已安装相同版本。'
    elif [[ -n $binary ]]; then digest "$binary" || die '本地文件 SHA-256 不符。'; echo '本地程序校验通过。'
    else echo '架构受支持，尚未测试网络或下载。'; fi
    if ! command -v nft >/dev/null; then echo '正式安装时会补装 nftables。'; fi
    echo '基础检查完成，未验证内核权限，未修改系统。'
    return
  fi
  if (( upgrade )); then
    printf '升级 v3.0.0 到 %s，保留现有策略和上一版程序。\n' "$tag"
    tmp=$(mktemp -d)
    trap cleanup EXIT
    download
    dependencies
    deploy
  fi
  if [[ -f $bin ]]; then
    if (( verify )); then provenance "$bin"; fi
    status
    if [[ $state == *'"configured":true'* ]]; then
      if (( ! upgrade )); then echo '已安装。保留原配置，未下载、重装或重启服务。'; fi
      if [[ $state == *'"confirmation_code":"'* ]]; then show_pending "$state"; return; fi
      if ! as_root "$bin" --json health >/dev/null; then
        as_root "$bin" health || true
        die "防护核验未通过，保留现有配置。请检查上方异常或运行 ${prefix}$bin health。"
      fi
      case "$state" in
        *'"firewall":"observe"'*) printf '当前仅观察。开启拦截请运行 %s%s observe off\n' "$prefix" "$bin" ;;
        *'"firewall":"enforce"'*) echo '当前规则已核验，处于拦截模式。' ;;
        *) die "防火墙状态异常。请先运行 ${prefix}$bin health。" ;;
      esac
      printf '管理菜单  %s%s menu\n健康检查  %s%s health\n' "$prefix" "$bin" "$prefix" "$bin"
      return
    fi
    [[ $state == *'"configured":false'* ]] || die '状态无法识别，未重置策略。'
    echo '程序已安装，继续初始化。'
    dependencies
  else
    tmp=$(mktemp -d) || die '无法创建临时目录。请检查磁盘和 TMPDIR。'
    trap cleanup EXIT
    download
    dependencies
    printf '正在安装程序和 systemd 服务…\n'
    deploy
  fi
  local args=(init --safe --mode "$mode")
  if (( observe )); then echo '即将启用观察模式，不会拦截流量。'
  else echo '即将启用入站拦截。请保留 SSH 窗口，未确认会自动回滚。'; fi
  if (( observe )); then args+=(--observe); fi
  if (( heal )); then args+=(--heal); fi
  if [[ -n $port ]]; then args+=(--ssh-port "$port"); fi
  if [[ $mode == docker || $mode == podman ]]; then echo '容器转发默认只覆盖 TCP DNAT 80、443。'; fi
  if (( offline )); then
    args+=(--offline)
    echo '正在初始化，不启用在线名单。'
  else
    echo '正在获取 AS31898 和 Spamhaus DROP 双栈名单…'
  fi
  as_root "$bin" --json "${args[@]}" </dev/null >/dev/null ||
    die "程序已安装，初始化未完成。请检查上方错误和 ${prefix}$bin status，修复后重跑原命令。"
  status
  show_pending "$state"
}

# Only invoke after Bash has received all function definitions.
main "$@"
