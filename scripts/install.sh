#!/usr/bin/env bash
# Build template. Only use the rendered, immutable release attachment.
# Release builds replace these fields with the tested artifacts' identities.
set -euo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
repo=baispig/vps-security
tag=v6.0.0
commit=UNSET
proof=UNSET
sha_x86_64=UNSET
sha_aarch64=UNSET
bin=/usr/local/sbin/vps-security
tmp='' stage='' prefix='' mode=ssh port='' binary=''
observe=0 offline=0 heal=0 no_auto_ban=0 check=0 mode_set=0

usage() {
  cat <<'HELP'
VPS Security 安装助手
  默认只保护 SSH，AS31898 先观察，Spamhaus DROP 拦截。新策略须在 120 秒内确认。
  --check                   只检查系统、架构和已有程序，不安装
  --observe                 只统计命中，暂不拦截
  --mode ssh|host|docker|podman|auto  容器模式额外保护 TCP DNAT 80 / 443
  --ssh-port 2222           指定服务器实际 SSH 端口，默认从 SSH 连接读取
  --no-auto-ban             暂停 SSH 自动封禁，保留限速，适合共享登录出口
  --offline                 初始化不取在线名单，单独使用时仍需下载程序
  --binary 文件路径         用本地正式二进制安装，同样强制校验 SHA-256
  --heal                    允许监控在满足条件时恢复丢失的表
  --help                    显示此帮助
重复运行保留已有策略。不覆盖任何其他程序。请保留原 SSH 窗口和云控制台。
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
  [[ $expected =~ ^[0-9a-f]{64}$ && $commit =~ ^[0-9a-f]{40}$ && $tag =~ ^v6\.[0-9]+\.[0-9]+(-rc\.[1-9][0-9]*)?$ ]] ||
    die '这是未生成的安装模板。请使用正式发布的 install.sh。'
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
    digest "$bin" || die "目标路径 $bin 已被其他程序或不同构建占用，未覆盖。"
    [[ -x $bin ]] || die "$bin 没有执行权限，请先检查文件权限。"
  elif [[ -z $binary ]]; then
    command -v curl >/dev/null || die '缺少 curl。请安装 curl 和 ca-certificates 后重试。'
  fi
}
verify_build() {
  # The bootstrap pins the SHA-256 of the staged verifier itself.
  printf '%s' "$proof" | as_root "$1" verify-build "$tag" "$commit" ||
    die 'Sigstore 构建证明核验失败，未安装。请从正式发布页重新获取安装器。'
  echo '已核验构建来源、提交和本机架构。'
}
dependencies() {
  if ! command -v nft >/dev/null || ! command -v ip >/dev/null || [[ ! -s /etc/ssl/certs/ca-certificates.crt && ! -s /etc/ssl/ca-bundle.pem && ! -s /var/lib/ca-certificates/ca-bundle.pem ]]; then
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
}
deploy() {
  local sum version base=${tag%-rc.*}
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
  [[ $version == "vps-security ${base#v}" ]] || die '版本不匹配。'
  verify_build "$stage/program"
  if ! as_root "$stage/program" --json install >"$tmp/install.log" 2>&1; then
    cat "$tmp/install.log" >&2
    die '安装失败。请先检查上述冲突、文件归属或 systemd 错误。'
  fi
}
show_scope() {
  local data=$1 kind ssh_port
  [[ $data =~ \"mode\":\"(ssh|host|docker|podman)\" ]] || return 0
  kind=${BASH_REMATCH[1]}
  [[ $data =~ \"ssh\":([0-9]+) ]] || return 0
  ssh_port=${BASH_REMATCH[1]}
  printf '当前模式 %s · SSH 端口 %s\n' "$kind" "$ssh_port"
  if [[ $data == *'"feed_count":0'* ]]; then
    echo '未启用在线名单，AS31898 和 DROP 均未加载。'
    printf '预览恢复来源  %s%s online\n' "$prefix" "$bin"
  fi
  if (( mode_set )) && [[ $mode != "$kind" ]]; then
    printf '保留 %s 模式，未按 %s 重新配置。\n' "$kind" "$mode"
    printf '预览切换范围  %s%s scope %s\n' "$prefix" "$bin" "$mode"
  fi
  if [[ $kind == ssh ]]; then echo "仅保护本机 SSH，不接管网站和容器入口。"; fi
  if [[ $kind == host ]]; then echo '本机入站模式，未覆盖容器 DNAT 转发。'; fi
  if (( observe )) && [[ $data != *'"firewall":"observe"'* ]]; then
    printf '当前没有切换到观察模式。切换请用  %s%s observe on --commit\n' "$prefix" "$bin"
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
    printf '当前仅观察，不拦截。确认后可用 %s%s observe off --commit 开启拦截。\n' "$prefix" "$bin"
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
      --observe) observe=1 ;;
      --no-auto-ban) no_auto_ban=1 ;;
      --offline) offline=1 ;;
      --heal) heal=1 ;;
      --binary)
        binary=${2:-}
        [[ -f $binary && -r $binary ]] || die '请提供可读取的本地正式程序文件。'
        shift ;;
      --mode)
        mode=${2:-}
        mode_set=1
        case "$mode" in ssh|host|docker|podman|auto) ;; *) die '请指定 --mode ssh、host、docker、podman 或 auto。' ;; esac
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
    if [[ -f $bin ]]; then echo '本机已安装相同版本。'
    elif [[ -n $binary ]]; then digest "$binary" || die '本地文件 SHA-256 不符。'; echo '本地程序校验通过。'
    else echo '架构受支持，尚未测试网络或下载。'; fi
    if ! command -v nft >/dev/null; then echo '正式安装时会补装 nftables。'; fi
    echo '基础检查完成，未验证内核权限，未修改系统。'
    return
  fi
  if [[ -f $bin ]]; then
    verify_build "$bin"
    status
    if [[ $state == *'"interrupted_install":true'* ]]; then
      echo '发现未完成的安装，先恢复并重新校验。'
      as_root "$bin" --json install >/dev/null
      verify_build "$bin"
      status
    fi
    if [[ $state == *'"configured":true'* ]]; then
      echo '已安装。保留原配置，未下载、重装或重启服务。'
      if [[ $state == *'"confirmation_code":"'* ]]; then show_pending "$state"; return; fi
      if ! as_root "$bin" --json health >/dev/null; then
        as_root "$bin" health || true
        die "防护核验未通过，保留现有配置。请检查上方异常或运行 ${prefix}$bin health。"
      fi
      case "$state" in
        *'"firewall":"observe"'*) printf '当前仅观察。开启拦截请运行 %s%s observe off --commit\n' "$prefix" "$bin" ;;
        *'"firewall":"enforce"'*) echo '当前规则已核验，处于拦截模式。' ;;
        *) die "防火墙状态异常。请先运行 ${prefix}$bin health。" ;;
      esac
      if [[ $state == *'"guard":false'* ]]; then echo '已有 SSH 自动封禁未开启，可在菜单 10 选择推荐设置。'; fi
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
  if [[ $mode == ssh ]]; then echo "仅保护本机 SSH，不接管网站和容器入口。"; fi
  local args=(init --safe --mode "$mode")
  if (( observe )); then echo '即将启用观察模式，不会拦截流量。'
  else echo '即将启用入站拦截。请保留 SSH 窗口，未确认会自动回滚。'; fi
  if (( observe )); then args+=(--observe); fi
  if (( no_auto_ban )); then
    args+=(--no-auto-ban)
    echo 'SSH 自动封禁已暂停，保留限速。以后可在菜单 10 开启。'
  elif (( observe )); then
    echo 'SSH 仅观察，暂不封禁。菜单 10 查看规则，菜单 20 切换全局模式。'
  else
    echo 'SSH 限速和自动封禁将在确认后启用。10 分钟失败 5 次或 24 小时失败 12 次即触发。'
    echo '90 天内第 5 次处罚起永久封禁单 IP。共享出口建议先核对管理地址，菜单 10 可调整。'
  fi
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
    die "程序已安装，防护尚未确认生效。请检查上方错误和 ${prefix}$bin status，修复后重跑原命令。"
  status
  show_pending "$state"
}

# Only invoke after Bash has received all function definitions.
main "$@"
