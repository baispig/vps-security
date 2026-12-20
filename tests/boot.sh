#!/usr/bin/env bash
# Disposable cloud-init guest. Never install on the runner or share its network.
set -euo pipefail
[[ $EUID != 0 ]] || { echo "Run as an ordinary user"; exit 1; }
bin=$(realpath "$1")
menu_script=$(realpath "$(dirname "$0")/menu_ssh.py")
web_script=$(realpath "$(dirname "$0")/web.py")
key_script=$(realpath "$(dirname "$0")/ssh_keys.sh")
runtime_script=$(realpath "$(dirname "$0")/runtime.sh")
installer=$(realpath "$(dirname "$0")/../scripts/install.sh")
distro=$2
arch=${VPS_GUEST_ARCH:-$(uname -m)}
case "$arch" in
 x86_64) machine=(-machine q35); suffix=amd64 ;;
 aarch64) machine=(-machine virt -bios /usr/share/qemu-efi-aarch64/QEMU_EFI.fd); suffix=arm64; [[ "$distro" == ubuntu ]] ;;
 *) exit 2;;
esac
case "$distro:${VPS_GUEST_VERSION:-}" in
  ubuntu:|ubuntu:24.04) release=24.04; codename=noble ;;
  ubuntu:26.04) release=26.04; codename=resolute ;;
  debian:12) release=12; codename=bookworm ;;
  debian:|debian:13) release=13; codename=trixie ;;
  opensuse:|opensuse:16.0) release=16.0 ;;
  opensuse:16.1) release=16.1 ;;
  *) echo "Unknown guest release" >&2; exit 2 ;;
esac
local_image=${3:-}
lab=$(mktemp -d)
cd "$lab"
cleanup(){
  if [[ $? != 0 && -n ${vm:-} ]];then
    tail -15 console.log || true
    guest 'sudo journalctl -b -u ssh.service -u sshd.service -u vps-security-v6-boot.service -u nftables.service -u firewalld.service --no-pager |tail -40; sudo systemctl --failed --no-pager; sudo nft list tables' || true
  fi
  if [[ -n ${vm:-} ]]; then kill "$vm" 2>/dev/null || true;wait "$vm" || true;fi
  rm -f -- key key.pub hosts hosts.old user-data meta-data port port2 sums root.img seed.img console.log base.img
  rm -f -- original original.pub spare spare.pub phone phone.pub laptop laptop.pub pw askpass
  rmdir "$lab"
}
trap cleanup EXIT
trap 'echo "Guest test failed at line $LINENO (exit $?)" >&2' ERR
umask 077
if [[ -z $local_image ]];then
case "$distro" in
  ubuntu) url=https://cloud-images.ubuntu.com/$codename/current; image=$codename-server-cloudimg-$suffix.img; algo=sha256; sums=SHA256SUMS;;
  debian) url=https://cloud.debian.org/images/cloud/$codename/latest; image=debian-$release-genericcloud-amd64.qcow2;algo=sha512;sums=SHA512SUMS;;
  opensuse) url=https://download.opensuse.org/distribution/leap/$release/appliances; image=Leap-$release-Minimal-VM.x86_64-Cloud.qcow2;algo=sha256;sums=$image.sha256;;
  *) exit 2;;
esac
fetch(){ curl -4 --retry-all-errors --retry 3 --max-time 400 -fLsS --proto '=https' --proto-redir '=https' "$url/$1" -o "$2"; }
fetch "$sums" sums
sum=$(awk -v f="$image" '$2==f || $2=="*"f {print $1}' sums)
[[ "$sum" =~ ^[a-f0-9]{64,128}$ ]]
echo "Guest image $image $algo $sum"
fetch "$image" base.img
echo "$sum  base.img" | "${algo}sum" --check --strict
else
  # Optional pre-verified local base image for repeat runs.
  [[ "$local_image" = /* && -f "$local_image" ]]
  ln -s "$local_image" base.img
fi
ssh-keygen -q -t ed25519 -f key -N ''
cat >user-data <<EOF
#cloud-config
users:
  - name: lab
    lock_passwd: true
    shell: /bin/bash
    sudo: ALL=(ALL) NOPASSWD:ALL
    ssh_authorized_keys:
      - $(cat key.pub)
ssh_pwauth: false
ssh_genkeytypes: [ed25519]
disable_root: true
package_update: false
package_upgrade: false
EOF
echo 'instance-id: vps-security-600' > meta-data
cloud-localds seed.img user-data meta-data
qemu-img create -q -f qcow2 -F qcow2 -b "$lab/base.img" root.img 7G
python3 - <<'PY' >port
import socket
s=socket.socket()
s.bind(('127.0.0.1',0))
print(s.getsockname()[1])
extra=socket.socket()
extra.bind(('127.0.0.1',0))
with open('port2','w') as f:
    print(extra.getsockname()[1],file=f)
PY

guest(){ ssh -F /dev/null -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$lab/hosts" -o ConnectTimeout="$connect_timeout" -o ServerAliveInterval=15 -o ServerAliveCountMax=4 -o KexAlgorithms=curve25519-sha256 -o LogLevel=INFO -i "$lab/key" -p "$(cat "$lab/${listener:-port}")" lab@127.0.0.1 "$@"; }
cpus=2 ram=1024
boot_timeout=720 connect_timeout=5
accel=(-accel tcg -cpu max)
if [[ $arch == "$(uname -m)" && -r /dev/kvm && -w /dev/kvm ]];then
  accel=(-accel kvm -cpu host)
elif [[ $arch == aarch64 ]];then
  # Two TCG threads keep cloud-init and systemd device discovery responsive.
  # Leave the 120 s policy deadline untouched.
  accel=(-accel tcg -cpu cortex-a72)
  cpus=2 ram=2048
  boot_timeout=1200 connect_timeout=45
fi
if [[ ${VPS_LARGE:-0} == 1 ]]; then ram=3072; fi
if [[ ${VPS_SMALL:-0} == 1 ]]; then cpus=1 ram=512; fi
# These guests boot from the verified disk. A PXE option ROM is optional in
# QEMU packages and is not needed for the two loopback SSH forwards.
echo "QEMU $arch ${accel[*]} cpus=$cpus ram=${ram}MiB"
"qemu-system-$arch" "${accel[@]}" "${machine[@]}" -smp "$cpus" -m "$ram" -display none -monitor none \
  -serial file:console.log -device virtio-net-pci,netdev=ssh,romfile= \
  -netdev "user,id=ssh,hostfwd=tcp:127.0.0.1:$(cat port)-:22,hostfwd=tcp:127.0.0.1:$(cat port2)-:22442" \
  -drive file=root.img,format=qcow2,if=virtio -drive file=seed.img,format=raw,if=virtio,readonly=on &
vm=$!
wait_boot(){
  local start=$SECONDS next=$((SECONDS+60))
  while (( SECONDS - start < boot_timeout )); do
    kill -0 "$vm" || break
    if id=$(guest 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null) && [[ -n "$id" && "$id" != "$1" ]];then
      echo "Guest ready after $((SECONDS-start))s"
      return
    fi
    if (( SECONDS >= next ));then
      echo "Waiting for guest SSH ($((SECONDS-start))s)"
      next=$((SECONDS+60))
    fi
    sleep 3
  done
  tail -60 console.log
  exit 1
}
wait_boot ""
previous=$id
guest 'cat >vps && chmod 700 vps' < "$bin"
if [[ $distro == ubuntu ]];then guest 'cat >menu_ssh.py' < "$menu_script";fi

# Bind the installer fixture to this build. The guest must validate its local copy.
hash=$(sha256sum < "$bin")
# GitHub artifact downloads do not preserve the executable bit. Probe the
# executable copy in the guest, exactly where it will be installed.
version=$(guest './vps --version')
[[ $version =~ ^vps-security[[:space:]]6[.][0-9]+[.][0-9]+$ ]]
# Local binaries have no release signature. Exercise the fail-closed path
# first, then stub only that call in the disposable offline test installer.
sed -e "s/^commit=.*/commit=1111111111111111111111111111111111111111/" -e "s/^tag=.*/tag=v${version#* }/" -e "s/^sha_$arch=.*/sha_$arch=${hash%% *}/" "$installer" | guest 'cat >installer'
guest "bash -se -- $arch $distro $release" <<'GUEST'
set -euo pipefail
echo "Guest architecture $(uname -m)"
test "$(uname -m)" = "$1"
source /etc/os-release
echo "$PRETTY_NAME"
[[ $ID == "$2" || ( $2 == opensuse && $ID == opensuse-leap ) ]]
test "$VERSION_ID" = "$3"
sudo cloud-init status --wait || [[ $? == 2 ]]
v(){ sudo --preserve-env=SSH_CONNECTION /usr/local/sbin/vps-security --json "$@"; }
bash installer --check --binary ./vps
test ! -e /usr/local/sbin/vps-security
if bash installer --binary ./vps --offline >invalid-proof 2>&1; then exit 1; fi
grep -q Sigstore invalid-proof
test ! -e /usr/local/sbin/vps-security
sed -i 's/^  *verify_build ".*/  :/' installer
# Conflicts must stop before any unrelated unit is touched.
test ! -e /etc/systemd/system/vps-security-v6-boot.service
echo isolated-foreign-marker | sudo tee /etc/systemd/system/vps-security-v6-boot.service >/dev/null
if bash installer --binary ./vps --offline >conflict 2>&1;then exit 1;fi
grep -Eq 'unmanaged|已存在' conflict
grep -Fxq isolated-foreign-marker /etc/systemd/system/vps-security-v6-boot.service
sudo rm -- /etc/systemd/system/vps-security-v6-boot.service
test ! -e /usr/local/sbin/vps-security
bash installer --binary ./vps --offline --mode host >pending
sed -nE 's/.* confirm ([0-9a-f]{12}) .*/\1/p' pending >code
[[ -s code ]]
if v confirm "$(cat code)";then exit 1;fi
if [[ -f menu_ssh.py ]];then sudo --preserve-env=SSH_CONNECTION python3 menu_ssh.py reject;fi
bash installer >repeat
grep -q " confirm $(cat code) " repeat
GUEST
guest 'bash -se' <<'GUEST'
set -euo pipefail
v(){ sudo --preserve-env=SSH_CONNECTION /usr/local/sbin/vps-security --json "$@"; }
if v confirm invalid;then exit 1;fi
if [[ -f menu_ssh.py ]];then
  sudo --preserve-env=SSH_CONNECTION python3 menu_ssh.py confirm
else
  v confirm "$(cat code)"
fi
v health
v defense | grep '"journal_active":true' | grep '"guard":true' | grep '"rate":true' | grep '"slow":"block"' | grep '"permanent_after":5'
echo "PASS recommended SSH defense with live journal service"
pid=$(sudo systemctl show -p MainPID vps-security-v6-journal.service)
bash installer --mode docker --observe >repeat
grep -q 'scope docker' repeat
grep -q 'observe on' repeat
test "$pid" = "$(sudo systemctl show -p MainPID vps-security-v6-journal.service)"
v status |grep '"mode":"host"' |grep '"generation":1'
GUEST
# The temporary guest starts with no custom services or list entries. Make
# each change and its confirmation over two independent SSH transports.
if [[ $distro == ubuntu && $arch == x86_64 ]];then
  guest 'cat >web.py' < "$web_script"
  web_scope(){
    guest "bash -se -- $1" <<'GUEST'
set -euo pipefail
v(){ sudo --preserve-env=SSH_CONNECTION /usr/local/sbin/vps-security --json "$@"; }
v scope "$1" --commit | grep '"pending":true' | sed -nE 's/.*"confirmation_code":"([0-9a-f]{12})".*/\1/p' >web-code
test -s web-code
GUEST
    guest "bash -se -- $1" <<'GUEST'
set -euo pipefail
v(){ sudo --preserve-env=SSH_CONNECTION /usr/local/sbin/vps-security --json "$@"; }
v confirm "$(cat web-code)"
rm -f -- web-code
v status | grep -F "\"mode\":\"$1\"" | grep '"pending_until":null' | grep '"firewall":"enforce"'
v health | grep '"ok":true'
GUEST
  }
  web_scope ssh
  guest 'bash -se' <<'GUEST'
set -euo pipefail
test "$(cat /var/lib/cloud/data/instance-id)" = vps-security-600
test ! -e /run/vps6-guest-lab
sudo install -m 0600 /dev/null /run/vps6-guest-lab
trap 'sudo rm -f -- /run/vps6-guest-lab' EXIT
sudo --preserve-env=SSH_CONNECTION python3 web.py /usr/local/sbin/vps-security --guest
GUEST
  web_scope host
fi
guest "bash -se -- $ram" <<'GUEST'
set -euo pipefail
v(){ sudo --preserve-env=SSH_CONNECTION /usr/local/sbin/vps-security --json "$@"; }
v list allow add 192.0.2.29,192.0.2.30 | grep '"pending":false'
v list block add 198.51.100.22 198.51.100.23 | grep '"pending":true'
if [[ -f menu_ssh.py ]];then
  sudo --preserve-env=SSH_CONNECTION python3 menu_ssh.py cancel
else
  v cancel
fi
v check 198.51.100.23 | grep '"decision":"no-match"'
if [[ $1 == 512 || $1 == 3072 ]];then
  # Two confirmed allow entries are included in the policy limit.
  records=1000000
  if [[ $1 == 512 ]];then records=100000;fi
  v export > current.toml
  python3 - "$records" <<'PY'
import sys
from pathlib import Path
current=Path("current.toml").read_text()
assert "block = []" in current
block=",\n".join(f'"2001:db8:ee::{i//32768:x}:{(2*i)%65536:x}/128"' for i in range(int(sys.argv[1])-2))
Path("large.toml").write_text(current.replace("block = []", "block = [\n"+block+"\n]")+
    '\n[[services]]\nentry = "host/udp/443"\nobserve = true\n')
PY
  digest=$(v plan large.toml | python3 -c 'import json,sys; print(json.load(sys.stdin)["policy_digest"])')
  v apply large.toml --commit --digest "$digest" |grep '"pending":true'
  if [[ $records == 1000000 ]];then
    # Last non-adjacent address of the injected set, in the last partition.
    v check 2001:db8:ee::1e:847a --port 443 |grep '"reason":"global-block"'
  fi
  echo "PASS $records entries staged on disk / $1 MiB guest"
else
  v service host/udp/443 --observe on --commit |grep '"pending":true'
fi
v check 192.0.2.51 --udp |grep '"observe":true'
sudo systemctl restart vps-security-v6-recovery.service --no-block
for _ in {1..48}; do
  if v status |grep -q '"pending_until":null'; then break; fi
  sleep 3
done
v status |grep rolled_back |grep '"pending_until":null'
v service |grep '"services":\[\]'
v health |grep '"ok":true'
echo "PASS real SSH timeout after recovery worker restart"
v list block add 192.0.2.77 --entry host/tcp/22 --safe |grep '"pending":true'
GUEST
guest 'bash -se' <<'GUEST'
set -euo pipefail
v(){ sudo --preserve-env=SSH_CONNECTION /usr/local/sbin/vps-security --json "$@"; }
if [[ -f menu_ssh.py ]];then
  sudo --preserve-env=SSH_CONNECTION python3 menu_ssh.py confirm
else
  v confirm "$(v status | sed -nE 's/.*"confirmation_code":"([0-9a-f]{12})".*/\1/p')"
fi
v ban 192.0.2.88 --for 30m
v list block add 192.0.2.22 --safe |grep '"pending":true'
GUEST
# The SSH server may close before delivering the reboot command's exit status.
guest 'sudo systemctl reboot --no-block' || [[ $? == 255 ]]
wait_boot "$previous"
guest 'bash -se' <<'GUEST'
set -euo pipefail
v(){ sudo --preserve-env=SSH_CONNECTION /usr/local/sbin/vps-security --json "$@"; }
sudo systemctl show -p Result -p ExecMainStatus -p ExecMainStartTimestamp vps-security-v6-boot.service
test "$(sudo systemctl show -p Result --value vps-security-v6-boot.service)" = success
v status | grep 'rolled_back' | grep '"pending_until":null'
if ! v health; then
  date +%s
  v bans
  sudo nft list set inet vps_guard6 manual4
  sudo journalctl -b -u vps-security-v6-boot -u vps-security-v6-monitor -u systemd-timesyncd --no-pager | tail -25
  exit 1
fi
v bans | grep '192.0.2.88'
v check 192.0.2.77 --port 22 | grep '"reason":"service-block"'
v check 192.0.2.77 --port 443 | grep '"decision":"no-match"'
echo "PASS permanent SSH-only block survived guest reboot"
sudo systemctl start vps-security-v6-monitor
/usr/local/sbin/vps-security --json status | grep '"expired":false'
GUEST
if [[ $distro == ubuntu || $distro == debian ]];then
  for setting in keys verbose log-default no-root restore reset;do
    guest "bash -se -- $setting" <<'GUEST'
set -euo pipefail
v(){ sudo --preserve-env=SSH_CONNECTION /usr/local/sbin/vps-security --json "$@"; }
digest=$(v ssh-access "$1" | sed -nE 's/.*"policy_digest":"([0-9a-f]{64})".*/\1/p')
test -n "$digest"
v ssh-access "$1" --commit --digest "$digest" | sed -nE 's/.*"confirmation_code":"([0-9a-f]{12})".*/\1/p' >auth-code
test -s auth-code
if v confirm "$(cat auth-code)";then exit 1;fi
GUEST
    # shellcheck disable=SC2016
    guest 'sudo --preserve-env=SSH_CONNECTION /usr/local/sbin/vps-security --json confirm "$(cat auth-code)"'
    case "$setting" in
      keys)
        guest 'sudo sshd -T' | grep '^authenticationmethods publickey$'
        if [[ $distro == ubuntu && $arch == x86_64 ]];then
          guest 'sudo --preserve-env=SSH_CONNECTION python3 menu_ssh.py verbose'
          guest 'sudo sshd -T' | grep '^loglevel INFO$'
        fi
        ;;
      verbose)
        guest 'sudo sshd -T' | grep '^loglevel VERBOSE$'
        if [[ $distro == ubuntu && $arch == x86_64 ]];then
          guest 'bash -se' <"$key_script"
        fi
        ;;
      log-default)
        guest 'sudo sshd -T' | grep '^loglevel INFO$'
        guest 'sudo sshd -T' | grep '^authenticationmethods publickey$'
        echo 'PASS detailed logging removed without changing key-only authentication'
        ;;
      no-root) guest 'sudo sshd -T' | grep '^permitrootlogin no$';;
      restore) guest 'sudo grep "^AuthenticationMethods publickey" /etc/ssh/sshd_config.d/00-vps-security-access.conf';;
      reset) guest 'sudo test ! -e /etc/ssh/sshd_config.d/00-vps-security-access.conf';;
    esac
  done
  echo 'PASS SSH public-key proof, independent login, disable root, restore and reset'
  if [[ $distro == ubuntu ]];then
    guest 'bash -se' <<'GUEST'
set -euo pipefail
v(){ sudo --preserve-env=SSH_CONNECTION /usr/local/sbin/vps-security --json "$@"; }
digest=$(v ssh-access idle 5 | sed -nE 's/.*"policy_digest":"([0-9a-f]{64})".*/\1/p')
test -n "$digest"
v ssh-access idle 5 --commit --digest "$digest" |grep '"pending":true'
sudo sshd -T |grep '^channeltimeout session='
v cancel
sudo test ! -e /etc/ssh/sshd_config.d/00-vps-security-access.conf
v health |grep '"ok":true'
echo 'PASS SSH ChannelTimeout and explicit rollback'
GUEST
  fi
fi
if [[ $distro == ubuntu && $release == 24.04 && $arch == x86_64 && $ram == 1024 && -z ${VPS_RUNTIME:-} ]];then
  # shellcheck disable=SC1091
  ( export VPS_CREDENTIAL_TIMEOUT=1; source "$(dirname "$menu_script")/credentials.sh" )
fi
if [[ $distro == opensuse ]];then
  guest 'bash -se' <<'GUEST'
set -euo pipefail
if [[ -f /sys/fs/selinux/enforce ]] && [[ $(cat /sys/fs/selinux/enforce) == 1 ]];then
  if sudo --preserve-env=SSH_CONNECTION /usr/local/sbin/vps-security ssh-port 22442 >preflight 2>&1;then exit 1;fi
  grep SELinux preflight
  sudo test ! -e /etc/ssh/sshd_config.d/00-vps-security-port.conf
  sudo zypper -n install --no-recommends policycoreutils-python-utils
  sudo semanage port -a -t ssh_port_t -p tcp 22442
  test "$(cat /sys/fs/selinux/enforce)" = 1
  echo "PASS SELinux preflight protects SSH before the guest grants the new port"
fi
GUEST
fi
if [[ $distro == ubuntu || $distro == debian || $distro == opensuse ]];then
  ssh_move(){
    guest "bash -se -- $1" <<'GUEST'
set -euo pipefail
v(){ sudo --preserve-env=SSH_CONNECTION /usr/local/sbin/vps-security --json "$@"; }
digest=$(v ssh-port "$1" | sed -nE 's/.*"policy_digest":"([0-9a-f]{64})".*/\1/p')
[[ -n "$digest" ]]
if v ssh-port "$1" --commit --digest stale;then exit 1;fi
v ssh-port "$1" --commit --digest "$digest" | grep '"pending":true' | sed -nE 's/.*"confirmation_code":"([0-9a-f]{12})".*/\1/p' >move-code
test -s move-code
GUEST
  }
  verify_port(){
    guest "sudo --preserve-env=SSH_CONNECTION /usr/local/sbin/vps-security --json status" |grep -q "\"ssh\":$1,"
    guest "sudo --preserve-env=SSH_CONNECTION /usr/local/sbin/vps-security --json health" |grep -q '"ok":true'
    guest "sudo --preserve-env=SSH_CONNECTION /usr/local/sbin/vps-security --json check 192.0.2.77 --port $1" |grep -q '"reason":"service-block"'
  }
  if [[ $distro == ubuntu ]];then
    guest 'sudo --preserve-env=SSH_CONNECTION python3 -' <<'PY'
import socket,subprocess
from pathlib import Path
dropin=Path("/etc/ssh/sshd_config.d/00-vps-security-port.conf")
assert Path("/var/lib/cloud/data/instance-id").read_text().strip()=="vps-security-600"
with socket.socket() as server:
    server.bind(("127.0.0.1",22442))
    server.listen()
    check=subprocess.run(["/usr/local/sbin/vps-security","ssh-port","22442"],capture_output=True)
    assert check.returncode and "占用" in check.stderr.decode()
assert not dropin.exists()
print("PASS occupied port rejected before writing SSH configuration")
PY
  fi
  # Read the confirmation code inside the disposable guest.
  # shellcheck disable=SC2016
  confirm_move(){ guest 'sudo --preserve-env=SSH_CONNECTION /usr/local/sbin/vps-security confirm "$(cat move-code)"'; }
  ssh_move 22442
  for tcp in 22 22442;do
    guest "sudo /usr/local/sbin/vps-security --json check 192.0.2.77 --port $tcp" | grep '"reason":"service-block"' |grep -q '"verified":true'
  done
  if confirm_move;then exit 1;fi
  listener=port2 guest true
  guest 'sudo /usr/local/sbin/vps-security cancel'
  verify_port 22
  if listener=port2 guest true 2>/dev/null;then exit 1;fi
  echo "PASS dual listeners, reject old-port confirmation and restore on cancel"
  if [[ $distro == ubuntu ]];then
    guest 'sudo --preserve-env=SSH_CONNECTION python3 menu_ssh.py move'
    listener=port2 guest 'sudo --preserve-env=SSH_CONNECTION python3 menu_ssh.py confirm'
  else
    ssh_move 22442
    listener=port2 confirm_move
  fi
  listener=port2 verify_port 22442
  if guest true 2>/dev/null;then exit 1;fi
  listener=port2 ssh_move 22
  confirm_move
  verify_port 22
  guest 'sudo test ! -e /etc/ssh/sshd_config.d/00-vps-security-port.conf'
  echo "PASS verified SSH port migration, persistent entry moved, restored 22"
  if [[ $ram == 512 ]];then
    ssh_move 22442
    guest 'sudo systemctl reboot --no-block' || [[ $? == 255 ]]
    wait_boot "$id"
    verify_port 22
    if listener=port2 guest true 2>/dev/null;then exit 1;fi
    echo "PASS guest reboot during SSH change rolls back the extra port"
    ssh_move 22442
    guest 'bash -se' <<'GUEST'
set -euo pipefail
for _ in {1..49};do
  if sudo /usr/local/sbin/vps-security --json status |grep -q '"pending_until":null';then exit 0;fi
  sleep 3
done
sudo journalctl -b -u vps-security-v6-recovery.service -n 20 --no-pager
exit 1
GUEST
    verify_port 22
    if listener=port2 guest true 2>/dev/null;then exit 1;fi
    echo "PASS recovery service restores the original SSH port after 120s"
  fi
fi
if [[ -n ${VPS_RUNTIME:-} ]]; then
  case "$VPS_RUNTIME" in docker|podman) ;; *) exit 2;; esac
  guest "bash -se -- $VPS_RUNTIME" <"$runtime_script"
  change_and_confirm(){
    local doc code
    doc=$(guest "sudo --preserve-env=SSH_CONNECTION /usr/local/sbin/vps-security --json $*")
    code=$(sed -nE 's/.*"confirmation_code":"([0-9a-f]{12})".*/\1/p' <<<"$doc")
    [[ $code =~ ^[0-9a-f]{12}$ ]]
    guest "sudo --preserve-env=SSH_CONNECTION /usr/local/sbin/vps-security confirm $code"
  }
  detected=$(guest "sudo /usr/local/sbin/vps-security --json containers $VPS_RUNTIME --protect")
  grep 'dnat/tcp/18080' <<<"$detected"
  digest=$(sed -nE 's/.*"policy_digest":"([0-9a-f]{64})".*/\1/p' <<<"$detected")
  [[ $digest =~ ^[0-9a-f]{64}$ ]]
  change_and_confirm containers "$VPS_RUNTIME" --protect --commit --digest "$digest"
  guest 'bash probe pass'
  change_and_confirm list block add 192.0.2.2 --entry dnat/tcp/18080
  guest 'bash probe drop'
  change_and_confirm service dnat/tcp/18080 --remove --commit
  guest 'bash probe pass'
  echo "PASS $VPS_RUNTIME real DNAT 18080 to 8080"
fi
guest 'bash -se' <<'GUEST'
set -euo pipefail
v(){ sudo --preserve-env=SSH_CONNECTION /usr/local/sbin/vps-security --json "$@"; }
v uninstall --confirm --purge
test ! -e /usr/local/sbin/vps-security
test ! -e /etc/systemd/system/vps-security-v6-boot.service
if sudo nft list tables | grep -q vps_guard6;then exit 1;fi
leftover=$(sudo find /var/lib/vps-security-v6 -mindepth 1 -print -quit)
if [[ -n $leftover ]];then echo "unexpected file after purge: $leftover";exit 1;fi
if sudo systemctl --failed --no-legend |grep -q vps-security;then
  sudo journalctl -b -u vps-security-v6-recovery -u vps-security-v6-monitor -u vps-security-v6-refresh --no-pager |tail -40
  exit 1
fi
echo 'PASS fresh SSH, recovery at boot, TTL, monitor and purge'
GUEST
