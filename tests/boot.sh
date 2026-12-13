#!/usr/bin/env bash
# Disposable cloud-init guest. Never install on the runner or share its network.
set -euo pipefail
[[ $EUID != 0 ]] || { echo "Run as an ordinary user"; exit 1; }
bin=$(realpath "$1")
installer=$(realpath "$(dirname "$0")/../scripts/install.sh")
distro=$2
local_image=${3:-}
predecessor=${4:-}
if [[ -n $predecessor ]]; then
  predecessor=$(realpath "$predecessor")
  echo "36ef30d7d9a223578ebee418faa578a6b5f06f32c11764a2197564777f896f0f  $predecessor" | sha256sum -c -
fi
lab=$(mktemp -d)
cd "$lab"
cleanup(){
  if [[ $? != 0 && -n ${vm:-} ]];then
    guest 'sudo journalctl -b -u vps-security-boot.service -u nftables.service -u firewalld.service --no-pager |tail -40; sudo systemctl --failed --no-pager; sudo nft list tables' || true
  fi
  if [[ -n ${vm:-} ]]; then kill "$vm" 2>/dev/null || true;wait "$vm" || true;fi
  rm -f -- key key.pub hosts hosts.old user-data meta-data port sums root.img seed.img console.log base.img
  rmdir "$lab"
}
trap cleanup EXIT
umask 077
if [[ -z $local_image ]];then
case "$distro" in
  ubuntu) url=https://cloud-images.ubuntu.com/noble/current; image=noble-server-cloudimg-amd64.img; algo=sha256; sums=SHA256SUMS;;
  debian) url=https://cloud.debian.org/images/cloud/trixie/latest; image=debian-13-genericcloud-amd64.qcow2;algo=sha512;sums=SHA512SUMS;;
  opensuse) url=https://download.opensuse.org/distribution/leap/16.0/appliances; image=Leap-16.0-Minimal-VM.x86_64-Cloud.qcow2;algo=sha256;sums=$image.sha256;;
  *) exit 2;;
esac
fetch(){ curl -4 --retry-all-errors --retry 3 --max-time 400 -fLsS --proto '=https' --proto-redir '=https' "$url/$1" -o "$2"; }
fetch "$sums" sums
sum=$(awk -v f="$image" '$2==f || $2=="*"f {print $1}' sums)
[[ "$sum" =~ ^[a-f0-9]{64,128}$ ]]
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
disable_root: true
package_update: false
package_upgrade: false
EOF
echo 'instance-id: vps-security-300' > meta-data
cloud-localds seed.img user-data meta-data
qemu-img create -q -f qcow2 -F qcow2 -b "$lab/base.img" root.img 7G
python3 - <<'PY' >port
import socket
s=socket.socket()
s.bind(('127.0.0.1',0))
print(s.getsockname()[1])
PY

guest(){ ssh -F /dev/null -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$lab/hosts" -o ConnectTimeout=4 -o LogLevel=ERROR -i "$lab/key" -p "$(cat "$lab/port")" lab@127.0.0.1 "$@"; }
accel=(-accel tcg -cpu max)
if [[ -r /dev/kvm && -w /dev/kvm ]];then accel=(-accel kvm -cpu host);fi
qemu-system-x86_64 "${accel[@]}" -machine q35 -smp 2 -m 1024 -display none -monitor none \
  -serial file:console.log -nic "user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:$(cat port)-:22" \
  -drive file=root.img,format=qcow2,if=virtio -drive file=seed.img,format=raw,if=virtio,readonly=on &
vm=$!
wait_boot(){
  for _ in {1..120}; do
    kill -0 "$vm" || break
    if id=$(guest 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null) && [[ -n "$id" && "$id" != "$1" ]];then
      return
    fi
    sleep 2
  done
  tail -35 console.log
  exit 1
}
wait_boot ""
previous=$id
guest 'cat >vps && chmod 700 vps' < "$bin"
if [[ -n $predecessor ]]; then guest 'cat >previous && chmod 700 previous' < "$predecessor"; fi
# Bind the installer fixture to this build. The guest must validate its local copy.
hash=$(sha256sum < "$bin")
# GitHub artifact downloads do not preserve the executable bit. Probe the
# executable copy in the guest, exactly where it will be installed.
version=$(guest './vps --version')
[[ $version =~ ^vps-security[[:space:]]3[.][0-9]+[.][0-9]+$ ]]
sed -e "s/^tag=.*/tag=v${version#* }/" -e "s/^sha_x86_64=.*/sha_x86_64=${hash%% *}/" "$installer" | guest 'cat >installer'
guest 'bash -se' <<'GUEST'
set -euo pipefail
source /etc/os-release
echo "$PRETTY_NAME"
sudo cloud-init status --wait || [[ $? == 2 ]]
v(){ sudo --preserve-env=SSH_CONNECTION /usr/local/sbin/vps-security --json "$@"; }
bash installer --check --binary ./vps
test ! -e /usr/local/sbin/vps-security
bash installer --binary ./vps --offline >pending
sed -nE 's/.* confirm ([0-9a-f]{12}) .*/\1/p' pending >code
[[ -s code ]]
if v confirm "$(cat code)";then exit 1;fi
bash installer >repeat
grep -q " confirm $(cat code) " repeat
GUEST
guest 'bash -se' <<'GUEST'
set -euo pipefail
v(){ sudo --preserve-env=SSH_CONNECTION /usr/local/sbin/vps-security --json "$@"; }
if v confirm invalid;then exit 1;fi
v confirm "$(cat code)"
v health
pid=$(sudo systemctl show -p MainPID vps-security-journal.service)
bash installer --mode docker --observe >repeat
grep -q 'scope docker' repeat
grep -q 'observe on' repeat
test "$pid" = "$(sudo systemctl show -p MainPID vps-security-journal.service)"
v status |grep '"mode":"host"' |grep '"generation":1'
v list allow add 192.0.2.29,192.0.2.30 | grep '"pending":false'
v list block add 198.51.100.22 198.51.100.23 | grep '"pending":true'
v cancel
v check 198.51.100.23 | grep '"new_tcp":"no-match"'
v ban 192.0.2.88 --for 30m
v list block add 192.0.2.22 --safe |grep '"pending":true'
GUEST
# The SSH server may close before delivering the reboot command's exit status.
guest 'sudo systemctl reboot --no-block' || [[ $? == 255 ]]
wait_boot "$previous"
guest 'bash -se' <<'GUEST'
set -euo pipefail
v(){ sudo --preserve-env=SSH_CONNECTION /usr/local/sbin/vps-security --json "$@"; }
sudo systemctl show -p Result -p ExecMainStatus -p ExecMainStartTimestamp vps-security-boot.service
v status | grep 'rolled_back' | grep '"pending_until":null'
v health
v bans | grep '192.0.2.88'
sudo systemctl start vps-security-monitor
/usr/local/sbin/vps-security --json status | grep '"expired":false'
if [[ -x ./previous ]]; then
  # Exercise a real predecessor, then inject drift and verify automatic recovery.
  sudo ./previous install
  v --version | grep '3.0.0'
  sudo nft add element inet vps_guard3 blockip4 '{ 198.51.100.40 }'
  if bash installer --binary ./vps; then exit 1; fi
  v --version | grep '3.0.0'
  sudo nft delete element inet vps_guard3 blockip4 '{ 198.51.100.40 }'
  bash installer --binary ./vps
  test "$(v --version)" = "$(./vps --version)"
  v health
  v rollback
  v --version | grep '3.0.0'
  bash installer --binary ./vps
  v health
  echo 'PASS official predecessor upgrade, automatic recovery on drift and explicit rollback'
fi
v uninstall --confirm --purge
test ! -e /usr/local/sbin/vps-security
test ! -e /etc/systemd/system/vps-security-boot.service
if sudo nft list tables | grep -q vps_guard3;then exit 1;fi
echo 'PASS fresh SSH, recovery at boot, TTL, monitor and purge'
GUEST
