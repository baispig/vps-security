#!/usr/bin/env bash
# Run under tests/boot.sh only. Refuse any machine except the disposable guest.
set -euo pipefail
[[ $USER == lab && $(cloud-init query instance_id) == vps-security-600 ]]
case "$1" in
  docker) pkg=docker.io ;;
  podman) pkg=podman ;;
  *) exit 2 ;;
esac
sudo apt-get -o Acquire::Retries=3 -qq update
sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "$pkg" busybox-static curl
if [[ $1 == docker ]];then sudo systemctl start docker; fi
# Import the distro's own static httpd, no external registry credentials.
mkdir -p rootfs/bin
cp "$(command -v busybox)" rootfs/bin/
echo service-ok >rootfs/index.html
tar -C rootfs -cf - . | sudo "$1" import - localhost/vps-test:local
sudo "$1" run -d --name test-site -p 18080:8080 -p 18081:8080 localhost/vps-test:local /bin/busybox httpd -f -h / -p 8080
sudo ip netns add outside
sudo ip link add host0 type veth peer name client0 netns outside
sudo ip addr add 192.0.2.1/30 dev host0
sudo ip link set host0 up
sudo ip -n outside addr add 192.0.2.2/30 dev client0
sudo ip -n outside link set client0 up
cat >probe <<'PROBE'
set -euo pipefail
request(){ sudo ip netns exec outside curl -qfsS --noproxy '*' --max-time 3 "http://192.0.2.1:$1/" | grep -qx service-ok; }
request 18081
if request 18080;then [[ $1 == pass ]];else [[ $1 == drop ]];fi
sudo /usr/local/sbin/vps-security health
PROBE
bash probe pass
