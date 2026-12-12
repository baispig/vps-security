#!/usr/bin/env bash
# Re-enter only inside private, empty network and mount namespaces.
set -euo pipefail
bin=$(realpath "$1")
if [[ $# == 1 ]]; then
  exec unshare --net --mount --propagation private bash "$0" "$bin" isolated
fi
[[ "$2" == isolated && "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)" ]]
[[ "$(readlink /proc/self/ns/mnt)" != "$(readlink /proc/1/ns/mnt)" ]]
test "$(ip -o link show | wc -l)" = 1
mount -t tmpfs tmpfs /var/lib
mount -t tmpfs tmpfs /run
unset SSH_CONNECTION
tmp=$(mktemp -d)
pids=()
cleanup(){ for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || :; done; wait || :; rm -f "$tmp/rules.toml"; rmdir "$tmp"; }
trap cleanup EXIT
start_node(){
  unshare --net sleep 240 &
  child=$!
  pids+=("$child")
  for i in {1..30}; do
    [[ "$(readlink /proc/$child/ns/net)" != "$(readlink /proc/self/ns/net)" ]] && break
    sleep .05
  done
}
start_node
client=$child
start_node
server=$child
c(){ nsenter -n -t "$client" -- "$@"; }
s(){ nsenter -n -t "$server" -- "$@"; }
v(){ "$bin" --json "$@"; }
ip link set lo up
ip link add left type veth peer c0 netns "$client"
ip link add right type veth peer s0 netns "$server"
ip link set left up
ip link set right up
ip addr add 198.18.1.1/24 dev left
ip addr add 198.18.2.1/24 dev right
ip -6 addr add 2001:db8:1::1/64 dev left nodad
ip -6 addr add 2001:db8:2::1/64 dev right nodad
c ip link set c0 up
s ip link set s0 up
c ip addr add 198.18.1.2/24 dev c0
s ip addr add 198.18.2.2/24 dev s0
c ip -6 addr add 2001:db8:1::2/64 dev c0 nodad
s ip -6 addr add 2001:db8:2::2/64 dev s0 nodad
s ip route add default via 198.18.2.1
s ip -6 route add default via 2001:db8:2::1
sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
nft -f - <<'RULES'
table inet test_dnat {
  chain pre {
    type nat hook prerouting priority dstnat; policy accept;
    iifname "left" tcp dport 443 dnat ip to 198.18.2.2:8443
    iifname "left" tcp dport 443 dnat ip6 to [2001:db8:2::2]:8443
  }
}
RULES
for proto in 4 6; do
  nc -"$proto" -l -k 8080 </dev/null >/dev/null &
  pids+=("$!")
  nsenter -n -t "$server" -- nc -"$proto" -l -k 8443 </dev/null >/dev/null &
  pids+=("$!")
done
probe(){
  if c nc -w 1 -z "$2" "$3"; then result=pass; else result=drop; fi
  if [[ "$1" != "$result" ]]; then echo "Expected $1 at $2:$3, got $result";exit 1;fi
}
v init --mode docker --offline
for family in 4 6; do
  if [[ $family == 4 ]]; then dst=198.18.1.1; src=198.18.1.2; else dst=2001:db8:1::1; src=2001:db8:1::2; fi
  for port in 8080 443; do probe pass "$dst" "$port"; done
  v ban "$src" --for 5s
  for port in 8080 443; do probe drop "$dst" "$port"; done
  sleep 4
  for port in 8080 443; do probe pass "$dst" "$port"; done
  v observe on
  v list block add "$src"
  probe pass "$dst" 443
  v observe off
  probe drop "$dst" 443
  v list allow add "$src"
  probe pass "$dst" 443
  v health
  echo "PASS IPv$family temporary ban, expiry, observe, enforce, whitelist and DNAT"
done
v report | grep -E '"dropped":[1-9]'
nft list table inet test_dnat >/dev/null
