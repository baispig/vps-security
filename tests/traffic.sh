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
cleanup(){
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || :; done
  wait || :
  rm -f "$tmp/rules.toml" "$tmp/stream" "$tmp/data4" "$tmp/data6"
  rmdir "$tmp"
}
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
  nc -"$proto" -l -k 8080 </dev/null >"$tmp/data$proto" &
  pids+=("$!")
  nsenter -n -t "$server" -- nc -"$proto" -l -k 8443 </dev/null >/dev/null &
  pids+=("$!")
done
probe(){
  if c nc -w 1 -z "$2" "$3"; then result=pass; else result=drop; fi
  if [[ "$1" != "$result" ]]; then echo "Expected $1 at $2:$3, got $result";exit 1;fi
}
# Simulate a local SSH listener with established traffic on port 8080.
v init --mode docker --offline --ssh-port 8080
v export >"$tmp/rules.toml"
sed -i 's/^profile = .*/profile = "custom"/' "$tmp/rules.toml"
printf '\nrate=false\nguard=true\nheal=false\nharden=false\nobserve=false\n' >>"$tmp/rules.toml"
digest=$(v plan "$tmp/rules.toml" |sed -n 's/.*"policy_digest":"\([a-f0-9]*\)".*/\1/p')
v apply "$tmp/rules.toml" --commit --digest "$digest"
mkfifo "$tmp/stream"
received(){
  for i in {1..40}; do
    if grep -Fxq "$1" "$tmp/data$family"; then return 0; fi
    sleep .05
  done
  echo "Expected IPv$family established data $1"
  return 1
}
for family in 4 6; do
  if [[ $family == 4 ]]; then dst=198.18.1.1; src=198.18.1.2; else dst=2001:db8:1::1; src=2001:db8:1::2; fi
  for port in 8080 443; do probe pass "$dst" "$port"; done
  nsenter -n -t "$client" -- nc -N -w 6 "$dst" 8080 <"$tmp/stream" >/dev/null &
  session=$!
  pids+=("$session")
  exec 3>"$tmp/stream"
  echo initial >&3
  received initial
  # Insert a fixture in this isolated namespace. New connections must be
  # denied at the SSH port only. The existing stream must still carry data.
  nft "add element inet vps_guard3 auto$family { $src timeout 30s }"
  echo established >&3
  received established
  exec 3>&-
  wait "$session"
  unset 'pids[-1]'
  probe drop "$dst" 8080
  probe pass "$dst" 443
  v trust "$src" --for 30s
  probe pass "$dst" 8080
  v trust "$src" --revoke
  nft "delete element inet vps_guard3 auto$family { $src }"
  echo "PASS IPv$family established stream, SSH-only ban and temporary trust"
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
