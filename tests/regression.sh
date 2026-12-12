#!/usr/bin/env bash
# Fault injection and performance fixtures in empty Linux namespaces only.
set -euo pipefail
APP=$(realpath "$1")
export APP
if [[ ${2:-} != private ]]; then
  exec unshare --net --mount --propagation private bash "$0" "$APP" private
fi
unset SSH_CONNECTION
[[ $(readlink /proc/1/ns/net) != "$(readlink /proc/self/ns/net)" ]]
[[ $(readlink /proc/1/ns/mnt) != "$(readlink /proc/self/ns/mnt)" ]]
[[ $(ip -o link show | wc -l) == 1 ]]
suite=$(dirname "$(realpath "$0")")
mount -t tmpfs tmpfs /var/lib
mount -t tmpfs tmpfs /run
mount -t tmpfs tmpfs /etc/sysctl.d
cd /run
if [[ ${VPS_BENCH:-0} == 1 ]];then exec python3 "$suite/bench.py";fi
v(){ "$APP" --json "$@"; }
reject(){ if "$@"; then echo "Unexpected success: $*"; exit 1;fi; }
root=/var/lib/vps-security-v3
mkdir -m700 "$root" "$root/snapshot-1.json"
reject v init --offline
v status | grep '"configured":false'
if nft list tables |grep vps_guard3;then exit 1;fi
rmdir "$root/snapshot-1.json"
v init --offline
v export > stale.toml
digest=$(v plan stale.toml|python3 -c 'import json,sys; print(json.load(sys.stdin)["policy_digest"])')
sed 's/profile = "light"/profile = "standard"/' stale.toml > edited.toml
reject v apply edited.toml --commit --digest "$digest"
v list allow add 192.0.2.11
reject v apply stale.toml --commit --digest "$digest"
reject v ban 192.0.2.11 --for 1h --dry-run
reject v ban 192.0.2.11 --for 1h
v list block add 192.0.2.0/24
v check 192.0.2.11 --port 80 |grep exempt
v list block add 192.0.2.6
v list block del 192.0.2.6
v check 192.0.2.6 --port 80|grep block
v list block add 2001:db8:ff::/64
v list block add 2001:db8:ff:1::/64
v health
v list block del 2001:db8:ff::/64
v health
v history > before
for i in {1..6};do v refresh |grep unchanged;done
v history > after
cmp before after
v trust 192.0.2.5 --for 15m
python3 - <<'PY'
import sqlite3,time
with sqlite3.connect("/var/lib/vps-security-v3/state.db") as db:
    db.execute("UPDATE bans SET until=? WHERE kind='trust'",(int(time.time())+100,))
PY
reject v health
v health --repair | grep '"ok":true'
v health
python3 - <<'PY'
import sqlite3
with sqlite3.connect("/var/lib/vps-security-v3/state.db") as db:
    db.execute("DELETE FROM kv WHERE key='head'")
PY
reject v health
v health --repair |grep '"ok":true'
reject v ban 192.0.2.11 --for 2h
v ban 192.0.2.9 --for 2h
v unban 192.0.2.9
v health
nft flush set inet vps_guard3 block4
reject v health --repair
echo "PASS recovery slots, stale revisions, policy checks, drift, TTL, index recovery and history"
