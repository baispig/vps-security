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
# test manual and scheduled refresh independently
reject v refresh |grep unconfigured
v refresh --scheduled
mkdir -m700 "$root/snapshot-1.json"
reject v init --offline
v status | grep '"configured":false'
if nft list tables |grep vps_guard3;then exit 1;fi
rmdir "$root/snapshot-1.json"
cat >only-drop.toml <<'POLICY'
schema=3
base_generation=0
profile="light"
asns=[]
drop_feed=true
POLICY
sum=$(v plan only-drop.toml |python3 -c 'import json,sys; print(json.load(sys.stdin)["policy_digest"])')
reject v apply only-drop.toml --commit --digest "$sum"
reject v apply only-drop.toml --commit --digest "$sum"
v status |grep '"source":"DROP4"' |grep '"configured":false'
v refresh --scheduled
# Let the first retry become due with valid synthetic cached input. The
# scheduler may only prepare data, never arm a remote policy on its own.
python3 - <<'PY'
import hashlib,json,sqlite3,time
with sqlite3.connect('/var/lib/vps-security-v3/state.db') as db:
    def write(k,v):
        raw=json.dumps(v,separators=(',',':'))
        db.execute("INSERT OR REPLACE INTO kv VALUES(?,?,?)",(k,raw,hashlib.sha256(raw.encode()).hexdigest()))
    r=json.loads(db.execute("SELECT val FROM kv WHERE key='feed-retry'").fetchone()[0])
    assert r['initial'] and r['due'] > time.time()
    r['due']=0
    write('feed-retry',r)
    t=int(time.time())
    for label,net in [('DROP4','1.1.1.0/24'),('DROP6','2606:4700::/48')]:
        write('feed-'+label,dict(fetched=t,published=t,nets=[net],credit="test fixture"))
PY
v refresh --scheduled
v status |grep '"prefetched":true' |grep '"configured":false' |grep '"retry":null'
if nft list tables |grep vps_guard3;then exit 1;fi
v init --offline
v health
v status |grep '"verification":"verified"'
python3 "$suite/menu.py"
v check 198.51.100.9 |grep '"new_tcp":"no-match"'
v scope docker --ports 8080,8443 --commit
v check 198.51.100.9 --dnat --port 443 |grep outside-scope
v list block add 198.51.100.9,198.51.100.10 198.51.100.11 --preview > batch
sum=$(python3 -c 'import json; print(json.load(open("batch"))["policy_digest"])')
reject v list block add 198.51.100.12 --digest "$sum"
v list block add 198.51.100.9,198.51.100.10 198.51.100.11 --digest "$sum"
v check 198.51.100.9 --dnat --port 8080 |grep '"policy_action":"block"'
reject v list block del 198.51.100.9 198.51.100.12
v check 198.51.100.9 |grep '"policy_action":"block"'
v observe on
v check 198.51.100.10 |grep '"policy_action":"observe"'
v observe off
v list block del 198.51.100.9,198.51.100.10,198.51.100.11
v scope host --commit
v profile light --commit
v online | grep AS31898
v status |grep '"feed_count":0'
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
for i in {1..6};do reject v refresh |grep offline; v refresh --scheduled; done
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
v unban 192.0.2.9 | grep -F '"matching_block":["192.0.2.0/24"]' | grep '"policy_action":"block"'
v health
nft flush set inet vps_guard3 block4
reject v health --repair
v status |grep '"verification":"fault"'
v check 192.0.2.9 |grep '"verified":false'
echo "PASS recovery slots, stale revisions, policy checks, drift, TTL, index recovery and history"
