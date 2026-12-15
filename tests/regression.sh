#!/usr/bin/env bash
# Fault injection and performance fixtures in empty Linux namespaces only.
set -euo pipefail
APP=$(realpath "$1")
export APP
if [[ $# == 1 ]]; then
  if [[ ${VPS_BENCH:-0} != 1 ]]; then
    unshare --net --mount --propagation private bash "$0" "$APP" defaults
  fi
  exec unshare --net --mount --propagation private bash "$0" "$APP" private
fi
[[ $2 == private || $2 == defaults ]]
unset SSH_CONNECTION SSH_CLIENT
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
if [[ $2 == defaults ]]; then
  "$APP" template | python3 -c '
import sys,tomllib
p=tomllib.loads(sys.stdin.read())
assert p["schema"] == 6 and p["mode"] == "ssh"
assert 31898 in p["asns"] and "AS31898" in p["watch_sources"]'
  # Without an SSH connection or explicit port, observation is the safe fallback.
  v init --offline
  v status | grep '"mode":"ssh"' | grep '"firewall":"observe"'
  v check 192.0.2.17 --port 443 | grep '"policy_action":"outside-scope"'
  echo "PASS SSH-only template and unconfirmed-port observation"
  exit 0
fi
reject(){ if "$@"; then echo "Unexpected success: $*"; exit 1;fi; }
root=/var/lib/vps-security-v6
mkdir -m700 "$root"
touch "$root/foreign"
reject v status
test ! -e "$root/state.db"
rm "$root/foreign"
python3 -c "import sqlite3; sqlite3.connect('$root/state.db').execute('PRAGMA user_version=6')"
chmod 600 "$root/state.db"
sum=$(sha256sum "$root/state.db")
reject v status
test "$sum" = "$(sha256sum "$root/state.db")"
rm "$root/state.db"
# test manual and scheduled refresh independently
reject v refresh |grep unconfigured
v refresh --scheduled
mkdir -m700 "$root/snapshot-1.json"
reject v init --mode host --offline
v status | grep '"configured":false'
if nft list tables |grep vps_guard6;then exit 1;fi
rmdir "$root/snapshot-1.json"
cat >only-drop.toml <<'POLICY'
schema=6
base_generation=0
profile="light"
mode="host"
asns=[]
watch_sources=[]
drop_feed=true
POLICY
reject v plan only-drop.toml
reject v plan only-drop.toml
v status |grep '"source":"DROP4"' |grep '"configured":false'
v refresh --scheduled
# Let the first retry become due with valid synthetic cached input. The
# scheduler may only prepare data, never arm a remote policy on its own.
python3 - <<'PY'
import hashlib,json,sqlite3,time
with sqlite3.connect('/var/lib/vps-security-v6/state.db') as db:
    def write(k,v):
        raw=json.dumps(v,separators=(',',':'))
        db.execute("INSERT OR REPLACE INTO kv VALUES(?,?,?)",(k,raw,hashlib.sha256(raw.encode()).hexdigest()))
    r=json.loads(db.execute("SELECT val FROM kv WHERE key='feed-retries'").fetchone()[0])
    assert set(r)=={'DROP4','DROP6'}
    for failure in r.values():
        assert failure['initial'] and failure['due'] > time.time()
        failure['due']=0
    write('feed-retries',r)
    t=int(time.time())
    for label,net in [('AS31898','11.12.13.0/24'),('DROP4','1.1.1.0/24'),('DROP6','2606:4700::/48')]:
        write('feed-'+label,dict(fetched=t,published=t,nets=[net],credit="test fixture"))
PY
v refresh --scheduled
v status |grep '"prefetched":true' |grep '"configured":false' |grep '"retry":null'
if nft list tables |grep vps_guard6;then exit 1;fi
v init --mode host --offline
v health
v status |grep '"verification":"verified"'
python3 "$suite/menu.py"
# v6. Test the actual commands, including rejected actions and read-only exports.
v defense limited --commit
v defense | grep '"permanent_after":null' | grep '"slow":"block"'
v observe on --commit
v defense recommended --commit
v status | grep '"ssh_defense":"observe"' | grep '"firewall":"observe"'
v observe off --commit
v defense pause --commit
v defense | grep '"guard":false' | grep '"rate":true'
v defense resume --commit
v defense | grep '"guard":true' | grep '"permanent_after":5'
v defense recommended --commit
v status | grep '"ssh_defense":"enabled"' | grep '"permanent_auto":0'
reject v defense distributed block
v defense strict --commit
v defense |grep '"permanent_after":5'
v defense fast observe --commit
v defense stable --commit
v defense |grep '"fast":"observe"' |grep '"permanent_after":null'
v defense fast block --commit
v profile light --commit
v notify high
v events --open --kind policy --limit 2 --export review.json
test "$(stat -c %a review.json)" = 600
event=$(python3 -c 'import json; print(json.load(open("review.json"))["incidents"][0]["id"])')
reject v events --export review.json
v events --resolve "$event" |grep resolved
reject v events --resolve "$event"
v events --open --id "$event"|grep '"incidents":\[\]'
reject v audit --record --digest bad
digest=$(v audit | python3 -c 'import json,sys;print(json.load(sys.stdin)["baseline_digest"])')
v audit --record --digest "$digest" |grep -o '"baseline_recorded":true'
v baseline --export local.json
test "$(stat -c %a local.json)" = 600
digest=$(sha256sum local.json|cut -d' ' -f1)
v baseline --verify local.json --sha256 "$digest" |grep -o '"verified":true'
reject v baseline --verify local.json --sha256 bad
reject v ssh-access keys --commit --digest invalid
reject v containers docker --protect --commit --digest invalid
truncate -s 67108865 oversized.toml
reject v plan oversized.toml
echo 'PASS v6 defense, event review, private JSON, reviewed baseline, SSH and container safeguards'
v check 198.51.100.9 |grep '"decision":"no-match"'
v scope docker --ports 8080,8443 --commit
v check 198.51.100.9 --dnat --port 443 |grep outside-scope
v list block add 198.51.100.9,198.51.100.10 198.51.100.11 --preview > batch
sum=$(python3 -c 'import json; print(json.load(open("batch"))["policy_digest"])')
reject v list block add 198.51.100.12 --digest "$sum"
v list block add 198.51.100.9,198.51.100.10 198.51.100.11 --digest "$sum"
v check 198.51.100.9 --dnat --port 8080 |grep '"policy_action":"block"'
reject v list block del 198.51.100.9 198.51.100.12
v check 198.51.100.9 |grep '"policy_action":"block"'
v observe on --commit
v check 198.51.100.10 |grep '"policy_action":"observe"'
v observe off --commit
v list block del 198.51.100.9,198.51.100.10,198.51.100.11
v scope host --commit
v profile light --commit
v online >online-preview
grep AS31898 online-preview
sum=$(python3 -c 'import json; print(json.load(open("online-preview"))["policy_digest"])')
python3 - <<'PY'
import sqlite3,json,hashlib
with sqlite3.connect('/var/lib/vps-security-v6/state.db') as db:
    obj=json.loads(db.execute("SELECT val FROM kv WHERE key='feed-AS31898'").fetchone()[0])
    obj['nets']=['11.12.14.0/24']
    raw=json.dumps(obj,separators=(',',':'))
    db.execute("UPDATE kv SET val=?,sha=? WHERE key='feed-AS31898'",(raw,hashlib.sha256(raw.encode()).hexdigest()))
PY
reject v online --commit --digest "$sum"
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
with sqlite3.connect("/var/lib/vps-security-v6/state.db") as db:
    db.execute("UPDATE bans SET until=? WHERE kind='trust'",(int(time.time())+100,))
PY
reject v health
reject v health
v health --repair | grep '"ok":true'
v health
python3 - <<'PY'
import sqlite3
with sqlite3.connect("/var/lib/vps-security-v6/state.db") as db:
    db.execute("DELETE FROM kv WHERE key='head'")
PY
reject v health
v health --repair |grep '"ok":true'
reject v ban 192.0.2.11 --for 2h
v ban 192.0.2.9 --for 2h
v unban 192.0.2.9 | grep -F '"matching_block":["192.0.2.0/24"]' | grep '"policy_action":"block"'
v health
nft flush set inet vps_guard6 block4
reject v health --repair
v status |grep '"verification":"fault"'
v check 192.0.2.9 |grep '"verified":false'
echo "PASS recovery slots, stale revisions, policy checks, drift, TTL, index recovery and history"
# A marker with the right name in a foreign table cannot authorize mutations.
nft delete chain inet vps_guard6 managed_by_vps_security
nft add table inet foreign_table
nft add chain inet foreign_table managed_by_vps_security
v status | grep '"firewall":"conflict"'
reject v health --repair
reject v ban 192.0.2.89 --for 1h
if nft list set inet vps_guard6 manual4 | grep -Fq 192.0.2.89; then exit 1; fi
echo 'PASS ownership marker scoped to the correct table'
