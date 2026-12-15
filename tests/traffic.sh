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
ip addr add 198.18.1.3/32 dev left
ip -6 addr add 2001:db8:1::3/128 dev left nodad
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
    iifname "left" ip daddr 198.18.1.1 tcp dport 443 dnat ip to 198.18.2.2:8443
    iifname "left" ip6 daddr 2001:db8:1::1 tcp dport 443 dnat ip6 to [2001:db8:2::2]:8443
  }
}
RULES
for proto in 4 6; do
  nc -"$proto" -l -k 443 </dev/null >/dev/null &
  pids+=("$!")
  nc -"$proto" -l -k 8080 </dev/null >"$tmp/data$proto" &
  pids+=("$!")
  nsenter -n -t "$server" -- nc -"$proto" -l -k 8443 </dev/null >/dev/null &
  pids+=("$!")
done
probe(){
  if c nc -w 1 -z "$2" "$3"; then result=pass; else result=drop; fi
  if [[ "$1" != "$result" ]]; then echo "Expected $1 at $2:$3, got $result";exit 1;fi
}
# SSH-only coverage must leave a local site and a DNAT service reachable
# from the same client, even when the source is in the global block list.
v init --mode ssh --offline --ssh-port 8080
v status | grep '"mode":"ssh"'
for family in 4 6; do
  if [[ $family == 4 ]]; then
    dst=198.18.1.1; web=198.18.1.3; src=198.18.1.2
  else
    dst=2001:db8:1::1; web=2001:db8:1::3; src=2001:db8:1::2
  fi
  probe pass "$dst" 8080
  v list block add "$src"
  probe drop "$dst" 8080
  probe pass "$web" 443
  probe pass "$dst" 443
  v check "$src" --port 443 | grep outside-scope
  v check "$src" --port 443 --dnat | grep outside-scope
  v list block del "$src"
  probe pass "$dst" 8080
  echo "PASS IPv$family SSH-only scope preserves local and forwarded sites"
done
v scope docker --ports 80,443 --commit
# Exercise the rate meter against the synthetic SSH listener only.
v profile standard --commit
for family in 4 6;do
  if [[ $family == 4 ]];then dst=198.18.1.1; src=198.18.1.2; else dst=2001:db8:1::1; src=2001:db8:1::2;fi
  v check "$src" --port 8080 |grep '"policy_action":"rate-limited"'
  c python3 - "$dst" <<'PY'
import socket,sys,time
host=sys.argv[1]
for n in range(12):
    try:
        with socket.create_connection((host,8080), timeout=0.5):
            pass
        time.sleep(0.05)
    except socket.timeout:
        assert n>=9, n
        break
else:
    raise AssertionError("The SSH rate limit did not take effect")
PY
  v status |python3 -c 'import json,sys;assert json.load(sys.stdin)["drops_since_reload"]>0'
  probe pass "$dst" 443
  echo "PASS IPv$family SSH rate meter does not affect published service"
done
v profile light --commit
v export >"$tmp/rules.toml"
sed -i 's/^profile = .*/profile = "custom"/' "$tmp/rules.toml"
sed -i '1i rate=false\nguard=true\nheal=false' "$tmp/rules.toml"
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
  nft "add element inet vps_guard6 auto$family { $src timeout 30s }"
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
  nft "delete element inet vps_guard6 auto$family { $src }"
  echo "PASS IPv$family established stream, SSH-only ban and temporary trust"
  v ssh-allow 192.0.2.99 --commit
  v check "$src" --port 8080 |grep '"reason":"ssh-allow"'
  probe drop "$dst" 8080
  probe pass "$dst" 443
  v ssh-allow "$src" --commit
  probe pass "$dst" 8080
  v ssh-allow none --commit
  echo "PASS IPv$family SSH source restriction, opposite-family default deny and HTTPS isolation"
  v list block add "$src" --entry host/tcp/8080
  probe drop "$dst" 8080
  probe pass "$dst" 443
  v list block del "$src" --entry host/tcp/8080
  probe pass "$dst" 8080
  v service host/tcp/8080 --remove --commit
  echo "PASS IPv$family persistent SSH block leaves HTTPS reachable"
  v ban "$src" --for 5s
  for port in 8080 443; do probe drop "$dst" "$port"; done
  sleep 4
  for port in 8080 443; do probe pass "$dst" "$port"; done
  v observe on --commit
  v list block add "$src"
  probe pass "$dst" 443
  v observe off --commit
  probe drop "$dst" 443
  v list allow add "$src"
  probe pass "$dst" 443
  v health
  echo "PASS IPv$family temporary ban, expiry, observe, enforce, whitelist and DNAT"
done
v report | grep -E '"dropped":[1-9]'
nft list table inet test_dnat >/dev/null
# Synthetic source records. The networks below exist only on the disconnected veth.
c ip addr add 11.12.13.2/32 dev c0
c ip -6 addr add 2606:4700:ffaa::2/128 dev c0 nodad
ip route add 11.12.13.2 dev left
ip -6 route add 2606:4700:ffaa::2 dev left
python3 - <<'PY'
import hashlib,json,sqlite3,time
with sqlite3.connect("/var/lib/vps-security-v6/state.db") as db:
    def store(k,nets):
        t=int(time.time())
        raw=json.dumps(dict(fetched=t-120,published=t-120,nets=nets,credit="test fixture"),separators=(',',':'))
        db.execute("INSERT OR REPLACE INTO kv VALUES(?,?,?)",("feed-"+k,raw,hashlib.sha256(raw.encode()).hexdigest()))
    store('AS31898',['11.12.13.0/24','2606:4700:ffaa::/48'])
    store('DROP4',['11.12.13.3/32'])
    store('DROP6',['2606:4700:ffaa::3/128'])
PY
v online --commit
# Advance just the cached metadata. Recreating identical chains would change
# their handles; verify those handles and the existing counters stay intact.
python3 - "$bin" <<'PY'
import hashlib,json,sqlite3,subprocess,sys
def snapshot():
    return subprocess.check_output(["nft","-a","list","table","inet","vps_guard6"])
before = snapshot()
db = sqlite3.connect("/var/lib/vps-security-v6/state.db")
feed = json.loads(db.execute("SELECT val FROM kv WHERE key='feed-AS31898'").fetchone()[0])
for _ in range(100):
    feed["fetched"] += 1
    raw = json.dumps(feed,separators=(',',':'))
    with db:
        db.execute("UPDATE kv SET val=?,sha=? WHERE key='feed-AS31898'",
                   (raw, hashlib.sha256(raw.encode()).hexdigest()))
    reply = json.loads(subprocess.check_output([sys.argv[1],"--json","refresh"]))
    assert reply["unchanged"] and reply["metadata_only"] and not reply["pending"], reply
db.close()
assert snapshot() == before
print("PASS 100 feed metadata updates preserve nftables handles and counters")
PY
v service host/tcp/443 --skip AS31898 --commit
v service dnat/tcp/443 --skip AS31898 --commit
v service host/udp/443 --observe on --commit
c ip addr add 11.12.13.3/32 dev c0
c ip -6 addr add 2606:4700:ffaa::3/128 dev c0 nodad
ip route add 11.12.13.3 dev left
ip -6 route add 2606:4700:ffaa::3 dev left
udp_path(){
  python3 - "$client" "$src" "$web" "$1" <<'PY'
import socket,subprocess,sys
pid,src,dst,expect=sys.argv[1:]
family=socket.AF_INET6 if ':' in dst else socket.AF_INET
with socket.socket(family, socket.SOCK_DGRAM) as sock:
    sock.bind((dst,443))
    sock.settimeout(1)
    subprocess.run(["nsenter","-n","-t",pid,"--","python3","-c",
        "import socket,sys;s=socket.socket(int(sys.argv[1]),socket.SOCK_DGRAM);s.bind((sys.argv[2],int(sys.argv[4])));s.sendto(b'test',(sys.argv[3],443))",
        str(int(family)),src,dst,"53212" if expect=="pass" else "53213"],check=True)
    try:
        data,peer=sock.recvfrom(16)
        assert data==b"test" and peer[0]==src and expect=="pass"
    except socket.timeout:
        assert expect=="drop"
PY
}
test_path(){
  local result probe_ip=$2
  if c nc -s "$probe_ip" -w 1 -z "$3" "$4"; then result=pass; else result=drop; fi
  if [[ $result != "$1" ]];then echo "Expected $1 for $probe_ip -> $3 $4, got $result";exit 1;fi
}
for family in 4 6;do
  if [[ $family == 4 ]];then
    dst=198.18.1.1; web=198.18.1.3; src=11.12.13.2; both=11.12.13.3
  else
    dst=2001:db8:1::1; web=2001:db8:1::3; src=2606:4700:ffaa::2; both=2606:4700:ffaa::3
  fi
  choose_source(){
    local digest
    digest=$(v sources AS31898 "$1" | python3 -c 'import sys,json;print(json.load(sys.stdin)["policy_digest"])')
    v sources AS31898 "$1" --commit --digest "$digest"
  }
  choose_source observe
  test_path pass "$src" "$dst" 8080
  v check "$src" --port 8080 |grep '"policy_action":"observe"'
  test_path drop "$both" "$dst" 8080
  v check "$both" --port 8080 | grep '"reason":"DROP' | grep '"observed_feeds":\["AS31898"\]'
  v status |python3 -c 'import json,sys;c=json.load(sys.stdin)["source_hits"]; assert c["AS31898"]>=2 and c["DROP4"]+c["DROP6"]>=1,c'
  choose_source block
  test_path drop "$src" "$dst" 8080
  test_path pass "$src" "$web" 443
  test_path pass "$src" "$dst" 443
  test_path drop "$both" "$web" 443
  test_path drop "$both" "$dst" 443
  v check "$src" --port 8080 | grep '"reason":"AS31898"'
  v check "$src" --dnat |grep '"policy_action":"no-match"' |grep '"excluded_feeds":\["AS31898"\]'
  v check "$both" --dnat |grep '"reason":"DROP'
  v check "$src" --udp |grep '"policy_action":"observe"'
  v check "$src" --udp --dnat |grep outside-scope
  udp_path pass
  v status |python3 -c 'import json,sys;c=json.load(sys.stdin)["entry_counters"]["host/udp/443"];assert c["action"]=="observe" and c["packets"]==1,c'
  v service host/udp/443 --observe off --commit
  udp_path drop
  v status |python3 -c 'import json,sys;c=json.load(sys.stdin)["entry_counters"]["host/udp/443"];assert c["action"]=="drop" and c["packets"]==1,c'
  v service host/udp/443 --observe on --commit
  v list block add "$src"
  test_path drop "$src" "$web" 443
  test_path drop "$src" "$dst" 443
  v list block del "$src"
  v list allow add "$both" --entry host/tcp/443
  test_path pass "$both" "$web" 443
  test_path drop "$both" "$dst" 443
  v list block add "$src" --entry dnat/tcp/443
  test_path pass "$src" "$web" 443
  test_path drop "$src" "$dst" 443
  v service dnat/tcp/443 --observe on --commit
  test_path pass "$src" "$dst" 443
  v service dnat/tcp/443 --observe off --commit
  v health
  echo "PASS IPv$family real ingress isolation / local exception / AS + DROP overlap / translation"
done

# Make the client the first exact address in the second partition. Exercise
# the live packet path and incremental deletes across an actual set boundary.
generation=$(v status |python3 -c 'import json,sys;print(json.load(sys.stdin)["generation"])')
python3 - "$tmp/rules.toml" "$generation" <<'PY'
import sys
with open(sys.argv[1],"w") as f:
    print(f"schema=6\nbase_generation={int(sys.argv[2])}\nprofile='light'\nmode='host'\nasns=[]\nwatch_sources=[]\ndrop_feed=false\nblock=[",file=f)
    for n in range(65536):
        print(f'"10.10.{n//256}.{n%256}/32","2001:db8::{n:x}/128",',file=f)
    print('"198.18.1.2/32","2001:db8:1::2/128"]',file=f)
PY
digest=$(v plan "$tmp/rules.toml" |python3 -c 'import json,sys;print(json.load(sys.stdin)["policy_digest"])')
v apply "$tmp/rules.toml" --commit --digest "$digest"
for family in 4 6;do
  if [[ $family == 4 ]];then dst=198.18.1.1; src=198.18.1.2; else dst=2001:db8:1::1; src=2001:db8:1::2;fi
  probe drop "$dst" 8080
  v list block del "$src"
  probe pass "$dst" 8080
  v list block add "$src"
  probe drop "$dst" 8080
  v health
  echo "PASS IPv$family partition boundary, live delete and re-add"
done
