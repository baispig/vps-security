#!/usr/bin/env bash
# Run ONLY in the disposable Ubuntu cloud-init guest with the test operator.
set -euo pipefail
[[ $(cat /var/lib/cloud/data/instance-id) == vps-security-600 && $(id -un) == lab ]]
umask 077
v(){ sudo --preserve-env=SSH_CONNECTION /usr/local/sbin/vps-security --json "$@"; }
sudo sshd -T | grep '^loglevel VERBOSE$'
sudo sshd -T | grep '^authenticationmethods publickey$'
v defense | grep -q '"publickey":"detailed"'
sudo ip netns add fixture
sudo ip link add lab0 type veth peer peer0 netns fixture
sudo ip address add 192.0.2.1/30 dev lab0
sudo ip link set lab0 up
sudo ip -n fixture addr add 192.0.2.2/30 dev peer0
sudo ip -n fixture link set peer0 up
sudo ip -n fixture link set lo up
v check 192.0.2.2 --port 22 | grep -q '"management_exemption":false'
mkdir key-test
cd key-test
ssh-keygen -t ed25519 -q -N '' -f ./accepted
ssh-keygen -t ed25519 -q -N '' -f ./untrusted
cp -p ../.ssh/authorized_keys original
restore(){
  cat original >../.ssh/authorized_keys
  sudo ip netns delete fixture
  sudo ip link delete lab0 2>/dev/null || true
}
trap restore EXIT
cat accepted.pub >> ../.ssh/authorized_keys
printf '192.0.2.1 %s\n' "$(cat /etc/ssh/ssh_host_ed25519_key.pub)" >hosts
probe(){
  sudo ip netns exec fixture runuser -u lab -- ssh -n -F /dev/null -o BatchMode=yes \
    -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$PWD/hosts" -o ConnectTimeout=5 \
    -o IdentitiesOnly=yes -o PreferredAuthentications=publickey "$@" lab@192.0.2.1 true
}
check(){
  v logins | python3 -c '
import json,sys
d=json.load(sys.stdin)
events=[r for r in d["logins"] if r["source"]=="192.0.2.2/32"]
if len(events)!=int(sys.argv[1]): sys.exit(1)
assert events[-1]["result"]=="accepted" and events[-1]["account"]=="lab"
assert events[-1]["fingerprint"]==sys.argv[2]
assert all(r["method"]=="publickey" for r in events)
if len(events)>1:
    assert events[0]["result"]=="failed" and events[0]["fingerprint"] is None
' "$1" "$(ssh-keygen -l -f accepted.pub | awk '{print $2}')"
}
wait_events(){
  for _ in {1..30}; do if check "$1"; then return; fi; sleep 1; done
  v defense
  exit 1
}
probe -i "$PWD/untrusted" -i "$PWD/accepted"
wait_events 1
v events --kind new_key | grep -q '192.0.2.2/32'
sudo systemctl restart vps-security-v6-journal.service
if probe -i "$PWD/untrusted"; then exit 1; fi
wait_events 2
v logins | python3 -c '
import sys,json
s=json.load(sys.stdin)["ssh_today"]
assert s["key_rejections"]>=2 and s["publickey_failed"]==1, s
'
echo "PASS real SSH multi-key success, new fingerprint, listener restart and one failed key session"
