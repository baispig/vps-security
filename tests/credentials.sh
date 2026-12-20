#!/usr/bin/env bash
# Sourced in the private cloud guest harness. Never send a private key to the guest.
[[ -n ${vm:?} && -d ${lab:?} && $PWD == "$lab" && -f ${menu_script:?} ]]
# shellcheck disable=SC2016
guest 'test "$(cat /var/lib/cloud/data/instance-id)" = vps-security-600'
vpscli="sudo --preserve-env=SSH_CONNECTION /usr/local/sbin/vps-security --json"
json_value(){ python3 -c 'import json,sys;print(json.load(sys.stdin)[sys.argv[1]])' "$1"; }
device_login(){
  local identity=$1
  shift
  ssh -F /dev/null -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$lab/hosts" -o ConnectTimeout=10 -i "$lab/$identity" -p "$(cat port)" lab@127.0.0.1 "$@"
}
stage_device(){
  local digest
  digest=$(guest "$vpscli credentials $*" | json_value policy_digest)
  guest "$vpscli credentials $* --commit --digest $digest" | json_value confirmation_code
}
for i in phone laptop;do ssh-keygen -q -t ed25519 -f "$i" -N '';done
phone=$(cut -d' ' -f1-2 phone.pub)
laptop=$(cut -d' ' -f1-2 laptop.pub)
old=$(ssh-keygen -lf phone.pub|awk '{print $2}')
guest "$vpscli credentials"
guest 'sudo --preserve-env=SSH_CONNECTION python3 menu_ssh.py credentials'
guest 'bash -se' <<'CREDENTIALS'
set -euo pipefail
printf 'lab:%s\n' "$(openssl rand -hex 24)" | sudo chpasswd
echo 'PasswordAuthentication yes' | sudo tee /etc/ssh/sshd_config.d/10-lab.conf >/dev/null
sudo sshd -t
sudo systemctl reload ssh
CREDENTIALS
guest 'sudo python3 -' <"$(dirname "$menu_script")/password.py" > pw
test -s pw
printf '%s\n' '#!/bin/sh' 'cat pw' > askpass
chmod 700 askpass
pw_login(){
  DISPLAY=:0 SSH_ASKPASS_REQUIRE=force SSH_ASKPASS="$lab/askpass" ssh -F /dev/null -o NumberOfPasswordPrompts=1 -o PreferredAuthentications=password -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$lab/hosts" -p "$(cat port)" lab@127.0.0.1 "$@" </dev/null
}
pw_login true
echo "PASS generated password works"
migrate(){
    local args digest
    args="migrate --device phone --public-key '$phone'"
    digest=$(pw_login "$vpscli credentials $args" | json_value policy_digest)
    pw_login "$vpscli credentials $args --commit --digest $digest" | json_value confirmation_code
}
first=$(migrate)
if [[ ${VPS_CREDENTIAL_TIMEOUT:-0} == 1 ]];then
    device_login phone "$vpscli confirm $first" >/dev/null
    sleep 125
    for _ in {1..10};do
      if guest "$vpscli status" | grep -q '"pending_until":null';then break;fi
      sleep 2
    done
    pw_login true
    if device_login phone true;then exit 1;fi
    echo "PASS migration timeout restored old method"
    first=$(migrate)
fi
if guest "$vpscli confirm $first"; then exit 1; fi
again=$(device_login phone "$vpscli confirm $first" | json_value confirmation_code)
guest 'sudo sshd -T' | grep '^authenticationmethods publickey$'
device_login phone "$vpscli confirm $again"
if pw_login true;then exit 1;fi
rm -f -- pw askpass
guest "$vpscli credentials" | grep -Fq "$old"
next=$(stage_device "rotate --device laptop --public-key '$laptop' --fingerprint $old")
device_login phone true
if device_login phone "$vpscli confirm $next";then exit 1;fi
device_login laptop "$vpscli confirm $next"
if device_login phone true;then exit 1;fi
device_login laptop true
guest "$vpscli credentials"
next=$(stage_device "revoke --fingerprint $(ssh-keygen -lf laptop.pub|awk '{print $2}')")
guest "$vpscli confirm $next"
if device_login laptop true;then exit 1;fi
guest "$vpscli credentials remind --days 5"
guest "$vpscli credentials" | grep -q '"remaining_days":5'
guest "sudo systemctl start vps-security-v6-monitor.service && $vpscli events --kind password_expiry" | grep -q password_expiry
guest "$vpscli credentials remind --days 0"
digest=$(guest "$vpscli ssh-access reset"|json_value policy_digest)
code=$(guest "$vpscli ssh-access reset --commit --digest $digest"|json_value confirmation_code)
guest "$vpscli confirm $code"
ssh-keygen -q -t ed25519 -f original -N ''
guest 'cat >> .ssh/authorized_keys' < original.pub
device_login original true
ssh-keygen -q -t ed25519 -f spare -N ''
next=$(stage_device "rotate --device spare --public-key '$(cut -d' ' -f1-2 spare.pub)' --fingerprint $(ssh-keygen -lf original.pub|awk '{print $2}')")
device_login spare "$vpscli confirm $next"
if device_login original true; then exit 1;fi
device_login spare true
guest true
rm -f -- original original.pub spare spare.pub
echo 'PASS original authorized_keys key rejected, other devices unaffected'
guest 'sudo rm -f /etc/ssh/sshd_config.d/10-lab.conf && sudo passwd -l lab && sudo systemctl reload ssh'
guest "$vpscli health" >/dev/null
rm -f -- phone phone.pub laptop laptop.pub
echo "PASS SSH migration, wrong proof rejected, automatic rotation and revocation"
