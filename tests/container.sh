#!/bin/sh
# Disposable Docker container only. No host networking or writable source mounts.
set -eu
test -f /.dockerenv
test "$VPS_ISOLATED" = yes
# shellcheck disable=SC1091
. /etc/os-release
echo "$PRETTY_NAME $(uname -m)"
case "$ID" in
 debian|ubuntu)
 export DEBIAN_FRONTEND=noninteractive
 apt-get -o Acquire::Retries=3 -qq update
 apt-get -o Acquire::Retries=3 -y -qq install --no-install-recommends nftables ca-certificates ;;
 opensuse*)
 if ! zypper --non-interactive install --no-recommends nftables ca-certificates; then
   # Rolling mirrors can publish repomd before all referenced files arrive.
   # Retry against the openSUSE origin inside this disposable container only.
   if [ "$ID" = opensuse-tumbleweed ] && [ "$(uname -m)" = x86_64 ]; then
     sed -i 's|^baseurl=https\?://download\.opensuse\.org/|baseurl=https://downloadcontent.opensuse.org/|' /etc/zypp/repos.d/repo-oss.repo
     zypper --non-interactive install --repo repo-oss --no-recommends nftables ca-certificates
   else
     zypper --non-interactive install --no-recommends nftables ca-certificates
   fi
 fi ;;
 *) exit 2 ;;
esac
v(){ /bin/vps-security --json "$@"; }
v --version | grep '^vps-security 6\.'
nft --version
nft add table inet other_application
nft add chain inet other_application untouched
nft list table inet other_application >/tmp/before
v init --mode docker --offline --no-auto-ban
v status | grep '"guard":false' | grep '"rate":true' | grep '"ssh_defense":"paused"'
v defense resume --commit
v status | grep '"ssh_defense":"enabled"'
v health | grep '"ok":true'
v list block add 192.0.2.0/24
v list allow add 192.0.2.2
v check 192.0.2.1 --port 80 --dnat | grep '"block"'
v check 192.0.2.2 --port 443 | grep '"exempt"'
v check 192.0.2.1 --port 8443 --dnat | grep outside-scope
v ban 198.51.100.2 --for 1h
v ban 2001:db8::1 --for 10m
v ban 198.51.100.2 --for 24h
v trust 2001:db8::8 --for 1h
v health | grep '"ok":true'
v export >/tmp/check.toml
v plan /tmp/check.toml
digest=$(v plan /tmp/check.toml |sed -n 's/.*"policy_digest":"\([a-f0-9]*\)".*/\1/p')
v apply /tmp/check.toml --commit --digest "$digest"
v observe on --commit
v health | grep observe
v observe off --commit
v unban 198.51.100.2
v unban 2001:db8::1
v trust 2001:db8::8 --revoke
v profile standard --commit
v health | grep '"ok":true'
v history | grep revision
if v ban 127.0.0.1 --for 1h; then exit 1; fi
if v list allow add 0.0.0.0/0; then exit 1; fi
nft delete table inet vps_guard6
v health --repair | grep '"ok":true'
nft flush chain inet vps_guard6 sources
if v health --repair; then exit 1; fi
nft list table inet other_application >/tmp/after
test "$(cat /tmp/before)" = "$(cat /tmp/after)"
echo "PASS $PRETTY_NAME"
