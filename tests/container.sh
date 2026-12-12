#!/bin/sh
# Only run in a disposable container with its own network namespace.
set -eu
test -f /.dockerenv
test "${TEST_ISOLATED_NFT:-}" = 1
cd /src
. /etc/os-release
case "$ID" in
    debian|ubuntu)
        export DEBIAN_FRONTEND=noninteractive
        apt-get -o Acquire::Retries=3 -qq update
        apt-get -o Acquire::Retries=3 -y -qq install --no-install-recommends python3 nftables ca-certificates
        ;;
    opensuse*)
        zypper --non-interactive install --no-recommends python3 nftables ca-certificates
        ;;
    *) exit 1 ;;
esac
python3 --version
nft --version
sh -n vps-security.sh
bash -n vps-security.sh
sh vps-security.sh --help
bash vps-security.sh install --help
python3 -I tests/test_security.py
