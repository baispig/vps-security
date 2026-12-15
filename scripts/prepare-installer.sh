#!/usr/bin/env bash
# Render release pins only from binaries produced by this workflow run.
set -euo pipefail
tag=$1
commit=$2
dist=$3
bundle=$4
[[ -s $bundle && $(wc -c < "$bundle") -le 65536 ]]
proof=$(base64 -w0 < "$bundle")
[[ $tag =~ ^v6\.[0-9]+\.[0-9]+(-rc\.[1-9][0-9]*)?$ && $commit =~ ^[0-9a-f]{40}$ ]]
for arch in x86_64 aarch64; do test -s "$dist/vps-security-$arch-linux-musl"; done
x=$(sha256sum <"$dist/vps-security-x86_64-linux-musl")
arm=$(sha256sum <"$dist/vps-security-aarch64-linux-musl")
sed -e "s|^proof=.*|proof=$proof|" -e "s/^tag=.*/tag=$tag/" -e "s/^commit=.*/commit=$commit/" \
    -e "s/^sha_x86_64=.*/sha_x86_64=${x%% *}/" \
    -e "s/^sha_aarch64=.*/sha_aarch64=${arm%% *}/" \
    "$(dirname "$0")/install.sh" >"$dist/install.sh"
for field in "tag=$tag" "commit=$commit" "sha_x86_64=${x%% *}" "sha_aarch64=${arm%% *}"; do
  grep -Fxq "$field" "$dist/install.sh"
done
