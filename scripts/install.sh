#!/usr/bin/env bash
# Install only an immutable, attested public v3 release. Verify this file first.
set -euo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
repo=baispig/vps-security
tag=v3.0.0
arch=$(uname -m)
case "$arch" in x86_64|aarch64) ;; *) echo "AMD64 or ARM64 required" >&2; exit 1;; esac
file="vps-security-$arch-linux-musl"
test -d /run/systemd/system || { echo 'systemd required' >&2; exit 1; }
command -v gh >/dev/null || { echo 'GitHub CLI with attestation verification required' >&2;exit 1; }
test "$(gh api "repos/$repo/releases/tags/$tag" --jq '.immutable and (.draft|not) and (.prerelease|not)')" = true
commit=$(gh api "repos/$repo/commits/$tag" --jq '.sha')
[[ $commit =~ ^[a-f0-9]{40}$ ]]
tmp=$(mktemp -d)
trap 'rm -f -- "$tmp/$file" "$tmp/SHA256SUMS"; rmdir "$tmp"' EXIT
gh release download "$tag" --repo "$repo" -p "$file" -p SHA256SUMS --dir "$tmp"
for asset in "$file" SHA256SUMS; do
  gh attestation verify "$tmp/$asset" --repo "$repo" --source-ref "refs/tags/$tag" \
    --source-digest "$commit" --signer-workflow "$repo/.github/workflows/release.yml"
done
(cd "$tmp"; grep -E "^[a-f0-9]{64}  $file$" SHA256SUMS | sha256sum --strict -c -)
chmod 700 "$tmp/$file"
test "$("$tmp/$file" --version)" = "vps-security ${tag#v}"
as_root(){
  if [[ $EUID == 0 ]]; then "$@"; else sudo --preserve-env=SSH_CONNECTION "$@"; fi
}
if ! command -v nft >/dev/null; then
  . /etc/os-release
  case "$ID" in
    debian|ubuntu)
      as_root apt-get update
      as_root apt-get install -y --no-install-recommends nftables ca-certificates iproute2 ;;
    opensuse*|suse)
      as_root zypper --non-interactive install --no-recommends nftables ca-certificates iproute2 ;;
    *) echo "Install nftables first" >&2; exit 1;;
  esac
fi
as_root "$tmp/$file" install
state=$(as_root /usr/local/sbin/vps-security --json status)
if [[ $state == *'"configured":false'* ]]; then
  as_root /usr/local/sbin/vps-security init --safe "$@"
else
  echo "Existing v3 policy retained. Check vps-security status."
fi
