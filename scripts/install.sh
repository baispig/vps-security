#!/usr/bin/env bash
# Bootstraps the static Rust binary. Does not interpret TOML, receipts or firewall rules.
set -euo pipefail
umask 077
repo=baispig/vps-security
tag=v2.0.0
arch=$(uname -m)
case "$arch" in x86_64|aarch64) ;; *) echo "AMD64 or ARM64 required" >&2; exit 1;; esac
file="vps-security-$arch-linux-musl"
base="https://github.com/$repo/releases/download/$tag"
tmp=$(mktemp -d)
trap 'rm -f -- "$tmp/$file" "$tmp/SHA256SUMS"; rmdir "$tmp"' EXIT
if [[ -n "${VPS_LOCAL_BINARY:-}" ]]; then
  # Local development: only use this mode for your own trusted build.
  cp -- "$VPS_LOCAL_BINARY" "$tmp/$file"
else
  for asset in "$file" SHA256SUMS; do
    curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
      --connect-timeout 15 --max-time 180 "$base/$asset" -o "$tmp/$asset"
  done
  (cd "$tmp"; grep -E "^[a-f0-9]{64}  $file$" SHA256SUMS | sha256sum --strict -c -)
  if [[ "${VPS_VERIFY_ATTESTATION:-0}" == 1 ]]; then
    gh attestation verify "$tmp/$file" --repo "$repo" --source-ref "refs/tags/$tag" \
      --signer-workflow "$repo/.github/workflows/release.yml"
  fi
fi
chmod 700 "$tmp/$file"
test "$("$tmp/$file" --version)" = "vps-security ${tag#v}"
as_root(){
  if [[ $EUID == 0 ]]; then "$@"; else sudo --preserve-env=SSH_CONNECTION "$@"; fi
}
test -d /run/systemd/system || { echo 'systemd required' >&2; exit 1; }
if ! command -v nft >/dev/null && [[ ! -x /usr/sbin/nft ]]; then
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
if ! as_root /usr/local/sbin/vps-security --json status | grep -q '"configured":true'; then
  as_root /usr/local/sbin/vps-security init --safe "$@"
else
  echo "Existing policy retained. Run vps-security status to review."
fi
