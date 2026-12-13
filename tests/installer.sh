#!/usr/bin/env bash
# No credentials, network or real elevation in this suite.
set -euo pipefail
[[ $EUID != 0 && -d /run/systemd/system && ! -e /usr/local/sbin/vps-security ]]
sandbox=$(mktemp -d)
trap 'rm -f -- "$sandbox"/{elevated,seen,install.sh,trace,broken,vps-security-{x86_64,aarch64}-linux-musl};rmdir "$sandbox"' EXIT
export sandbox TMPDIR="$sandbox"
export revision=1111111111111111111111111111111111111111
for a in x86_64 aarch64; do printf 'fixture %s' "$a" >"$sandbox/vps-security-$a-linux-musl";done
bash scripts/prepare-installer.sh v3.0.1 "$revision" "$sandbox"
script="$sandbox/install.sh"
sudo(){ touch "$sandbox/elevated";return 1; }
uname(){ case "$1" in -s) echo Linux;; -m) echo "$arch";; *) return 1;; esac; }
nft(){ return 1; }
curl(){
  case "$fault" in
    partial) printf 'touch %q\n' "$sandbox/elevated"; return 18 ;;
    dns) return 6 ;;
    ok) echo 'echo verified'; return 0 ;;
  esac
  echo curl >>"$sandbox/seen"
  [[ $fault != transport ]] || return 22
  local dest=''
  while [[ $# -gt 1 ]];do
    case "$1" in -o) dest=$2;shift;; esac
    shift
  done
  [[ $1 == "https://github.com/baispig/vps-security/releases/download/v3.0.1/vps-security-$arch-linux-musl" ]]
  cp "$sandbox/vps-security-$arch-linux-musl" "$dest"
  if [[ $fault == hash ]]; then echo tampered >>"$dest"; fi
}
gh(){
  echo "$1" >>"$sandbox/seen"
  case "$1 $2" in
    "api repos/baispig/vps-security/releases/tags/v3.0.1")
      [[ $fault == mutable ]] && echo false || echo true;;
    "attestation verify")
      [[ "$*" == *"--source-ref refs/tags/v3.0.1"* && "$*" == *"--source-digest $revision"* && "$*" == *"--signer-workflow baispig/vps-security/.github/workflows/release.yml"* ]] || exit 32
      [[ $fault != signature ]];;
    *) exit 33;;
  esac
}
export -f sudo uname gh nft curl
export fault=none arch=x86_64
# The mocked sudo always refuses. Its marker must only appear after validation.
attempt(){
  rm -f -- "$sandbox/elevated"
  : >"$sandbox/seen"
  if bash "$script" "$@" >"$sandbox/trace" 2>&1;then echo "unexpected success $fault"; exit 1;fi
}
bash "$script" --help >/dev/null
bash "$script" --check >/dev/null
test ! -e "$sandbox/elevated"
test ! -e "$sandbox/seen"
for fault in transport hash mutable signature; do
  attempt --verify
  test ! -e "$sandbox/elevated"
done
fault=none
for arch in x86_64 aarch64; do
  attempt
  test -f "$sandbox/elevated"
  [[ $(cat "$sandbox/seen") == curl ]]
  attempt --verify
  test -f "$sandbox/elevated"
  grep -qx attestation "$sandbox/seen"
  attempt --binary "$sandbox/vps-security-$arch-linux-musl" --offline
  test -f "$sandbox/elevated"
  test ! -s "$sandbox/seen"
done
arch=other
attempt
test ! -e "$sandbox/elevated"
arch=x86_64
attempt --binary "$sandbox/vps-security-aarch64-linux-musl"
test ! -e "$sandbox/elevated"
for flag in '--mode invalid' '--ssh-port 65536' '--ssh-port 0' '--mode' '--unknown'; do
  read -r -a args <<<"$flag"
  attempt "${args[@]}"
  test ! -e "$sandbox/elevated"
  test ! -s "$sandbox/seen"
done
# Test the actual copyable README entry point in a shell without pipefail.
quick=$(awk '/^\(s=\$\(curl /{ print; exit }' README.md)
version=$(awk -F'"' '/^version = /{print $2; exit}' Cargo.toml)
url="https://github.com/baispig/vps-security/releases/download/v$version/install.sh"
# shellcheck disable=SC2016
printf -v expected '(s=$(curl -qfsSL %s) && bash -c "$s" --)' "$url"
[[ $quick == "$expected" ]]
grep -Fqx "$quick" "docs/releases/v$version.md"
test "$(grep -Fc "$url" docs/install.md)" -ge 5
for fault in dns partial ok; do
  code=0
  bash -c "$quick" >"$sandbox/trace" || code=$?
  case "$fault" in
    partial) test "$code" = 18 ;;
    dns) test "$code" = 6 ;;
    ok) test "$code" = 0; grep -qx verified "$sandbox/trace" ;;
  esac
  test ! -e "$sandbox/elevated"
done
echo 'PASS installer checks, both architectures, pinned files and optional provenance before sudo'
