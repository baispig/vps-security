#!/usr/bin/env bash
# Offline negative tests. No credentials, network requests or actual elevation.
set -euo pipefail
[[ $EUID != 0 && -d /run/systemd/system ]]
sandbox=$(mktemp -d)
trap 'rm -f -- "$sandbox"/{elevated,seen};rmdir "$sandbox"' EXIT
export sandbox TMPDIR="$sandbox"
export revision=1111111111111111111111111111111111111111
sudo(){ touch "$sandbox/elevated";return 1; }
uname(){ if [[ $fault == architecture ]];then echo other;else echo x86_64;fi; }
gh(){
  echo "$1" >>"$sandbox/seen"
  case "$1 $2" in
    "api repos/baispig/vps-security/releases/tags/v3.0.0")
      [[ $fault == mutable ]] && echo false || echo true;;
    "api repos/baispig/vps-security/commits/v3.0.0")
      [[ $fault == tag ]] && echo invalid || echo "$revision";;
    "release download")
      local dir=${!#}
      local f=vps-security-x86_64-linux-musl
      printf '#!/bin/sh\necho "vps-security 3.0.0"\n' > "$dir/$f"
      if [[ $fault == version ]];then echo 'echo stale' >> "$dir/$f";fi
      (cd "$dir";sha256sum "$f" >SHA256SUMS)
      if [[ $fault == hash ]];then echo '#modified' >> "$dir/$f";fi;;
    "attestation verify")
      [[ "$*" == *"--source-ref refs/tags/v3.0.0"* && "$*" == *"--source-digest $revision"* && "$*" == *"--signer-workflow baispig/vps-security/.github/workflows/release.yml"* ]] || exit 32
      [[ $fault != signature && ( $fault != manifest || $3 != */SHA256SUMS ) ]];;
    *) exit 33;;
  esac
}
export -f sudo uname gh
export fault
for fault in architecture mutable tag signature manifest hash version good; do
  : >"$sandbox/seen"
  if bash scripts/install.sh >/dev/null 2>&1;then exit 1;fi
  if [[ $fault == good ]];then
    test -f "$sandbox/elevated"
    [[ $(grep -c attestation "$sandbox/seen") == 2 ]]
  else
    test ! -f "$sandbox/elevated"
  fi
done
echo "PASS installer trust gates before elevation"
