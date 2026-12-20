#!/usr/bin/env bash
# One-way build mirror for a Windows checkout. Run from WSL as the developer.
set -euo pipefail
umask 077
src=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
[[ -f "$src/Cargo.lock" && -f "$src/src/main.rs" && $EUID != 0 ]] || {
  echo 'Run scripts/wsl-dev.sh as a normal user from the VPS Security checkout.' >&2
  exit 1
}
for tool in rsync flock findmnt; do
  command -v "$tool" >/dev/null || { echo "Missing $tool" >&2; exit 1; }
done
native() {
  case "$(findmnt -n -T "$1" -o FSTYPE)" in
    ext4|xfs|btrfs) return 0 ;;
    *) echo "Expected a Linux filesystem at $1" >&2; exit 1 ;;
  esac
}
native "$HOME"
key=$(printf '%s' "$src" | sha256sum)
cache="$HOME/.cache/vps-security/ws-${key:0:20}"
work="$cache/source"
[[ $(realpath -m -- "$cache") == "$cache" ]] || exit 1
mkdir -p -- "$cache"
cd -P -- "$cache"
[[ $PWD == "$cache" && -O . && ! -L .lock ]] || exit 1
native .
exec 9>.lock
flock 9
if [[ ! -f .checkout ]]; then
  [[ ! -e source ]] || exit 1
  printf '%s\n' "$src" >.checkout
fi
[[ $(<.checkout) == "$src" && ! -L source && ! -L target && ! -L tmp ]] || exit 1
mkdir -p source target tmp
# Only this private, disposable mirror may lose stale source files.
[[ $(realpath -- source) == "$work" && ! -e source/.git && -O source ]] || exit 1
for dir in source target tmp; do native "$dir"; done
export CARGO_TARGET_DIR="$cache/target" TMPDIR="$cache/tmp"
export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
export RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}"
# wsl.exe -- bash does not source the interactive Rust profile.
export PATH="$CARGO_HOME/bin:$PATH"
unset CARGO_BUILD_TARGET_DIR CARGO_BUILD_BUILD_DIR
for dir in "$CARGO_HOME" "$RUSTUP_HOME"; do
  if [[ -d $dir ]]; then native "$dir"; fi
done
rsync -rc --delete --prune-empty-dirs \
  --include='/.github/' --include='/.github/workflows/' --include='/.github/workflows/*.yml' \
  --include='/Cargo.toml' --include='/Cargo.lock' --include='/README.md' \
  --include='/src/' --include='/src/**/' --include='/src/**.rs' --include='/src/web/*.html' --include='/src/web/*.css' --include='/src/web/*.js' \
  --include='/scripts/' --include='/scripts/*.sh' --include='/scripts/*.ps1' \
  --include='/docs/' --include='/docs/**/' --include='/docs/**.md' --include='/docs/benchmarks/*.json' \
  --include='/tests/' --include='/tests/**/' --include='/tests/**.py' \
  --include='/tests/**.sh' \
  --exclude='*' "$src/" "$work/"
cd -- "$work"
if (( $# == 0 )); then set -- cargo test --locked; fi
"$@"
