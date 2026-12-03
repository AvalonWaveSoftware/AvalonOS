#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cp "$root/rust/Cargo.lock" "$tmp/Cargo.lock"
export CARGO_HOME="$tmp/cargo-home"
# shellcheck source=scripts/rust-offline-env.sh
. "$root/scripts/rust-offline-env.sh"
cd "$root/rust"
rc=0
cargo build --release --frozen --offline || rc=$?
if (( rc == 0 )); then cargo test --frozen --offline || rc=$?; fi
if ! cmp -s Cargo.lock "$tmp/Cargo.lock"; then
    echo 'FAIL: Cargo.lock changed' >&2
    exit 1
fi
if (( rc != 0 )); then echo "FAIL: offline Cargo command rc=$rc" >&2; exit "$rc"; fi
echo 'PASS: frozen offline build and test; lockfile unchanged'
