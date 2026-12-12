#!/usr/bin/env bash
# Build the TEST-ONLY typist variants the autotyper gates need, offline against
# the Fedora crate registry, from a scratch copy (the tree is left untouched):
#   OUT/hooks/avalonos-autotyper    --features test-hooks  (never shipped)
#   OUT/old-ffi/avalonos-autotyper  hooks + fixtures/autotyper-old-ffi.patch
#                                   (reintroduces the P-M6 FFI bug; negative control)
# The shipped binary (no features) comes from the RPM and is checked separately
# by autotyper-release-hooks-gate.sh.
set -euo pipefail
(( $# == 1 )) || { echo "usage: $0 OUTDIR" >&2; exit 2; }
root="$(cd "$(dirname "$0")/../.." && pwd)"
out="$(mkdir -p "$1" && cd "$1" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
export CARGO_HOME="$tmp/cargo-home"
mkdir -p "$CARGO_HOME"
printf '[source.crates-io]\nreplace-with="f"\n[source.f]\ndirectory="/usr/share/cargo/registry"\n[net]\noffline=true\n' > "$CARGO_HOME/config.toml"
mkdir -p "$tmp/hooks" "$tmp/old"
cp -r "$root/autotyper" "$tmp/hooks/autotyper"
cp -r "$root/autotyper" "$tmp/old/autotyper"
(cd "$tmp/old" && patch -p1 --no-backup-if-mismatch < "$root/testing/offline/fixtures/autotyper-old-ffi.patch")
for v in hooks old; do
    (cd "$tmp/$v/autotyper" && CARGO_TARGET_DIR="$tmp/target-$v" cargo build --release --offline --features test-hooks)
done
mkdir -p "$out/hooks" "$out/old-ffi"
install -m 0755 "$tmp/target-hooks/release/avalonos-autotyper" "$out/hooks/avalonos-autotyper"
install -m 0755 "$tmp/target-old/release/avalonos-autotyper" "$out/old-ffi/avalonos-autotyper"
echo "built: $out/hooks/avalonos-autotyper $out/old-ffi/avalonos-autotyper"
