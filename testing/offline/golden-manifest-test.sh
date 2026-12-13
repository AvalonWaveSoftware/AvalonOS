#!/usr/bin/env bash
# Compare the golden tarball's member list against every overlay entry.
set -euo pipefail
export LC_ALL=C
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SRC="$ROOT/overlay"
MANIFEST="$ROOT/packaging/overlay.manifest"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

grep -v '^#' "$MANIFEST" | cut -f4 | sort > "$tmp/listed"
(cd "$SRC" && find . -mindepth 0 \( -type f -o -type d -o -type l \) | sort) > "$tmp/actual"
if ! diff -u "$tmp/listed" "$tmp/actual"; then
    echo 'golden-manifest-test: overlay/ and packaging/overlay.manifest disagree' >&2
    exit 1
fi
# Special files are excluded from the member list and cannot be packaged.
(cd "$SRC" && find . ! -type f ! -type d ! -type l -print) > "$tmp/special"
if [ -s "$tmp/special" ]; then
    echo 'golden-manifest-test: overlay/ contains unsupported special files:' >&2
    cat "$tmp/special" >&2
    exit 1
fi
echo 'golden-manifest-test: overlay matches manifest'
