#!/usr/bin/env bash
# Compare the golden tarball's member list against every overlay entry.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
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
# The automatic-update status watch and its activation link must both ship.
for entry in     $'f\t0644\t./usr/lib/systemd/user/avalonos-update-center-notify.path'     $'l\t0777\t./usr/lib/systemd/user/niri.service.wants/avalonos-update-center-notify.path'; do
    if ! cut -f1,2,4 "$MANIFEST" | grep -Fqx "$entry"; then
        echo 'golden-manifest-test: missing automatic update watch entry or incorrect mode' >&2
        exit 1
    fi
done
if [ "$(readlink "$SRC/usr/lib/systemd/user/niri.service.wants/avalonos-update-center-notify.path")" != '../avalonos-update-center-notify.path' ]; then
    echo 'golden-manifest-test: incorrect automatic update watch link' >&2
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
