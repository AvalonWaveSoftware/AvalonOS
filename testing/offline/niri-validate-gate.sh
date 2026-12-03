#!/usr/bin/env bash
# Validate the shipped config and prove malformed focus-ring syntax is rejected.
set -euo pipefail
(($# <= 1)) || { echo "Usage: $0 [config]" >&2; exit 2; }
root=$(cd "$(dirname "$0")/../.." && pwd)
cfg=${1:-$root/overlay/etc/niri/config.kdl}
[[ -r $cfg ]] || { echo "Cannot read config: $cfg" >&2; exit 1; }
rpm -q niri
niri validate -c "$cfg"
work=$(mktemp -d /tmp/niri-validate-gate.XXXXXXXX)
trap 'rm -rf "$work"' EXIT
awk '/^[[:space:]]*focus-ring \{ off; \}[[:space:]]*$/ { sub(/off;/, "off"); found++ } { print } END { if (found != 1) exit 1 }' "$cfg" > "$work/negative.kdl"
if niri validate -c "$work/negative.kdl"; then
    echo 'Negative control unexpectedly validated.' >&2; exit 1
fi
echo 'PASS: niri config validates and malformed focus-ring is rejected.'
