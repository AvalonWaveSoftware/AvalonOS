#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
fixtures="$root/testing/offline/rofi-config-fixtures"
script="$root/overlay/usr/libexec/avalonos/rofi-config-migrate"
export AVALONOS_ROFI_SKEL="$root/overlay/etc/skel/.config/rofi/config.rasi"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
export HOME="$work/home" XDG_CONFIG_HOME="$work/home/.config"
mkdir -p "$XDG_CONFIG_HOME/rofi"
config="$XDG_CONFIG_HOME/rofi/config.rasi"
passed=0 failed=0
result() {
    if "$@"; then printf 'ok: %s\n' "$label"; ((passed+=1));
    else printf 'FAIL: %s\n' "$label"; ((failed+=1)); fi
}
for fixture in "$fixtures"/skel-config-*.rasi; do
    cp "$fixture" "$config"
    label="check migrate $(basename "$fixture")"; result test "$("$script" --check)" = migrate
    "$script"
    label="migrate $(basename "$fixture")"; result cmp -s "$config" "$AVALONOS_ROFI_SKEL"
    touch -t 202001010000 "$config"
    cp -p "$config" "$work/reference"
    "$script"
    same_mtime() { [[ ! "$config" -ot "$work/reference" && ! "$config" -nt "$work/reference" ]]; }
    label="second run mtime unchanged $(basename "$fixture")"; result same_mtime
done
cp "$fixtures/skel-config-2c4bf5db34ae.rasi" "$config"
python3 - "$config" <<'PYEDIT'
import sys
from pathlib import Path
path = Path(sys.argv[1])
data = bytearray(path.read_bytes())
data[0] ^= 1
path.write_bytes(data)
PYEDIT
cp "$config" "$work/reference"
label='check edited keep'; result test "$("$script" --check)" = keep
"$script"
label='edited unchanged'; result cmp -s "$config" "$work/reference"
rm "$config"
cp "$fixtures/skel-config-2c4bf5db34ae.rasi" "$work/target"
ln -s "$work/target" "$config"
label='check symlink keep'; result test "$("$script" --check)" = keep
"$script"
label='symlink intact'; result test -L "$config"
label='symlink target unchanged'; result cmp -s "$work/target" "$fixtures/skel-config-2c4bf5db34ae.rasi"
rm "$config"
label='check absent'; result test "$("$script" --check)" = absent
"$script"
label='absent unchanged'; result test ! -e "$config"
if [[ $(id -u) == 0 ]]; then
    cp "$fixtures/skel-config-2c4bf5db34ae.rasi" "$config"
    chown nobody "$config"
    label='check other owner keep'; result test "$("$script" --check)" = keep
    "$script"
    label='other owner unchanged'; result cmp -s "$config" "$fixtures/skel-config-2c4bf5db34ae.rasi"
else
    printf 'ok: other owner skipped (not root)\n'
fi
printf 'rofi-config-migrate-test: %s passed, %s failed\n' "$passed" "$failed"
(( failed == 0 ))
