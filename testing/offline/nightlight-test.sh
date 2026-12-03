#!/bin/bash
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
wrapper=${NIGHTLIGHT_WRAPPER:-$root/overlay/usr/libexec/avalonos/nightlight}
toggle=$root/overlay/usr/libexec/avalonos/nightlight-toggle
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/config/avalonos"
export PATH="$tmp/bin:$PATH" XDG_CONFIG_HOME="$tmp/config" WAYLAND_DISPLAY=wayland-test
export AVALONOS_NIGHTLIGHT_DRY_RUN=1 AVALONOS_NIGHTLIGHT_ZONE_TAB="$root/testing/offline/fixtures/nightlight/zone1970.tab"
cat > "$tmp/bin/timedatectl" <<'STUB'
#!/bin/bash
printf '%s\n' "$TEST_ZONE"
STUB
cat > "$tmp/bin/systemctl" <<'STUB'
#!/bin/bash
if [[ $* == *is-active* ]]; then
    [[ ${TEST_ACTIVE:-0} == 1 ]]
else
    printf '%s\n' "$*" >> "$TEST_LOG"
fi
STUB
cat > "$tmp/bin/pkill" <<'STUB'
#!/bin/bash
printf '%s\n' "$*" >> "$TEST_LOG"
STUB
export TEST_LOG="$tmp/actions"
chmod +x "$tmp/bin/"*
check_zone() {
    local result
    result=$(TEST_ZONE=$1 "$wrapper")
    [[ $result == "$2" ]] || { printf 'unexpected result for %s: %s\n' "$1" "$result" >&2; return 1; }
}
check_zone America/Chicago $'wlsunset\n-t\n4000\n-T\n6500\n-l\n41.850000\n-L\n-87.650000'
check_zone Europe/London $'wlsunset\n-t\n4000\n-T\n6500\n-l\n51.508333\n-L\n-0.125278'
check_zone Asia/Kolkata $'wlsunset\n-t\n4000\n-T\n6500\n-l\n22.533333\n-L\n88.366667'
check_zone Australia/Sydney $'wlsunset\n-t\n4000\n-T\n6500\n-l\n-33.866667\n-L\n151.216667'
for zone in UTC Unknown/Zone; do
    check_zone "$zone" $'wlsunset\n-t\n4000\n-T\n6500\n-S\n06:30\n-s\n19:30'
done
cat > "$tmp/config/avalonos/nightlight.conf" <<'CONFIG'
TEMP_LOW=$(touch /tmp/pwned)
TEMP_HIGH=7000
LATITUDE=-33.5
LONGITUDE=151.2
BROKEN=oops
CONFIG
check_zone UTC $'wlsunset\n-t\n4000\n-T\n7000\n-l\n-33.5\n-L\n151.2' 2> "$tmp/warnings"
[[ $(wc -l < "$tmp/warnings") -eq 2 ]]
# Use a unique runtime marker to avoid relying on any pre-existing /tmp file.
printf 'TEMP_LOW=$(touch %s/marker)\nSUNRISE=07:15\nSUNSET=20:45\n' "$tmp" > "$tmp/config/avalonos/nightlight.conf"
check_zone UTC $'wlsunset\n-t\n4000\n-T\n6500\n-S\n07:15\n-s\n20:45' 2>/dev/null
[[ ! -e $tmp/marker ]]
for state in 0 1; do
    TEST_ACTIVE=$state "$toggle" status | python3 -c 'import json,sys; d=json.load(sys.stdin); assert set(d)=={"text","tooltip","class"}; assert d["class"]==sys.argv[1]' "$( [[ $state == 1 ]] && echo on || echo off )"
done
TEST_ACTIVE=0 "$toggle" toggle
TEST_ACTIVE=1 "$toggle" toggle
grep -q -- '--user enable --now avalonos-nightlight.service' "$TEST_LOG"
grep -q -- '--user disable --now avalonos-nightlight.service' "$TEST_LOG"
[[ $(grep -c -- '-RTMIN+9 waybar' "$TEST_LOG") -eq 2 ]]
python3 - "$root/overlay/etc/xdg/avalonos/waybar/config.jsonc" <<'PY' 
import json, sys
with open(sys.argv[1], encoding='utf-8') as f:
    source = f.read()
out = []
in_string = escaped = comment = False
i = 0
while i < len(source):
    c = source[i]
    if comment:
        if c == '\n':
            comment = False
            out.append(c)
    elif in_string:
        out.append(c)
        if escaped:
            escaped = False
        elif c == '\\':
            escaped = True
        elif c == '"':
            in_string = False
    elif c == '"':
        in_string = True
        out.append(c)
    elif source[i:i+2] == '//':
        comment = True
        i += 1
    else:
        out.append(c)
    i += 1
json.loads(''.join(out))
PY
if [[ ${NIGHTLIGHT_NEGATIVE_CONTROL:-0} != 1 ]]; then
    sed 's/low=4000 high=6500/low=4001 high=6500/' "$wrapper" > "$tmp/broken"
    chmod +x "$tmp/broken"
    if NIGHTLIGHT_NEGATIVE_CONTROL=1 NIGHTLIGHT_WRAPPER="$tmp/broken" "$0" >/dev/null 2>&1; then
        echo 'negative control unexpectedly passed' >&2; exit 1
    fi
fi
echo 'nightlight tests passed'
