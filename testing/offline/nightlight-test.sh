#!/bin/bash
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
wrapper=${NIGHTLIGHT_WRAPPER:-$root/overlay/usr/libexec/avalonos/nightlight}
toggle=$root/overlay/usr/libexec/avalonos/nightlight-toggle
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/config/avalonos"
export PATH="$tmp/bin:$PATH" XDG_CONFIG_HOME="$tmp/config" WAYLAND_DISPLAY=wayland-test
export AVALONOS_NIGHTLIGHT_DRY_RUN=1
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
expected() {
    printf 'wlsunset\n-t\n%s\n-T\n%s\n-S\n00:00\n-s\n00:00\n-d\n0\n' "$1" "$(( $1 + 1 ))"
}
check_output() {
    local temperature=$1
    "$wrapper" > "$tmp/output" 2> "$tmp/warnings"
    expected "$temperature" > "$tmp/expected"
    diff -u "$tmp/expected" "$tmp/output"
}
for zone in America/Chicago Europe/London Asia/Kolkata Australia/Sydney UTC Unknown/Zone; do
    export TEST_ZONE=$zone
    check_output 4000
    [[ ! -s $tmp/warnings ]]
done
for temperature in 3500 25000; do
    printf 'TEMP_LOW=%s\n' "$temperature" > "$tmp/config/avalonos/nightlight.conf"
    check_output "$temperature"
    [[ ! -s $tmp/warnings ]]
done
for value in 999 25001 nonnumeric '$(touch MARKER)'; do
    value=${value/MARKER/$tmp\/marker}
    printf 'TEMP_LOW=%s\n' "$value" > "$tmp/config/avalonos/nightlight.conf"
    check_output 4000
    printf '%s\n' 'avalonos-nightlight: ignoring invalid configuration line' > "$tmp/expected-warnings"
    diff -u "$tmp/expected-warnings" "$tmp/warnings"
    [[ ! -e $tmp/marker ]]
done
cat > "$tmp/config/avalonos/nightlight.conf" <<'CONFIG'
TEMP_LOW=3500
LATITUDE=-33.5
LONGITUDE=151.2
SUNRISE=07:15
SUNSET=20:45
TEMP_HIGH=6500
CONFIG
check_output 3500
for key in LATITUDE LONGITUDE SUNRISE SUNSET TEMP_HIGH; do
    printf 'avalonos-nightlight: ignoring legacy schedule setting %s (night light is a plain on/off toggle)\n' "$key"
done > "$tmp/expected-warnings"
diff -u "$tmp/expected-warnings" "$tmp/warnings"
rm "$tmp/config/avalonos/nightlight.conf"
# Scheduling must not be consulted or configured by the wrapper or unit.
if grep -En 'timedatectl|zone1970|/etc/localtime|geoclue' "$wrapper"; then
    echo 'wrapper contains scheduling code' >&2; exit 1
fi
if grep -En 'LATITUDE=' "$wrapper" | grep -Ev 'LATITUDE=.*(LONGITUDE|SUNRISE|SUNSET|TEMP_HIGH)|(^|[|[:space:]])LATITUDE=\*\)'; then
    echo 'wrapper contains scheduling code' >&2; exit 1
fi
if grep -En 'Timer|OnCalendar' "$root/overlay/usr/lib/systemd/user/avalonos-nightlight.service"; then
    echo 'nightlight service contains timer settings' >&2; exit 1
fi
if find "$root/overlay" -type f -iname '*nightlight*.timer' -print | grep -q .; then
    echo 'nightlight timer found' >&2; exit 1
fi
[[ $(grep -c 'exec /usr/bin/wlsunset' "$wrapper") -eq 1 ]]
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
    sed 's/-S 00:00/-S 06:30/' "$wrapper" > "$tmp/broken"
    if cmp -s "$wrapper" "$tmp/broken"; then
        echo 'negative control did not alter wrapper' >&2; exit 1
    fi
    chmod +x "$tmp/broken"
    if NIGHTLIGHT_NEGATIVE_CONTROL=1 NIGHTLIGHT_WRAPPER="$tmp/broken" "$0" >/dev/null 2>&1; then
        echo 'negative control unexpectedly passed' >&2; exit 1
    fi
fi
echo 'nightlight tests passed'
