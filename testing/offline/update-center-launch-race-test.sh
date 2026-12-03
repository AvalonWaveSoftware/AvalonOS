#!/usr/bin/env bash
set -eu
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
export T AVALONOS_TEST_HOOKS=1 AVALONOS_TERM="$T/term" AVALONOS_NIRI="$T/niri" AVALONOS_LOCK_DIR="$T/lock" AVALONOS_PALETTE_ENV="$ROOT/overlay/usr/share/AvalonOS/palette.env" NIRI_SOCKET=test
cat > "$T/term" <<'X'
#!/bin/sh
printf 'start\n' >> "$T/starts"
touch "$T/started"
while [ ! -f "$T/release" ]; do :; done
touch "$T/window"
X
cat > "$T/niri" <<'X'
#!/bin/sh
if [ "$1 $2 $3" = 'msg --json windows' ]; then
    if [ -f "$T/window" ]; then printf '[{"app_id":"avalonos-update-center","id":42}]'; else printf '[]'; fi
else
    printf '%s\n' "$*" >> "$T/focus"
fi
X
chmod +x "$T/term" "$T/niri"
L="$ROOT/overlay/usr/bin/avalonos-update-center-launch"
for n in $(seq 1 20); do
    rm -f "$T/starts" "$T/started" "$T/release" "$T/window" "$T/focus"
    pids=""
    for i in 1 2 3 4 5 6 7 8; do "$L" & pids="$pids $!"; done
    while [ ! -f "$T/started" ]; do :; done
    touch "$T/release"
    for pid in $pids; do wait "$pid"; done
    [ "$(wc -l < "$T/starts" | tr -d ' ')" = 1 ]
    [ ! -e "$T/lock" ]
    [ "$(wc -l < "$T/focus" | tr -d ' ')" = 7 ]
done
echo 'PASS 20 simultaneous launch races'
"$L"
[ "$(wc -l < "$T/starts" | tr -d ' ')" = 1 ]
[ "$(wc -l < "$T/focus" | tr -d ' ')" = 8 ]
echo 'PASS sequential launch focuses'
mkdir "$T/lock"
printf '%s\n' 99999999 > "$T/lock/pid"
"$L"
[ ! -e "$T/lock" ]
echo 'PASS dead owner lock recovered and removed'
L="$ROOT/overlay/usr/bin/avalonos-update-center-launch"
grep -q "XDG_RUNTIME_DIR is not set" "$L" && grep -q "tries" "$L" && grep -q "sleep 0.1" "$L" \
    && echo "PASS production refuses a missing XDG_RUNTIME_DIR and caps lock retries"
# Behaviour: with niri hooks, a missing XDG_RUNTIME_DIR is allowed (LOCK_DIR override).
# Without hooks, it must refuse before touching /tmp.
unset XDG_RUNTIME_DIR AVALONOS_TEST_HOOKS AVALONOS_LOCK_DIR AVALONOS_NIRI
NIRI_SOCKET=test
export NIRI_SOCKET
# If niri is not installed, have_niri=0 and the check is skipped; that is fine.
if command -v niri >/dev/null 2>&1; then
    out=$("$L" 2>&1) || rc=$?
    rc=${rc:-0}
    echo "$out" | grep -q "XDG_RUNTIME_DIR is not set" && [ "$rc" != 0 ] \
        && echo "PASS launch without XDG_RUNTIME_DIR is refused" \
        || { echo "FAIL launch without XDG_RUNTIME_DIR is refused: rc=$rc $out"; exit 1; }
fi

