#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
tmp=$(mktemp -d)
cleanup() {
    local status=$?
    if (( status != 0 )); then
        echo "FAIL session teardown test (exit $status); recorded calls:" >&2
        if [[ -f $tmp/calls ]]; then cat "$tmp/calls" >&2; else echo '(no calls recorded)' >&2; fi
    fi
    rm -rf "$tmp"
}
trap cleanup EXIT
mkdir -p "$tmp/bin"
cat > "$tmp/bin/systemctl" <<'SH'
#!/usr/bin/env bash
printf 'systemctl %s\n' "$*" >> "$CALLS"
case "$*" in
    *'unset-environment -- XDG_SESSION_ID'*) rm -f "$tmp_env" ;;
    *'import-environment -- XDG_SESSION_ID'*)
        [[ ${IMPORT_FAIL:-0} == 0 ]] || exit 1
        printf 'XDG_SESSION_ID=%s\n' "$XDG_SESSION_ID" > "$tmp_env" ;;
    *show-environment*) [[ ! -f $tmp_env ]] || cat "$tmp_env" ;;
    *is-active*) [[ -f $tmp/started && ${WAIT_TIME:-0} == 30 ]] ;;
    *'start -- niri.service'*) touch "$tmp/started" ;;
esac
SH
cat > "$tmp/bin/loginctl" <<'SH'
#!/usr/bin/env bash
printf 'loginctl %s\n' "$*" >> "$CALLS"
if [[ ${STATE_MODE:-} == unexpected ]]; then echo strange; exit 0; fi
if [[ ${STATE_MODE:-} == opening ]]; then
    count=0; [[ ! -f $COUNT ]] || count=$(cat "$COUNT"); count=$((count + 1)); echo "$count" > "$COUNT"
    echo opening; exit 0
fi
if [[ ${STATE_MODE:-} == closing ]]; then echo closing; exit 0; fi
if [[ ${STATE_MODE:-} == blip ]]; then
    # One transient failure, then active again: the guard must not stop niri.
    count=0; [[ ! -f $COUNT ]] || count=$(cat "$COUNT"); count=$((count + 1)); echo "$count" > "$COUNT"
    if (( count == 2 )); then exit 1; fi
    echo active; exit 0
fi
count=0
[[ ! -f $COUNT ]] || count=$(cat "$COUNT")
count=$((count + 1))
echo "$count" > "$COUNT"
if (( count <= 2 )); then echo active; else exit 1; fi
SH
cat > "$tmp/bin/dbus-update-activation-environment" <<'SH'
#!/usr/bin/env bash
printf 'dbus %s\n' "$*" >> "$CALLS"
SH
cat > "$tmp/bin/id" <<'SH'
#!/usr/bin/env bash
printf 'id %s\n' "$*" >> "$CALLS"
echo 1000
SH
# The production target provides coreutils timeout. Keep the shims portable.
cat > "$tmp/bin/timeout" <<'SH'
#!/usr/bin/env bash
printf 'timeout %s\n' "$*" >> "$CALLS"
shift
exec "$@"
SH
chmod +x "$tmp/bin/"*
export XDG_CONFIG_HOME="$tmp/config"
export AVALONOS_ROFI_MIGRATE="$root/overlay/usr/libexec/avalonos/rofi-config-migrate"
export tmp PATH="$tmp/bin:$PATH" CALLS="$tmp/calls" COUNT="$tmp/count" tmp_env="$tmp/env" XDG_VTNR=1 XDG_RUNTIME_DIR="$tmp" XDG_SESSION_ID=test
session="$root/overlay/usr/bin/avalonos-session"
guard="$root/overlay/usr/libexec/avalonos/session-guard"
# Avoid depending on the host's GPU environment.
sed -e 's#gpu_env=/run/avalonos/gpu.env#gpu_env=/nonexistent/avalonos-test-gpu.env#' -e "s#/usr/bin/timeout#$tmp/bin/timeout#g" -e 's#/usr/libexec/avalonos/rofi-config-migrate#"${AVALONOS_ROFI_MIGRATE}"#g' "$session" > "$tmp/session"
sed "s#/usr/bin/timeout#$tmp/bin/timeout#g" "$guard" > "$tmp/guard"
guard="$tmp/guard"
: > "$CALLS"
sh "$tmp/session"
grep -Fx "timeout 10 $AVALONOS_ROFI_MIGRATE" "$CALLS" >/dev/null
[[ $(grep -c '^systemctl --user start --job-mode=replace-irreversibly -- niri-shutdown.target$' "$CALLS") == 1 ]]
! grep -q 'stop -- niri.service' "$CALLS"
echo 'PASS normal logout'
term_case() {
    local script=$1 pid i
    : > "$CALLS"; rm -f "$tmp/started"
    WAIT_TIME=30 sh "$script" & pid=$!
    for ((i=0; i<100; i++)); do
        grep -q -- 'start -- niri.service' "$CALLS" && break
        sleep 0.02
    done
    kill -TERM "$pid"
    for ((i=0; i<30; i++)); do
        if grep -q 'stop -- niri.service' "$CALLS" && grep -q 'start --job-mode=replace-irreversibly -- niri-shutdown.target' "$CALLS"; then
            wait "$pid" || true
            return 0
        fi
        sleep 0.1
    done
    kill -KILL "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    return 1
}
term_case "$tmp/session"
echo 'PASS signal teardown'
if [[ ${1:-} == --orig && $# == 2 ]]; then
    sed 's#gpu_env=/run/avalonos/gpu.env#gpu_env=/nonexistent/avalonos-test-gpu.env#' "$2" > "$tmp/orig"
    if term_case "$tmp/orig"; then echo 'FAIL original negative control'; exit 1; fi
    echo 'PASS original negative control'
elif (( $# != 0 )); then
    echo "Usage: $0 [--orig PATH]" >&2; exit 2
fi
for mode in gone closing; do
    : > "$CALLS"; rm -f "$COUNT"
    STATE_MODE=$mode bash "$guard" & pid=$!
    finished=0
    for ((i=0; i<80; i++)); do
        if ! kill -0 "$pid" 2>/dev/null; then finished=1; break; fi
        sleep 0.1
    done
    if (( ! finished )); then kill -KILL "$pid"; wait "$pid" || true; echo "FAIL guard timeout"; exit 1; fi
    wait "$pid"
    grep -q 'start --job-mode=replace-irreversibly -- niri-shutdown.target' "$CALLS"
    grep -q 'stop -- niri.service' "$CALLS"
    echo "PASS guard $mode"
done
: > "$CALLS"
# A single transient loginctl failure must not end the desktop.
: > "$CALLS"; rm -f "$COUNT"
STATE_MODE=blip AVALONOS_SESSION_GUARD_INTERVAL=1 bash "$guard" & pid=$!
sleep 2.5
if ! kill -0 "$pid" 2>/dev/null || grep -q 'stop -- niri.service' "$CALLS"; then echo 'FAIL guard stopped niri on one transient failure'; exit 1; fi
kill "$pid"; wait "$pid" 2>/dev/null || true
echo 'PASS guard tolerates one transient failure'
: > "$CALLS"
XDG_SESSION_ID= bash "$guard"
! grep -q 'stop -- niri.service' "$CALLS"
echo 'PASS guard missing session'

# The stale manager value must be cleared even if the new import fails.
printf 'XDG_SESSION_ID=old\n' > "$tmp_env"
: > "$CALLS"
IMPORT_FAIL=1 sh "$tmp/session" 2> "$tmp/session.err"
[[ ! -e $tmp_env ]]
grep -q 'could not import session ID' "$tmp/session.err"
unset_line=$(grep -n 'unset-environment -- XDG_SESSION_ID' "$CALLS" | head -n 1 | cut -d: -f1)
import_line=$(grep -n 'import-environment -- XDG_SESSION_ID' "$CALLS" | head -n 1 | cut -d: -f1)
(( unset_line < import_line ))
echo 'PASS stale ID cleared on import failure'
: > "$CALLS"
sh "$tmp/session" 2> "$tmp/session.err"
grep -Fx 'XDG_SESSION_ID=test' "$tmp_env" >/dev/null
[[ $(grep -c 'show-environment' "$CALLS") -ge 2 ]]
: > "$CALLS"
XDG_SESSION_ID=-invalid sh "$tmp/session" 2> "$tmp/session.err"
[[ ! -e $tmp_env ]]
! grep -q 'import-environment -- XDG_SESSION_ID' "$CALLS"
grep -q 'invalid session ID' "$tmp/session.err"
echo 'PASS session ID verification and validation'


# Each assertion must pass on the current guard and fail on the archived guard.
robust_case() {
    local script=$1 case_name=$2 pid i finished=0
    : > "$CALLS"; rm -f "$COUNT" "$tmp/guard.err"
    case $case_name in
        state) STATE_MODE=unexpected bash "$script" 2> "$tmp/guard.err" & ;;
        opening) STATE_MODE=opening AVALONOS_SESSION_GUARD_INTERVAL=1 bash "$script" 2> "$tmp/guard.err" & ;;
        interval) STATE_MODE=closing AVALONOS_SESSION_GUARD_INTERVAL=invalid bash "$script" 2> "$tmp/guard.err" & ;;
        id) XDG_SESSION_ID=-bad STATE_MODE=closing bash "$script" 2> "$tmp/guard.err" & ;;
        bounds) STATE_MODE=closing bash "$script" 2> "$tmp/guard.err" & ;;
    esac
    pid=$!
    for ((i=0; i<40; i++)); do
        if ! kill -0 "$pid" 2>/dev/null; then finished=1; break; fi
        sleep 0.1
    done
    if (( ! finished )); then kill -KILL "$pid" 2>/dev/null || true; fi
    wait "$pid" 2>/dev/null || true
    case $case_name in
        state|opening) (( finished )) && grep -q 'stop -- niri.service' "$CALLS" ;;
        interval) (( finished )) && grep -q 'invalid interval' "$tmp/guard.err" && grep -q 'stop -- niri.service' "$CALLS" ;;
        id) (( finished )) && ! grep -q 'loginctl\|stop -- niri.service' "$CALLS" ;;
        bounds) (( finished )) && grep -q 'timeout 10 loginctl show-session -p State --value -- test' "$CALLS" &&
            grep -q 'timeout 10 systemctl --user start' "$CALLS" && grep -q 'timeout 10 systemctl --user stop' "$CALLS" ;;
    esac
}
for case_name in state opening interval id bounds; do
    robust_case "$guard" "$case_name" || { echo "FAIL robustness $case_name" >&2; exit 1; }
    if robust_case "$root/testing/offline/fixtures/session-guard-0.3.0" "$case_name"; then
        echo "FAIL 0.3.0 negative control $case_name" >&2; exit 1
    fi
    echo "PASS robustness $case_name and 0.3.0 negative control"
done

# The interval accepts decimal values through 3600 and rejects out-of-range input.
for value in 1 60 3600 0 3601 99999 abc; do
    : > "$CALLS"
    STATE_MODE=closing AVALONOS_SESSION_GUARD_INTERVAL="$value" bash "$guard" 2> "$tmp/guard.err"
    case "$value" in
        1|60|3600) ! grep -q 'invalid interval' "$tmp/guard.err" ;;
        *) grep -q 'invalid interval' "$tmp/guard.err" ;;
    esac
done
echo 'PASS interval limits'
