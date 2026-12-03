#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin"
cat > "$tmp/bin/systemctl" <<'SH'
#!/usr/bin/env bash
printf 'systemctl %s\n' "$*" >> "$CALLS"
case "$*" in
    *is-active*) exit 1 ;;
    *'--wait start niri.service'*) sleep "${WAIT_TIME:-0.3}" ;;
esac
SH
cat > "$tmp/bin/loginctl" <<'SH'
#!/usr/bin/env bash
printf 'loginctl %s\n' "$*" >> "$CALLS"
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
shift
exec "$@"
SH
chmod +x "$tmp/bin/"*
export PATH="$tmp/bin:$PATH" CALLS="$tmp/calls" COUNT="$tmp/count" XDG_VTNR=1 XDG_RUNTIME_DIR="$tmp" XDG_SESSION_ID=test
session="$root/overlay/usr/bin/avalonos-session"
guard="$root/overlay/usr/libexec/avalonos/session-guard"
# Avoid depending on the host's GPU environment.
sed 's#gpu_env=/run/avalonos/gpu.env#gpu_env=/nonexistent/avalonos-test-gpu.env#' "$session" > "$tmp/session"
: > "$CALLS"
sh "$tmp/session"
[[ $(grep -c 'start --job-mode=replace-irreversibly niri-shutdown.target' "$CALLS") == 1 ]]
! grep -q 'stop niri.service' "$CALLS"
echo 'PASS normal logout'
term_case() {
    local script=$1 pid i
    : > "$CALLS"
    WAIT_TIME=30 sh "$script" & pid=$!
    for ((i=0; i<100; i++)); do
        grep -q -- '--wait start niri.service' "$CALLS" && break
        sleep 0.02
    done
    kill -TERM "$pid"
    for ((i=0; i<30; i++)); do
        if grep -q 'stop niri.service' "$CALLS" && grep -q 'start --job-mode=replace-irreversibly niri-shutdown.target' "$CALLS"; then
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
    grep -q 'start --job-mode=replace-irreversibly niri-shutdown.target' "$CALLS"
    grep -q 'stop niri.service' "$CALLS"
    echo "PASS guard $mode"
done
: > "$CALLS"
# A single transient loginctl failure must not end the desktop.
: > "$CALLS"; rm -f "$COUNT"
STATE_MODE=blip AVALONOS_SESSION_GUARD_INTERVAL=0.1 bash "$guard" & pid=$!
sleep 1.5
if ! kill -0 "$pid" 2>/dev/null || grep -q 'stop niri.service' "$CALLS"; then echo 'FAIL guard stopped niri on one transient failure'; exit 1; fi
kill "$pid"; wait "$pid" 2>/dev/null || true
echo 'PASS guard tolerates one transient failure'
: > "$CALLS"
XDG_SESSION_ID= bash "$guard"
! grep -q 'stop niri.service' "$CALLS"
echo 'PASS guard missing session'
