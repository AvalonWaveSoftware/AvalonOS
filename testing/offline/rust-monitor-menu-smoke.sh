#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
bin=${AVALONOS_RS_BIN_DIR:-"$root/rust/target/release"}/avalonos-monitor-menu
tmp=$(mktemp -d)
weston_pid=
menu_pid=
cleanup() {
    if [[ -n $menu_pid ]]; then kill -KILL "$menu_pid" 2>/dev/null || :; wait "$menu_pid" 2>/dev/null || :; fi
    if [[ -n $weston_pid ]]; then kill "$weston_pid" 2>/dev/null || :; wait "$weston_pid" 2>/dev/null || :; fi
    rm -rf "$tmp"
}
trap cleanup EXIT
chmod 700 "$tmp"
if [[ -n ${WAYLAND_DISPLAY:-} && -n ${XDG_RUNTIME_DIR:-} && -S ${XDG_RUNTIME_DIR}/${WAYLAND_DISPLAY} ]]; then
    ln -s "$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY" "$tmp/wayland-test"
    export WAYLAND_DISPLAY=wayland-test
elif command -v weston >/dev/null 2>&1; then
    XDG_RUNTIME_DIR=$tmp weston --backend=headless-backend.so --socket=wayland-test --idle-time=0 >"$tmp/weston.log" 2>&1 &
    weston_pid=$!
    for _ in {1..100}; do [[ -S $tmp/wayland-test ]] && break; kill -0 "$weston_pid" 2>/dev/null || break; sleep 0.1; done
    if [[ ! -S $tmp/wayland-test ]]; then echo 'SKIP: headless weston could not start'; exit 77; fi
    export WAYLAND_DISPLAY=wayland-test
else
    echo 'SKIP: no Wayland display or headless weston'
    exit 77
fi
if [[ ! -x $bin ]]; then echo "FAIL: missing binary $bin"; exit 1; fi
cat > "$tmp/niri" <<'FAKE'
#!/bin/sh
printf '%s\n' "$*" >> "$MONITOR_CALLS"
if [ "$*" = 'msg --json outputs' ]; then
    if [ -n "${MONITOR_REQUERY_FIXTURE:-}" ]; then
        if [ -e "$MONITOR_REQUERY_MARKER" ]; then
            cat "$MONITOR_REQUERY_FIXTURE"
        else
            : > "$MONITOR_REQUERY_MARKER"
            cat "$MONITOR_FIXTURE"
        fi
    else
        cat "$MONITOR_FIXTURE"
    fi
fi
exit 0
FAKE
cat > "$tmp/kanshictl" <<'FAKE'
#!/bin/sh
exit 0
FAKE
chmod +x "$tmp/niri" "$tmp/kanshictl"
export XDG_RUNTIME_DIR=$tmp XDG_CONFIG_HOME=$tmp/config AVALONOS_TEST=1 AVALONOS_TEST_HOOKS=1
export AVALONOS_NIRI=$tmp/niri AVALONOS_KANSHICTL=$tmp/kanshictl
export AVALONOS_PALETTE_ENV=$root/overlay/usr/share/AvalonOS/palette.env
export MONITOR_FIXTURE=$root/testing/offline/fixtures/rust-parity/monitor-menu/two-enabled.json
export MONITOR_CALLS=$tmp/calls AVALONOS_MONITOR_READY_FILE=$tmp/ready
start_menu() {
    rm -f "$tmp/ready"
    : > "$MONITOR_CALLS"
    WAYLAND_DEBUG=client "$bin" >"$tmp/stdout" 2>"$tmp/stderr" &
    menu_pid=$!
    for _ in {1..100}; do
        [[ -f $tmp/ready && -f $tmp/avalonos-mon.pid ]] && return 0
        kill -0 "$menu_pid" 2>/dev/null || break
        sleep 0.1
    done
    echo 'FAIL: window did not map or pidfile missing'; cat "$tmp/stderr"; return 1
}
stop_menu() {
    local sig=$1 status=0
    kill -s "$sig" "$menu_pid"
    for _ in {1..100}; do kill -0 "$menu_pid" 2>/dev/null || break; sleep 0.1; done
    if kill -0 "$menu_pid" 2>/dev/null; then echo "FAIL: $sig did not terminate menu"; return 1; fi
    wait "$menu_pid" || status=$?
    menu_pid=
    if [[ $status -ne 0 || -e $tmp/avalonos-mon.pid ]]; then echo "FAIL: $sig status=$status or pidfile remained"; return 1; fi
    echo "PASS: mapped window and $sig cleanup"
}
for sig in TERM INT HUP; do
    start_menu
    if ! grep -Eq 'xdg_toplevel[@#][0-9]+\.set_app_id\("AvalonOS-mon"\)' "$tmp/stderr"; then
        echo 'FAIL: Wayland xdg_toplevel app-id is not AvalonOS-mon'; cat "$tmp/stderr"; exit 1
    fi
    stop_menu "$sig"
done
echo 'PASS: Wayland app-id AvalonOS-mon' 
# The first output can be turned off because the fixture has two enabled outputs.
# Close by SIGTERM while confirmation is pending; the close path must restore it.
export AVALONOS_MONITOR_TEST_ACTION=power
start_menu
for _ in {1..100}; do if grep -Fqx 'msg output HDMI-A-1 off' "$MONITOR_CALLS"; then break; fi; sleep 0.1; done
if ! grep -Fqx 'msg output HDMI-A-1 off' "$MONITOR_CALLS"; then echo 'FAIL: off control was not invoked'; exit 1; fi
stop_menu TERM
if ! grep -Fqx 'msg output HDMI-A-1 on' "$MONITOR_CALLS"; then echo 'FAIL: close did not restore pending output'; exit 1; fi
echo 'PASS: pending off is restored on close'

unset AVALONOS_MONITOR_TEST_ACTION
export AVALONOS_MONITOR_ACTION_FILE=$tmp/action AVALONOS_MONITOR_STATE_FILE=$tmp/state
for action in mode scale rotation position auto save; do
    rm -f "$AVALONOS_MONITOR_ACTION_FILE"
    export AVALONOS_MONITOR_TEST_ACTION=$action
    start_menu
    for _ in {1..100}; do [[ -f $AVALONOS_MONITOR_ACTION_FILE ]] && break; sleep 0.1; done
    if [[ ! -f $AVALONOS_MONITOR_ACTION_FILE ]]; then echo "FAIL: $action action timed out"; exit 1; fi
    case $action in
        mode) want='msg output HDMI-A-1 mode 1920x1080@59.994' ;;
        scale) want='msg output HDMI-A-1 scale auto' ;;
        rotation) want='msg output HDMI-A-1 transform 90' ;;
        position) want='msg output HDMI-A-1 position set -1920 -100' ;;
        auto) want='msg output HDMI-A-1 position auto' ;;
        save) want='msg --json outputs' ;;
    esac
    if ! grep -Fqx "$want" "$MONITOR_CALLS"; then echo "FAIL: $action did not issue expected command"; cat "$MONITOR_CALLS"; exit 1; fi
    if [[ $action == save ]]; then
        if [[ ! -f $XDG_CONFIG_HOME/kanshi/config ]]; then echo 'FAIL: profile was not saved'; exit 1; fi
        if [[ $(cat "$AVALONOS_MONITOR_STATE_FILE") != 'pending=false timer=false bar=false' ]]; then echo 'FAIL: save left off-confirmation state'; exit 1; fi
        children=/proc/$menu_pid/task/$menu_pid/children
        if [[ -r $children && -n $(tr -d '[:space:]' < "$children") ]]; then echo 'FAIL: save left a child process'; exit 1; fi
    fi
    stop_menu TERM
    echo "PASS: $action control"
done
unset AVALONOS_MONITOR_TEST_ACTION AVALONOS_MONITOR_ACTION_FILE
printf '%s' "$$" > "$tmp/avalonos-mon.pid"
start_menu
if [[ $(cat "$tmp/avalonos-mon.pid") != "$menu_pid" ]]; then echo 'FAIL: stale pidfile not replaced'; exit 1; fi
kill -0 "$$"
stop_menu TERM
echo 'PASS: stale pid does not signal unrelated process'
start_menu
second_status=0
"$bin" >"$tmp/second.stdout" 2>"$tmp/second.stderr" || second_status=$?
if [[ $second_status -ne 0 ]]; then echo "FAIL: singleton toggle returned $second_status"; exit 1; fi
for _ in {1..100}; do kill -0 "$menu_pid" 2>/dev/null || break; sleep 0.1; done
if kill -0 "$menu_pid" 2>/dev/null; then echo 'FAIL: second launch did not close first'; exit 1; fi
first_status=0
wait "$menu_pid" || first_status=$?
menu_pid=
if [[ $first_status -ne 0 || -e $tmp/avalonos-mon.pid ]]; then echo 'FAIL: singleton cleanup'; exit 1; fi
echo 'PASS: second launch closes the first instance'
export AVALONOS_MONITOR_ACTION_FILE=$tmp/action
for choice in keep undo timeout; do
    rm -f "$AVALONOS_MONITOR_ACTION_FILE"
    case $choice in
        keep) export AVALONOS_MONITOR_TEST_ACTION=power-keep ;;
        undo) export AVALONOS_MONITOR_TEST_ACTION=power-undo ;;
        timeout) export AVALONOS_MONITOR_TEST_ACTION=power ;;
    esac
    start_menu
    for _ in {1..100}; do [[ -f $AVALONOS_MONITOR_ACTION_FILE ]] && break; sleep 0.1; done
    if [[ ! -f $AVALONOS_MONITOR_ACTION_FILE ]]; then echo "FAIL: $choice action timed out"; exit 1; fi
    if [[ $choice == timeout ]]; then
        for _ in {1..150}; do if grep -Fqx 'msg output HDMI-A-1 on' "$MONITOR_CALLS"; then break; fi; sleep 0.1; done
    fi
    if ! grep -Fqx 'msg output HDMI-A-1 off' "$MONITOR_CALLS"; then echo "FAIL: $choice did not turn off"; exit 1; fi
    if [[ $choice == keep ]]; then
        if grep -Fqx 'msg output HDMI-A-1 on' "$MONITOR_CALLS"; then echo 'FAIL: Keep unexpectedly restored output'; exit 1; fi
    elif ! grep -Fqx 'msg output HDMI-A-1 on' "$MONITOR_CALLS"; then echo "FAIL: $choice did not restore output"; exit 1
    fi
    stop_menu TERM
    if [[ $choice == keep ]] && grep -Fqx 'msg output HDMI-A-1 on' "$MONITOR_CALLS"; then echo 'FAIL: close restored confirmed output'; exit 1; fi
    echo "PASS: off confirmation $choice"
done
# Exercise malformed input and the empty-profile save error in a realized window.
export AVALONOS_MONITOR_STATUS_FILE=$tmp/status
export MONITOR_FIXTURE=$root/testing/offline/fixtures/rust-parity/monitor-layout/kanshi-includes.txt
unset AVALONOS_MONITOR_TEST_ACTION AVALONOS_MONITOR_ACTION_FILE
start_menu
if ! grep -Fq 'niri msg --json outputs is not valid JSON' "$AVALONOS_MONITOR_STATUS_FILE"; then echo 'FAIL: malformed-output message'; exit 1; fi
stop_menu TERM
export MONITOR_FIXTURE=$root/testing/offline/fixtures/rust-parity/monitor-menu/empty.json
export AVALONOS_MONITOR_TEST_ACTION=save AVALONOS_MONITOR_ACTION_FILE=$tmp/action
rm -f "$AVALONOS_MONITOR_ACTION_FILE"
start_menu
for _ in {1..100}; do [[ -f $AVALONOS_MONITOR_ACTION_FILE ]] && break; sleep 0.1; done
if [[ ! -f $AVALONOS_MONITOR_ACTION_FILE ]] || ! grep -Fq 'no outputs to save' "$AVALONOS_MONITOR_STATUS_FILE"; then echo 'FAIL: empty save error'; exit 1; fi
stop_menu TERM
echo 'PASS: malformed output and empty save errors'
export MONITOR_FIXTURE=$root/testing/offline/fixtures/rust-parity/monitor-menu/custom-scale.json
export AVALONOS_MONITOR_TEST_ACTION=power
rm -f "$AVALONOS_MONITOR_ACTION_FILE"
start_menu
for _ in {1..100}; do [[ -f $AVALONOS_MONITOR_ACTION_FILE ]] && break; sleep 0.1; done
if [[ ! -f $AVALONOS_MONITOR_ACTION_FILE ]] || ! grep -Fq 'last enabled' "$AVALONOS_MONITOR_STATUS_FILE"; then echo 'FAIL: last-output guard message'; exit 1; fi
if grep -Fqx 'msg output HDMI-A-1 off' "$MONITOR_CALLS"; then echo 'FAIL: turned off the last output'; exit 1; fi
stop_menu TERM
echo 'PASS: last-output guard and message'
printf 'AVALONOS_BG=#000000\n' > "$tmp/incomplete-palette"
if AVALONOS_PALETTE_ENV=$tmp/incomplete-palette "$bin" >"$tmp/bad-palette.out" 2>"$tmp/bad-palette.err"; then echo 'FAIL: incomplete palette accepted'; exit 1; fi
if ! grep -Fq 'lacks AVALONOS_BG_ALT' "$tmp/bad-palette.err"; then echo 'FAIL: incomplete palette diagnostic'; exit 1; fi
echo 'PASS: gated palette override and validation'
# Emit Escape through the realized GTK key controller and check clean exit.
export MONITOR_FIXTURE=$root/testing/offline/fixtures/rust-parity/monitor-menu/two-enabled.json
export AVALONOS_MONITOR_TEST_ACTION=escape
rm -f "$AVALONOS_MONITOR_ACTION_FILE" "$tmp/ready"
WAYLAND_DEBUG=client "$bin" >"$tmp/stdout" 2>"$tmp/stderr" &
menu_pid=$!
for _ in {1..100}; do [[ -f $AVALONOS_MONITOR_ACTION_FILE ]] && break; kill -0 "$menu_pid" 2>/dev/null || break; sleep 0.1; done
if [[ ! -f $AVALONOS_MONITOR_ACTION_FILE || ! -f $tmp/ready ]]; then echo 'FAIL: Escape was not delivered to a mapped window'; cat "$tmp/stderr"; exit 1; fi
for _ in {1..100}; do kill -0 "$menu_pid" 2>/dev/null || break; sleep 0.1; done
if kill -0 "$menu_pid" 2>/dev/null; then echo 'FAIL: Escape did not close menu'; exit 1; fi
escape_status=0
wait "$menu_pid" || escape_status=$?
menu_pid=
if [[ $escape_status -ne 0 || -e $tmp/avalonos-mon.pid ]]; then echo 'FAIL: Escape exit cleanup'; exit 1; fi
echo 'PASS: Escape closes the mapped window'

# Begin with two enabled outputs, then report only one at the off requery.
# This checks that the click does not rely on the menu's stale displayed list.
export MONITOR_FIXTURE=$root/testing/offline/fixtures/rust-parity/monitor-menu/two-enabled.json
export MONITOR_REQUERY_FIXTURE=$root/testing/offline/fixtures/rust-parity/monitor-menu/custom-scale.json
export MONITOR_REQUERY_MARKER=$tmp/queried AVALONOS_MONITOR_TEST_ACTION=power
rm -f "$MONITOR_REQUERY_MARKER" "$AVALONOS_MONITOR_ACTION_FILE" "$AVALONOS_MONITOR_STATUS_FILE"
start_menu
for _ in {1..100}; do [[ -f $AVALONOS_MONITOR_ACTION_FILE ]] && break; sleep 0.1; done
if [[ ! -f $AVALONOS_MONITOR_ACTION_FILE ]] || ! grep -Fq 'last enabled' "$AVALONOS_MONITOR_STATUS_FILE"; then echo 'FAIL: stale layout was not rechecked'; exit 1; fi
queries=$(grep -Fxc 'msg --json outputs' "$MONITOR_CALLS" || :)
if [[ $queries -lt 2 ]] || grep -Fqx 'msg output HDMI-A-1 off' "$MONITOR_CALLS"; then echo 'FAIL: stale layout allowed off or was not requeried'; exit 1; fi
stop_menu TERM
unset MONITOR_REQUERY_FIXTURE MONITOR_REQUERY_MARKER
echo 'PASS: off requeries a changed layout and protects the last output'
