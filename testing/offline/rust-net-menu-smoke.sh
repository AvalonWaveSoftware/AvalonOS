#!/usr/bin/env bash
set -euo pipefail
script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
src_dir=$(cd "$script_dir/../.." && pwd)
bin_dir=${AVALONOS_RS_BIN_DIR:-"$src_dir/rust/target/release"}
passed=0
failed=0
tmp=''
weston_pid=''
menu_pid=''

pass() { printf 'PASS: %s\n' "$1"; passed=$((passed + 1)); }
fail() { printf 'FAIL: %s\n' "$1" >&2; failed=$((failed + 1)); exit 1; }
cleanup() {
    local rc=$?
    trap - EXIT
    if (( rc != 0 && rc != 77 && failed == 0 )); then
        printf 'FAIL: unexpected error (exit %s)\n' "$rc" >&2
        failed=$((failed + 1))
    fi
    [[ -z "$menu_pid" ]] || kill "$menu_pid" 2>/dev/null || true
    [[ -z "$weston_pid" ]] || kill "$weston_pid" 2>/dev/null || true
    [[ -z "$menu_pid" ]] || wait "$menu_pid" 2>/dev/null || true
    [[ -z "$weston_pid" ]] || wait "$weston_pid" 2>/dev/null || true
    [[ -z "$tmp" ]] || rm -rf "$tmp"
    printf '%s pass / %s fail\n' "$passed" "$failed"
    exit "$rc"
}
trap cleanup EXIT

# libwayland uses either # or @ between an interface and its object id.
# Require all events to refer to the same surface/toplevel, not another window.
check_wayland() {
    awk '
        /xdg_surface[#@][0-9]+\.get_toplevel\(new id xdg_toplevel[#@][0-9]+\)/ {
            match($0, /xdg_surface[#@][0-9]+/); surface=substr($0,RSTART,RLENGTH)
            match($0, /new id xdg_toplevel[#@][0-9]+/); top=substr($0,RSTART,RLENGTH)
            sub(/^new id /, "", top); relation[top]=surface
        }
        /xdg_toplevel[#@][0-9]+\.set_app_id\("AvalonOS-net"\)/ {
            match($0, /xdg_toplevel[#@][0-9]+/); id=substr($0,RSTART,RLENGTH); identity[id]=1
        }
        /xdg_toplevel[#@][0-9]+\.configure\(/ {
            match($0, /xdg_toplevel[#@][0-9]+/); id=substr($0,RSTART,RLENGTH); configured[id]=1
        }
        /xdg_surface[#@][0-9]+\.ack_configure\(/ {
            match($0, /xdg_surface[#@][0-9]+/); id=substr($0,RSTART,RLENGTH); acknowledged[id]=1
        }
        END {
            for (id in relation) if (identity[id] && configured[id] && acknowledged[relation[id]]) exit 0
            exit 1
        }
    ' "$1"
}
if [[ ${1:-} == --check-wayland-log ]]; then
    [[ $# == 2 && -r $2 ]] || fail 'trace file unavailable'
    if check_wayland "$2"; then pass 'Wayland app-id and configure'; else fail 'Wayland app-id or configure'; fi
    exit 0
fi
if ! command -v weston >/dev/null 2>&1; then
    echo 'SKIP: weston not available'
    exit 77
fi
if [[ ! -x "$bin_dir/avalonos-net-menu" ]]; then
    fail 'Rust net-menu binary not found' 
fi
tmp=$(mktemp -d)
mkdir -m 700 "$tmp/runtime" "$tmp/bin" "$tmp/state"
cat > "$tmp/bin/nmcli" <<'FAKE'
#!/usr/bin/env bash
if [[ -r /proc/self/status ]]; then
    awk '/^SigBlk:/ {print $2}' /proc/self/status > "$XDG_RUNTIME_DIR/avalonos-net-helper-mask"
fi
case "$*" in
    '-t radio wifi')
        if [[ -f "$XDG_RUNTIME_DIR/radio-off" ]]; then printf '%s\n' disabled; else printf '%s\n' enabled; fi ;;
    'radio wifi off') : > "$XDG_RUNTIME_DIR/radio-off" ;;
    'radio wifi on') rm -f "$XDG_RUNTIME_DIR/radio-off" ;;
    '-t -f DEVICE,TYPE,STATE device status') printf '%s\n' 'wlan0:wifi:disconnected' ;;
    *'device wifi list'*) printf '%s\n' ':public-test-ssid:WPA2:80' ;;
    '-t -f UUID,TYPE,NAME connection show')
        if [[ ${AVALONOS_NET_MENU_UI_PROBE:-} == vpn-profile || ${AVALONOS_NET_MENU_UI_PROBE:-} == vpn-certificate ]]; then printf '%s\n' '12345678-1234-1234-1234-123456789abc:vpn:public-test-vpn'; fi ;;
    '-t -f UUID,TYPE connection show --active')
        if [[ ${AVALONOS_NET_MENU_UI_PROBE:-} == vpn-profile ]]; then printf '%s\n' '12345678-1234-1234-1234-123456789abc:vpn'; fi ;;
    '-e no -g vpn.service-type connection show uuid 12345678-1234-1234-1234-123456789abc') printf '%s\n' 'org.freedesktop.NetworkManager.libreswan' ;;
    '-e no -g vpn.data connection show uuid 12345678-1234-1234-1234-123456789abc')
        if [[ ${AVALONOS_NET_MENU_UI_PROBE:-} == vpn-certificate ]]; then printf '%s\n' 'right=192.0.2.1,leftcert=public-test-cert'; else printf '%s\n' 'right=192.0.2.1,authby=secret'; fi ;;
    '-e no -g vpn.data connection show uuid '*) printf '%s\n' 'right=192.0.2.1,authby=secret' ;;
    '-w 25 connection up uuid 12345678-1234-1234-1234-123456789abc passwd-file '*) printf '%s\n' 'synthetic VPN failure' >&2; exit 1 ;;
    '-w 25 connection up uuid 12345678-1234-1234-1234-123456789abc') printf '%s\n' 'synthetic certificate failure' >&2; exit 1 ;;
    'connection add type wifi '*) : > "$XDG_RUNTIME_DIR/wifi-created" ;;
    'connection add type vpn '*) : > "$XDG_RUNTIME_DIR/vpn-created" ;;
    '-w 25 connection up uuid '*' passwd-file '*)
        if [[ ${AVALONOS_NET_MENU_UI_PROBE:-} == wifi-success || ${AVALONOS_NET_MENU_UI_PROBE:-} == vpn-success ]]; then : > "$XDG_RUNTIME_DIR/connection-activated"; else printf '%s\n' 'synthetic Wi-Fi failure' >&2; exit 1; fi ;;
    'connection down uuid 12345678-1234-1234-1234-123456789abc') : > "$XDG_RUNTIME_DIR/vpn-disconnected" ;;
    '-t -f NAME,TYPE connection show')
        if [[ ${AVALONOS_NET_MENU_UI_PROBE:-} == wifi-forget && ! -f "$XDG_RUNTIME_DIR/forgotten" ]]; then printf '%s\n' 'public-test-ssid:802-11-wireless'; fi ;;
    '-t -f UUID,TYPE connection show')
        if [[ ${AVALONOS_NET_MENU_UI_PROBE:-} == wifi-forget && ! -f "$XDG_RUNTIME_DIR/forgotten" ]]; then printf '%s\n' '12345678-1234-1234-1234-123456789abc:802-11-wireless'; fi ;;
    '-e no -g 802-11-wireless.ssid connection show uuid 12345678-1234-1234-1234-123456789abc') printf '%s\n' public-test-ssid ;;
    'connection delete uuid 12345678-1234-1234-1234-123456789abc') : > "$XDG_RUNTIME_DIR/forgotten" ;;
    'connection delete uuid '*) : > "$XDG_RUNTIME_DIR/wifi-deleted" ;;

    '-t -f IP4.ADDRESS device show') printf '%s\n' 'IP4.ADDRESS[1]:192.0.2.1/24' ;;
    '-t -f DEVICE,TYPE,STATE device') printf '%s\n' 'wlan0:wifi:connected' ;;
    'device disconnect wlan0') printf '%s\n' 'disconnect wlan0' >> "$AVALONOS_UI_ACTION_LOG" ;;
esac
exit 0
FAKE
cat > "$tmp/bin/systemctl" <<'FAKE'
#!/usr/bin/env bash
if [[ $* == 'is-active iwd' ]]; then printf '%s\n' active; exit 0; fi
exit 1
FAKE
cat > "$tmp/bin/iwctl" <<'FAKE'
#!/usr/bin/env bash
printf '%s\n' 'No network found' >&2
exit 1
FAKE
cat > "$tmp/bin/nm-connection-editor" <<'FAKE'
#!/usr/bin/env bash
printf '%s\n' editor >> "$AVALONOS_UI_ACTION_LOG"
FAKE
cat > "$tmp/bin/avalonos-alacritty" <<'FAKE'
#!/usr/bin/env bash
printf 'nmtui %s\n' "$*" >> "$AVALONOS_UI_ACTION_LOG"
FAKE
cat > "$tmp/bin/wl-copy" <<'FAKE'
#!/usr/bin/env bash
printf 'copy %s\n' "$(cat)" >> "$AVALONOS_UI_ACTION_LOG"
FAKE
chmod +x "$tmp/bin/nmcli" "$tmp/bin/systemctl" "$tmp/bin/iwctl" "$tmp/bin/nm-connection-editor" "$tmp/bin/avalonos-alacritty" "$tmp/bin/wl-copy"
export AVALONOS_UI_ACTION_LOG="$tmp/actions.log"
export XDG_RUNTIME_DIR="$tmp/runtime" XDG_STATE_HOME="$tmp/state" WAYLAND_DISPLAY=wayland-test AVALONOS_TEST_HOOKS=1
export PATH="$tmp/bin:$PATH" GDK_BACKEND=wayland AVALONOS_NET_MENU_UI_PROBE=1
if env -u XDG_RUNTIME_DIR "$bin_dir/avalonos-net-menu" >"$tmp/no-runtime.out" 2>"$tmp/no-runtime.err"; then
    fail 'missing XDG_RUNTIME_DIR accepted' 
fi
grep -q 'XDG_RUNTIME_DIR is not set' "$tmp/no-runtime.err" || { fail 'missing runtime error'; }
printf stale > "$XDG_RUNTIME_DIR/avalonos-nm-stale"
printf keep > "$XDG_RUNTIME_DIR/unrelated-file"
weston --backend=headless-backend.so --socket="$WAYLAND_DISPLAY" --idle-time=0 --log="$tmp/weston.log" &
weston_pid=$!
for _ in {1..100}; do
    [[ -S "$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY" ]] && break
    kill -0 "$weston_pid" 2>/dev/null || { fail 'weston failed to start'; }
    sleep 0.1
done
[[ -S "$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY" ]] || { fail 'weston socket not ready'; }
WAYLAND_DEBUG=client "$bin_dir/avalonos-net-menu" 2>"$tmp/wayland.log" &
menu_pid=$!
for _ in {1..100}; do
    [[ -f "$XDG_RUNTIME_DIR/avalonos-net.pid" ]] && break
    kill -0 "$menu_pid" 2>/dev/null || { fail 'menu exited before pidfile'; }
    sleep 0.1
done
[[ -f "$XDG_RUNTIME_DIR/avalonos-net.pid" ]] || { fail 'pidfile not created'; }
[[ ! -e "$XDG_RUNTIME_DIR/avalonos-nm-stale" && -f "$XDG_RUNTIME_DIR/unrelated-file" ]] || { fail 'stale cleanup'; }
[[ $(cat "$XDG_RUNTIME_DIR/avalonos-net.pid") == "$menu_pid" ]] || { fail 'pidfile contains wrong PID'; }
for _ in {1..100}; do
    if check_wayland "$tmp/wayland.log"; then break; fi
    kill -0 "$menu_pid" 2>/dev/null || { fail 'menu exited before realization'; }
    sleep 0.1
done
if ! check_wayland "$tmp/wayland.log"; then
    cat "$tmp/wayland.log" >&2
    fail 'Wayland app-id or configure missing'
fi
pass 'Wayland app-id and configure' 
for _ in {1..100}; do
    [[ -f "$XDG_RUNTIME_DIR/avalonos-net-ui-probe" ]] && break
    kill -0 "$menu_pid" 2>/dev/null || { fail 'menu exited during control probe'; }
    sleep 0.1
done
[[ -f "$XDG_RUNTIME_DIR/avalonos-net-ui-probe" ]] || { fail 'control probe timed out'; }
[[ $(cat "$XDG_RUNTIME_DIR/avalonos-net-ui-probe") == PASS ]] || { cat "$XDG_RUNTIME_DIR/avalonos-net-ui-probe" >&2; fail 'control probe'; }
[[ -s "$XDG_RUNTIME_DIR/avalonos-net-helper-mask" ]] || { fail 'helper signal mask not observed'; }
mask=$(cat "$XDG_RUNTIME_DIR/avalonos-net-helper-mask")
if (( (16#$mask & 0x4002) != 0 )); then fail 'helper inherited blocked SIGINT or SIGTERM'; fi
pass 'extended UI probe and helper signal mask' 
kill -TERM "$menu_pid"
for _ in {1..100}; do
    kill -0 "$menu_pid" 2>/dev/null || break
    sleep 0.1
done
if kill -0 "$menu_pid" 2>/dev/null; then fail 'menu did not exit on SIGTERM'; fi
wait "$menu_pid" || true
menu_pid=''
[[ ! -e "$XDG_RUNTIME_DIR/avalonos-net.pid" ]] || { fail 'pidfile remains'; }
WAYLAND_DEBUG=client "$bin_dir/avalonos-net-menu" 2>"$tmp/second.log" &
menu_pid=$!
for _ in {1..100}; do
    [[ -f "$XDG_RUNTIME_DIR/avalonos-net.pid" ]] && break
    kill -0 "$menu_pid" 2>/dev/null || { fail 'singleton first instance exited'; }
    sleep 0.1
done
[[ -f "$XDG_RUNTIME_DIR/avalonos-net.pid" ]] || { fail 'singleton pidfile not created'; }
printf stale > "$XDG_RUNTIME_DIR/avalonos-nm-stale"
"$bin_dir/avalonos-net-menu" >"$tmp/toggle.out" 2>"$tmp/toggle.err" || { fail 'second launch'; }
for _ in {1..100}; do
    kill -0 "$menu_pid" 2>/dev/null || break
    sleep 0.1
done
if kill -0 "$menu_pid" 2>/dev/null; then fail 'singleton did not close first instance'; fi
wait "$menu_pid" || true
menu_pid=''
[[ -f "$XDG_RUNTIME_DIR/avalonos-nm-stale" ]] || { fail 'singleton ran stale cleanup'; }
[[ ! -e "$XDG_RUNTIME_DIR/avalonos-net.pid" ]] || { fail 'singleton pidfile remains'; }
pass 'runtime, singleton, pidfile and SIGTERM cleanup'

# Each action that intentionally closes the window runs in its own instance.
for action in home-edit home-copy home-nmtui home-disconnect; do
    : > "$AVALONOS_UI_ACTION_LOG"
    AVALONOS_NET_MENU_UI_PROBE="$action" "$bin_dir/avalonos-net-menu" >"$tmp/$action.out" 2>"$tmp/$action.err" &
    menu_pid=$!
    for _ in {1..100}; do
        kill -0 "$menu_pid" 2>/dev/null || break
        sleep 0.1
    done
    if kill -0 "$menu_pid" 2>/dev/null; then fail "$action did not close"; fi
    wait "$menu_pid" || { fail "$action exited with error"; }
    menu_pid=''
    case "$action" in
        home-edit) expected='editor' ;;
        home-copy) expected='copy 192.0.2.1' ;;
        home-nmtui) expected='nmtui --class AvalonOS-nmtui -e nmtui' ;;
        home-disconnect) expected='disconnect wlan0' ;;
    esac
    for _ in {1..100}; do
        grep -Fxq -- "$expected" "$AVALONOS_UI_ACTION_LOG" && break
        sleep 0.1
    done
    grep -Fxq -- "$expected" "$AVALONOS_UI_ACTION_LOG" || { cat "$tmp/$action.err" >&2; fail "$action helper not invoked"; }
    [[ ! -e "$XDG_RUNTIME_DIR/avalonos-net.pid" ]] || { fail "$action left pidfile"; }
    pass "$action callback"
done 

for action in wifi-toggle wifi-forget wifi-connect wifi-success vpn-profile vpn-certificate vpn-success; do
    rm -f "$XDG_RUNTIME_DIR/avalonos-net-ui-probe" "$XDG_RUNTIME_DIR/radio-off" "$XDG_RUNTIME_DIR/forgotten" "$XDG_RUNTIME_DIR/vpn-disconnected" "$XDG_RUNTIME_DIR/wifi-created" "$XDG_RUNTIME_DIR/wifi-deleted" "$XDG_RUNTIME_DIR/vpn-created" "$XDG_RUNTIME_DIR/vpn-weak-warning" "$XDG_RUNTIME_DIR/connection-activated"
    AVALONOS_NET_MENU_UI_PROBE="$action" "$bin_dir/avalonos-net-menu" >"$tmp/$action.out" 2>"$tmp/$action.err" &
    menu_pid=$!
    for _ in {1..150}; do
        kill -0 "$menu_pid" 2>/dev/null || break
        sleep 0.1
    done
    if kill -0 "$menu_pid" 2>/dev/null; then fail "$action timed out"; fi
    wait "$menu_pid" || { cat "$tmp/$action.err" >&2; fail "$action exited with error"; }
    menu_pid=''
    [[ -f "$XDG_RUNTIME_DIR/avalonos-net-ui-probe" ]] || { fail "$action did not report"; }
    [[ $(cat "$XDG_RUNTIME_DIR/avalonos-net-ui-probe") == PASS ]] || { cat "$XDG_RUNTIME_DIR/avalonos-net-ui-probe" >&2; fail "$action probe"; }
    [[ ! -e "$XDG_RUNTIME_DIR/avalonos-net.pid" ]] || { fail "$action left pidfile"; }
    if compgen -G "$XDG_RUNTIME_DIR/avalonos-nm-*" >/dev/null; then fail "$action left a secret tempfile"; fi
    pass "$action callback"
done
