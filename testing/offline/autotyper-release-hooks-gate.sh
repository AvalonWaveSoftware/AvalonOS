#!/usr/bin/env bash
set -euo pipefail

usage() { echo "usage: $0 --release-bin PATH [--hooks-bin PATH]" >&2; }
release_bin= hooks_bin=
while (($#)); do
    case "$1" in
        --release-bin|--hooks-bin)
            if (($# < 2)); then usage; exit 2; fi
            if [[ $1 == --release-bin ]]; then release_bin=$2; else hooks_bin=$2; fi
            shift 2 ;;
        *) usage; exit 2 ;;
    esac
done
if [[ -z $release_bin || ! -f $release_bin || ! -x $release_bin ]] || { [[ -n $hooks_bin ]] && [[ ! -f $hooks_bin ]]; }; then
    usage
    exit 2
fi
release_bin="$(cd "$(dirname "$release_bin")" && pwd)/$(basename "$release_bin")"
tmp="$(mktemp -d)"
pid=
cleanup() {
    if [[ -n $pid ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
    rm -rf "$tmp"
}
trap cleanup EXIT
failures=0
check() {
    if "$@"; then echo "PASS: $name"; else echo "FAIL: $name"; failures=$((failures + 1)); fi
}
has_hooks() {
    if command -v strings >/dev/null 2>&1; then
        strings -a "$1" > "$tmp/strings" || return 1
        grep -F -q 'AVALONOS_AUTOTYPER_TEST_' "$tmp/strings"
    else
        local count
        count=$(grep -a -c -F 'AVALONOS_AUTOTYPER_TEST_' "$1") || [[ $count == 0 ]] || return 1
        [[ $count -gt 0 ]]
    fi
}
no_hooks() {
    if command -v strings >/dev/null 2>&1; then
        strings -a "$1" > "$tmp/strings" || return 1
        if grep -F -q 'AVALONOS_AUTOTYPER_TEST_' "$tmp/strings"; then return 1; else [[ $? -eq 1 ]]; fi
    else
        local status=0
        grep -a -c -F 'AVALONOS_AUTOTYPER_TEST_' "$1" > "$tmp/count" || status=$?
        [[ $status -eq 1 ]]
    fi
}
name='release binary contains no hook tokens'; check no_hooks "$release_bin"
if [[ -n $hooks_bin ]]; then
    name='hooks binary token negative control'; check has_hooks "$hooks_bin"
else
    printf '%s\n' 'AVALONOS_AUTOTYPER_TEST_SINK' > "$tmp/fake"
    name='fake hook token negative control'; check has_hooks "$tmp/fake"
fi
# Behavioural check with a NON-root peer uid (root is always refused, which
# would hide a hooks build): the hook environment is set for both binaries.
peer_uid=12345
printf 'active=1\nlocked=0\nclass=user\ntype=wayland\nseat=seat0\nuid=%s\nid=s1\n' "$peer_uid" > "$tmp/session"
client() {
    python3 - "$1" <<'PY'
import socket, sys, time
path = sys.argv[1]
deadline = time.monotonic() + 3
while True:
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.connect(path)
        break
    except OSError:
        sock.close()
        if time.monotonic() >= deadline:
            print('NOCONNECT')
            sys.exit(1)
        time.sleep(0.05)
sock.settimeout(8)
reply = b''
try:
    # An early refusal may close the socket before the payload is written;
    # the reply is still queued, so a failed send is not an error here.
    try:
        sock.sendall(b'TYPE\nhello')
        sock.shutdown(socket.SHUT_WR)
    except OSError:
        pass
    while True:
        try:
            part = sock.recv(1024)
        except ConnectionResetError:
            break  # the refusing side closed with our payload unread
        if not part:
            break
        reply += part
except OSError:
    pass
finally:
    sock.close()
sys.stdout.write(reply.decode(errors='replace').strip())
PY
}
# scenario BIN -> sets reply and sink_size
scenario() {
    rm -f "$tmp/sink" "$tmp/inject.sock"
    AVALONOS_AUTOTYPER_TEST_HOOKS=1 AVALONOS_AUTOTYPER_TEST_SESSION="$tmp/session" \
    AVALONOS_AUTOTYPER_TEST_SINK="$tmp/sink" AVALONOS_AUTOTYPER_TEST_PEER_UID="$peer_uid" \
    AVALONOS_AUTOTYPER_INJECT_SOCKET="$tmp/inject.sock" \
        timeout 20 "$1" inject > "$tmp/service.log" 2>&1 &
    pid=$!
    reply=$(client "$tmp/inject.sock" || true)
    kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; pid=
    sink_size=0; [[ -f $tmp/sink ]] && sink_size=$(stat -c %s "$tmp/sink")
}
release_behaviour_ok() { scenario "$release_bin"; [[ $reply == REFUSED && $sink_size -eq 0 ]]; }
hooks_behaviour_ok() { scenario "$hooks_bin"; [[ $reply == OK && $sink_size -gt 0 ]]; }
name='release hooks have no effect (REFUSED, nothing typed, hook env set)'; check release_behaviour_ok
if [[ -n $hooks_bin ]]; then
    name='hooks binary types in the same scenario (negative control for the behaviour check)'; check hooks_behaviour_ok
fi
exit "$((failures != 0))"
