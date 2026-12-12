#!/usr/bin/env bash
# Exercise the shipped greeter against the Fedora 44 tuigreet in a sized PTY.
set -euo pipefail
(($# <= 1)) || { echo "Usage: $0 [greeter-script]" >&2; exit 2; }
root=$(cd "$(dirname "$0")/../.." && pwd)
greeter=${1:-$root/overlay/usr/bin/avalonos-greeter}
[[ -r $greeter ]] || { echo "Cannot read greeter: $greeter" >&2; exit 1; }
# Anchor to the argument line; a comment mentioning --greeting must not match.
grep -Eq '^[[:space:]]*--greeting '\''AvalonOS'\''[[:space:]]*\\[[:space:]]*$' "$greeter" || { echo "Greeter is missing --greeting." >&2; exit 1; }
if grep -Eq '^[[:space:]]*--issue([[:space:]]|\\|$)' "$greeter"; then
    echo "Greeter must not use --issue." >&2; exit 1
fi
(( EUID == 0 )) || { echo 'Run as root in a disposable Fedora 44 container.' >&2; exit 1; }
expected=${AVALONOS_TUIGREET_NVR:-tuigreet-0.9.1-7.fc44}
actual=$(rpm -q --qf '%{NAME}-%{VERSION}-%{RELEASE}\n' tuigreet)
printf 'tuigreet: %s\n' "$actual"
[[ $actual == "$expected" ]] || { echo "Expected $expected" >&2; exit 1; }
command -v script >/dev/null 2>&1 || { echo 'script(1) is required (dnf install util-linux-script).' >&2; exit 1; }
work=$(mktemp -d /tmp/greeter-args-gate.XXXXXXXX)
socket_pid=
cleanup() {
    if [[ -n $socket_pid ]]; then kill "$socket_pid" 2>/dev/null || :; wait "$socket_pid" 2>/dev/null || :; fi
    rm -rf "$work"
}
trap cleanup EXIT
python3 - "$work/greetd.sock" <<'PY' &
import socket
import sys

with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
    server.bind(sys.argv[1])
    server.listen()
    while True:
        conn, _ = server.accept()
        conn.close()
PY
socket_pid=$!
for ((i=0; i<100; i++)); do
    [[ -S $work/greetd.sock ]] && break
    kill -0 "$socket_pid" 2>/dev/null || { echo 'Socket server failed.' >&2; exit 1; }
    sleep 0.05
done
[[ -S $work/greetd.sock ]] || { echo 'Socket server did not start.' >&2; exit 1; }
# Insert the conflict after the greeting argument, preserving all other arguments.
awk '/^[[:space:]]*--greeting '\''AvalonOS'\''[[:space:]]*\\[[:space:]]*$/ { print; print "    --issue \\"; found++; next } { print } END { if (found != 1) exit 1 }' "$greeter" > "$work/negative"
run_greeter() {
    local target=$1 output=$2 rc=0
    # shellcheck disable=SC2016 # $GREETER_SCRIPT expands in the inner shell.
    GREETD_SOCK="$work/greetd.sock" GREETER_SCRIPT="$target" TERM=xterm \
        script -qec 'stty rows 40 cols 120; timeout 4 sh "$GREETER_SCRIPT"' /dev/null > "$output" 2>&1 || rc=$?
    return "$rc"
}
rc=0
run_greeter "$greeter" "$work/positive.log" || rc=$?
if [[ $rc != 124 ]] || grep -Eqi 'Only one of|Unrecognized option|panicked' "$work/positive.log"; then
    cat "$work/positive.log" >&2
    echo "Greeter failed: expected timeout (124), got $rc." >&2; exit 1
fi
rc=0
run_greeter "$work/negative" "$work/negative.log" || rc=$?
if [[ $rc != 1 ]] || ! grep -q 'Only one of --issue and --greeting' "$work/negative.log"; then
    cat "$work/negative.log" >&2
    echo "Negative control failed: expected conflict and rc 1, got $rc." >&2; exit 1
fi
echo 'PASS: greeter uses --greeting only; --issue plus --greeting is rejected.'
