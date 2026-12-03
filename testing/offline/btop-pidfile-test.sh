#!/bin/bash
# L-6 / item D: avalonos-btop toggles a single themed Alacritty via avalonos-toggle.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BTOP="$ROOT/overlay/usr/bin/avalonos-btop"
HELPER="$ROOT/overlay/usr/bin/avalonos-toggle"
T="$(mktemp -d)"
cleanup() {
    if [ -n "${XDG_RUNTIME_DIR:-}" ]; then
        for f in "$T"/rt/avalonos-toggle-*.pid; do
            [ -f "$f" ] || continue
            read -r p < "$f" || continue
            kill "$p" 2>/dev/null || :
        done
    fi
    [ -n "${stale:-}" ] && kill "$stale" 2>/dev/null || :
    rm -rf "$T"
}
trap cleanup EXIT

mkdir -p "$T/bin" "$T/rt"
cp /bin/sleep "$T/bin/alacritty"
chmod +x "$T/bin/alacritty"
cat > "$T/bin/avalonos-alacritty" <<'X'
#!/bin/sh
exec "$FAKE_ALACRITTY" 30
X
chmod +x "$T/bin/avalonos-alacritty"

export XDG_RUNTIME_DIR="$T/rt"
export PATH="$T/bin:$PATH"
export FAKE_ALACRITTY="$T/bin/alacritty"
export AVALONOS_TEST_HOOKS=1
export AVALONOS_TOGGLE="$HELPER"
# No NIRI_SOCKET: exercise the pidfile path (same as a pre-map click).
unset NIRI_SOCKET || true

PIDFILE="$T/rt/avalonos-toggle-AvalonOS-btop.pid"
alive() {
    python3 - "$1" <<'PY'
import os, sys
pid = int(sys.argv[1])
try:
    os.kill(pid, 0)
except (ProcessLookupError, OSError, ValueError):
    sys.exit(1)
try:
    with open("/proc/%d/stat" % pid) as f:
        st = f.read()
    if st[st.rfind(")") + 2:].split()[0] == "Z":
        sys.exit(1)
except FileNotFoundError:
    sys.exit(1)
except OSError:
    pass
sys.exit(0)
PY
}

if ! "$BTOP"; then echo "FAIL start"; exit 1; fi
pid=$(head -n1 "$PIDFILE")
# The child is our stub named alacritty (exec'd by the avalonos-alacritty wrapper).
comm=$(ps -p "$pid" -o comm= 2>/dev/null || true)
# On Linux /proc is authoritative; ps is only a label check.
if [ -r "/proc/$pid/comm" ]; then comm=$(cat "/proc/$pid/comm"); fi
if [ "$comm" != alacritty ]; then echo "FAIL comm=$comm"; exit 1; fi
if ! "$BTOP"; then echo "FAIL toggle-off"; exit 1; fi
if [ -f "$PIDFILE" ]; then echo "FAIL pidfile remains after off"; exit 1; fi
if alive "$pid"; then echo "FAIL pid still alive"; exit 1; fi
echo "ok  toggle-live-alacritty"

# Stale pidfile pointing at sleep (not ours) must be ignored, not killed.
cp /bin/sleep "$T/bin/not-alacritty"
"$T/bin/not-alacritty" 30 &
stale=$!
printf '%s\nnot-ours\n' "$stale" > "$PIDFILE"
if ! "$BTOP"; then echo "FAIL start-over-stale"; kill "$stale" 2>/dev/null; exit 1; fi
if ! alive "$stale"; then echo "FAIL killed non-ours pid"; exit 1; fi
new=$(head -n1 "$PIDFILE")
if [ "$new" = "$stale" ]; then echo "FAIL reused stale pid"; kill "$stale"; exit 1; fi
kill "$stale" 2>/dev/null || true
stale=
kill "$new" 2>/dev/null || true
echo "ok  stale-non-ours-ignored"

if XDG_RUNTIME_DIR= "$BTOP" 2>/dev/null; then echo "FAIL missing-runtime"; exit 1; fi
echo "ok  missing-runtime"

# Wrapper still launches the themed Alacritty command.
grep -q 'avalonos-alacritty --class AvalonOS-btop' "$BTOP" || { echo "FAIL btop command"; exit 1; }
echo "ok  themed-alacritty-command"

if command -v shellcheck >/dev/null; then
    shellcheck -s sh "$BTOP" "$HELPER" && echo "ok  shellcheck-btop" || { echo "FAIL shellcheck-btop"; exit 1; }
fi
echo "btop-pidfile-test: ok"
