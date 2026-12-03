#!/bin/bash
# Item D: shared toggle helper — at most one instance; open, closed, open.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
helper=$root/overlay/usr/bin/avalonos-toggle
t=$(mktemp -d)
cleanup() {
    [ -n "${unrelated:-}" ] && kill "$unrelated" 2>/dev/null || :
    if [ -n "${XDG_RUNTIME_DIR:-}" ]; then
        for f in "$t"/*/avalonos-toggle-*.pid; do
            [ -f "$f" ] || continue
            read -r p < "$f" || continue
            kill "$p" 2>/dev/null || :
        done
    fi
    rm -rf "$t"
}
trap cleanup EXIT
mkdir "$t/rt" "$t/fresh" "$t/live"
cat > "$t/niri" <<'FAKE'
#!/bin/sh
if [ "$*" = 'msg --json windows' ]; then cat "$WINDOWS"; exit 0; fi
if [ "$1 $2 $3 $4" = 'msg action close-window --id' ]; then echo "$5" >> "$CLOSED"; exit 0; fi
exit 1
FAKE
# Child is the lingering process itself (exec), and tracks live/max with flock.
cat > "$t/child" <<'FAKE'
#!/usr/bin/env python3
import fcntl, os, signal, sys, time
signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
signal.signal(signal.SIGINT, lambda *_: sys.exit(0))
path = os.environ["LIVE"]
fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o644)
fcntl.flock(fd, fcntl.LOCK_EX)
data = os.read(fd, 64).decode().split() or ["0", "0"]
live, mx = int(data[0]), int(data[1] if len(data) > 1 else 0)
live += 1
mx = max(mx, live)
os.lseek(fd, 0, os.SEEK_SET)
os.ftruncate(fd, 0)
os.write(fd, ("%d %d\n" % (live, mx)).encode())
fcntl.flock(fd, fcntl.LOCK_UN)
os.close(fd)
try:
    time.sleep(300)
finally:
    fd = os.open(path, os.O_RDWR)
    fcntl.flock(fd, fcntl.LOCK_EX)
    data = os.read(fd, 64).decode().split() or ["1", "0"]
    live, mx = max(int(data[0]) - 1, 0), int(data[1] if len(data) > 1 else 0)
    os.lseek(fd, 0, os.SEEK_SET)
    os.ftruncate(fd, 0)
    os.write(fd, ("%d %d\n" % (live, mx)).encode())
    fcntl.flock(fd, fcntl.LOCK_UN)
    os.close(fd)
FAKE
chmod +x "$t/niri" "$t/child"
export AVALONOS_TEST_HOOKS=1 AVALONOS_NIRI="$t/niri" NIRI_SOCKET=fake
export WINDOWS="$t/windows" CLOSED="$t/closed" LIVE="$t/live/count"
printf '[]\n' > "$WINDOWS"
: > "$CLOSED"
printf '0 0\n' > "$LIVE"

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

open_check() {
    local file=$XDG_RUNTIME_DIR/avalonos-toggle-example.pid
    [ -f "$file" ]
    read -r pid < "$file"
    alive "$pid"
}
live_now() { awk '{print $1}' "$LIVE"; }
live_max() { awk '{print $2}' "$LIVE"; }
run() { "$helper" --app-id example -- "$t/child"; }
fail() { echo "FAIL $1"; exit 1; }

export XDG_RUNTIME_DIR="$t/rt"
run || fail start-1
open_check || fail open-1
first=$pid
[ "$(live_now)" = 1 ] || fail live-1
run || fail close-1
[ ! -f "$XDG_RUNTIME_DIR/avalonos-toggle-example.pid" ] || fail pidfile-after-close
alive "$first" && fail still-alive
[ "$(live_now)" = 0 ] || fail live-0
run || fail start-2
open_check || fail open-2
[ "$(live_now)" = 1 ] || fail live-1-again
echo 'ok sequential open / closed / open'

# Rapid clicks from a known-open state (21st total would be messy). Close first,
# then fire 20 concurrent toggles: even count, must end closed, never >1 live.
run || fail pre-close
[ ! -f "$XDG_RUNTIME_DIR/avalonos-toggle-example.pid" ] || fail pre-close-pid
printf '0 0\n' > "$LIVE"
pids=()
for ((i=0;i<20;i++)); do run & pids+=("$!"); done
status=0
for p in "${pids[@]}"; do wait "$p" || status=1; done
[ "$status" = 0 ] || fail concurrent-helper-exit
[ ! -d "$XDG_RUNTIME_DIR/avalonos-toggle-example.lock" ] || fail lock-left
# Even number of serialized toggles starting from closed => closed, max live 1.
[ "$(live_max)" -le 1 ] || fail "max-live=$(live_max)"
[ "$(live_now)" = 0 ] || fail "concurrent-left-live=$(live_now)"
[ ! -f "$XDG_RUNTIME_DIR/avalonos-toggle-example.pid" ] || fail concurrent-pidfile
echo 'ok rapid clicks: at most one instance, ended closed'

export XDG_RUNTIME_DIR="$t/fresh"
printf '0 0\n' > "$LIVE"
run || fail fresh-open
open_check || fail fresh-open-check
first=$pid
run || fail fresh-close
[ ! -f "$XDG_RUNTIME_DIR/avalonos-toggle-example.pid" ] || fail fresh-pidfile
alive "$first" && fail fresh-still-alive
run || fail fresh-reopen
open_check || fail fresh-reopen-check
echo 'ok fresh sequential open / closed / open'

# niri close: from a known-open instance, windows appear, helper close-windows + ends our child.
if [ -f "$XDG_RUNTIME_DIR/avalonos-toggle-example.pid" ]; then
    : # already open from the previous block
else
    run || fail niri-pre
fi
open_check || fail niri-pre-open
our=$pid
sleep 300 & unrelated=$!
printf '[{"app_id":"example","id":17},{"app_id":"example","id":18}]\n' > "$WINDOWS"
run || fail niri-close
[ "$(cat "$CLOSED")" = "$(printf '17\n18\n' | sed '/^$/d')" ] || [ "$(cat "$CLOSED")" = $'17\n18' ] || fail "closed-ids=$(cat "$CLOSED")"
alive "$unrelated" || fail killed-unrelated-on-niri
alive "$our" && fail niri-left-child
[ ! -f "$XDG_RUNTIME_DIR/avalonos-toggle-example.pid" ] || fail niri-pidfile
echo 'ok niri close'

# Pid close (no niri windows): SIGTERM only our child.
printf '[]\n' > "$WINDOWS"
run || fail pid-open
open_check || fail pid-open-check
first=$pid
run || fail pid-close
alive "$first" && fail pid-still-alive
alive "$unrelated" || fail killed-unrelated-on-pid
echo 'ok pid close'

printf '%s\nnot-ours\n' "$unrelated" > "$XDG_RUNTIME_DIR/avalonos-toggle-example.pid"
run || fail stale-start
alive "$unrelated" || fail killed-stale
open_check || fail stale-open
[ "$pid" != "$unrelated" ] || fail reused-stale
echo 'ok stale pid'

if XDG_RUNTIME_DIR= "$helper" --app-id example -- "$t/child" 2>/dev/null; then fail missing-runtime; fi
echo 'ok missing runtime'

python3 - "$root/overlay/etc/xdg/avalonos/waybar/config.jsonc" <<'PY'
import json, shlex, sys
with open(sys.argv[1]) as f:
    config = json.load(f)
p = config["pulseaudio"]
a = shlex.split(p["on-click"])
assert a[0].split("/")[-1] == "avalonos-toggle", a
assert a[1:] == ["--app-id", "pavucontrol-qt", "--", "pavucontrol-qt"], a
assert p["on-click-right"] == "wpctl set-mute @DEFAULT_AUDIO_SINK@ toggle"
assert "0.05+" in p["on-scroll-up"] and "0.05-" in p["on-scroll-down"]
assert "reverse-scrolling" not in p and "reverse-mouse-scrolling" not in p
for key, app, cmd in (
    ("custom/hw", "AvalonOS-hw", "/usr/share/AvalonOS/hw-stats"),
    ("custom/net", "AvalonOS-net", "/usr/share/AvalonOS/net-menu"),
    ("custom/monitors", "AvalonOS-mon", "/usr/share/AvalonOS/monitor-menu"),
):
    a = shlex.split(config[key]["on-click"])
    assert a[0].split("/")[-1] == "avalonos-toggle", (key, a)
    assert a[1:] == ["--app-id", app, "--", cmd], (key, a)
# btop stays on avalonos-btop, which execs the same helper.
assert config["custom/btop"]["on-click"] in (
    "/usr/bin/avalonos-btop",
    "avalonos-btop",
), config["custom/btop"]["on-click"]
print("waybar wiring ok")
PY
echo 'ok waybar wiring'

echo 'toggle-window-test: ok'
