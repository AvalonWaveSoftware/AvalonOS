#!/usr/bin/env bash
set -euo pipefail
script=${1:-$(cd "$(dirname "$0")/../.." && pwd)/overlay/usr/libexec/avalonos/screen-record-toggle}
if [[ ${1:-} != --cases ]]; then
    bash "$0" --cases "$script"
    temp=$(mktemp -d)
    trap 'rm -rf "$temp"' EXIT
    sed 's/\[\[ $(<"$proc\/$p\/comm") == wf-recorder \]\] || return 1/true/' "$script" > "$temp/broken"
    chmod +x "$temp/broken"
    if bash "$0" --cases "$temp/broken" >/dev/null 2>&1; then
        echo 'negative control unexpectedly passed' >&2; exit 1
    fi
    echo 'screen-record-toggle tests passed (negative control rejected)'
    exit 0
fi
script=$2
tmp=$(mktemp -d)
cleanup() {
    if [[ -f $XDG_RUNTIME_DIR/avalonos-screen-record.pid ]]; then
        read -r pid _ < "$XDG_RUNTIME_DIR/avalonos-screen-record.pid" || :
        kill -TERM "${pid:-0}" 2>/dev/null || :
    fi
    [[ -z ${sleeper:-} ]] || kill "$sleeper" 2>/dev/null || :
    rm -rf "$tmp"
}
trap cleanup EXIT
export HOME=$tmp/home XDG_RUNTIME_DIR=$tmp/runtime TEST_DIR=$tmp
mkdir -m 700 "$XDG_RUNTIME_DIR" "$HOME"
cat > "$tmp/slurp" <<'STUB'
#!/usr/bin/env bash
[[ ${CANCEL:-0} == 0 ]] || exit 1
printf '%s\n' "${GEOMETRY:-10,20 301x199}"
STUB
cat > "$tmp/wf-recorder" <<'STUB'
#!/usr/bin/env python3
import ctypes, os, signal, sys, time
ctypes.CDLL(None).prctl(15, b'wf-recorder', 0, 0, 0)
d = os.environ['TEST_DIR']
with open(d + '/argv', 'w') as f:
    f.write('\n'.join(sys.argv[1:]))
out = sys.argv[sys.argv.index('-f') + 1]
def stop(sig, frame):
    with open(d + '/signal', 'w') as f: f.write(str(sig))
    with open(out, 'w') as f: f.write('finalized')
    sys.exit(0)
if os.environ.get('IGNORE_INT') != '1': signal.signal(signal.SIGINT, stop)
else: signal.signal(signal.SIGINT, signal.SIG_IGN)
signal.signal(signal.SIGTERM, stop)
while True: time.sleep(0.1)
STUB
cat > "$tmp/notify" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$TEST_DIR/notifications"
STUB
chmod +x "$tmp/slurp" "$tmp/wf-recorder" "$tmp/notify"
export AVALONOS_SR_SLURP=$tmp/slurp AVALONOS_SR_WF_RECORDER=$tmp/wf-recorder AVALONOS_SR_NOTIFY=$tmp/notify AVALONOS_SR_STOP_TIMEOUT=1
pidfile=$XDG_RUNTIME_DIR/avalonos-screen-record.pid
run() { bash "$script"; }
start() { run; [[ -f $pidfile ]]; }
stop() { run; [[ ! -e $pidfile ]]; }
start
mapfile -t args < "$tmp/argv"
[[ ${args[0]} == -g && ${args[1]} == '10,20 300x198' && ${args[2]} == -c && ${args[3]} == libvpx-vp9 ]]
[[ ! " ${args[*]} " =~ ' -a ' && ! " ${args[*]} " =~ ' --audio ' ]]
out=${args[${#args[@]}-1]}
[[ $out =~ /Videos/AvalonOS-recording-[0-9]{8}-[0-9]{6}\.mp4$ ]]
stop
[[ $(cat "$tmp/signal") == 2 && $(cat "$out") == finalized ]]
grep -q 'Recording saved:' "$tmp/notifications"
rm -rf "$HOME/Videos" "$tmp/argv"
CANCEL=1 run
[[ ! -e $pidfile && ! -e $HOME/Videos && ! -e $tmp/argv ]]
for geometry in '1,2 3x' '; rm -rf'; do GEOMETRY=$geometry run; [[ ! -e $pidfile && ! -e $tmp/argv ]]; done
printf '99999999 1\n/nope\n' > "$pidfile"
start; stop
sleep 300 & sleeper=$!
# The real start time makes this a test of the comm check, not only start time.
statline=$(<"/proc/$sleeper/stat"); rest=${statline##*) }; read -ra fields <<< "$rest"
printf '%s %s\n/nope\n' "$sleeper" "${fields[19]}" > "$pidfile"
start
kill -0 "$sleeper"
stop
printf 'garbage\n' > "$pidfile"
start; stop
# Force a collision using a date stub so the output name is deterministic.
mkdir -p "$tmp/bin" "$HOME/Videos"
printf '#!/usr/bin/env bash\nprintf "20000101-000000\\n"\n' > "$tmp/bin/date"
chmod +x "$tmp/bin/date"
export PATH=$tmp/bin:$PATH
printf 'original' > "$HOME/Videos/AvalonOS-recording-20000101-000000.mp4"
start
read -r _ < "$pidfile"
out=$(sed -n '2p' "$pidfile")
[[ $out == "$HOME/Videos/AvalonOS-recording-20000101-000000-1.mp4" ]]
stop
[[ $(cat "$HOME/Videos/AvalonOS-recording-20000101-000000.mp4") == original ]]
IGNORE_INT=1 start
stop
for ((i=0; i<20; i++)); do [[ $(cat "$tmp/signal") == 15 ]] && break; sleep 0.1; done
[[ $(cat "$tmp/signal") == 15 ]]
