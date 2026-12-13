#!/bin/bash
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
ok=0 nok=0
pass() { echo "PASS $1"; ok=$((ok+1)); }
fail() { echo "FAIL $1"; nok=$((nok+1)); }
check() { local name=$1; shift; if "$@"; then pass "$name"; else fail "$name"; fi; }
L="$ROOT/overlay/usr/bin/avalonos-update-center-launch"
N="$ROOT/overlay/usr/libexec/avalonos/update-center-notify"
P="$ROOT/overlay/usr/share/AvalonOS/palette.env"
mkdir -p "$T/bin"
cat > "$T/bin/term" <<'X'
#!/bin/sh
printf '%s\0' "$@" > "$T/term-args"
X
cat > "$T/bin/niri" <<'X'
#!/bin/sh
printf '%s\n' "$*" >> "$T/niri-args"
[ "$1 $2 $3" = 'msg --json windows' ] && cat "$T/windows"
exit 0
X
cat > "$T/bin/dnf" <<'X'
#!/bin/sh
printf '%s\0' "$@" > "$T/dnf-args"
cat "$T/dnf-json"
exit "$(cat "$T/dnf-rc" 2>/dev/null || echo 0)"
X
cat > "$T/bin/notify" <<'X'
#!/bin/sh
printf '%s\0' "$@" > "$T/notify-args"
cat "$T/action"
X
cat > "$T/bin/launch" <<'X'
#!/bin/sh
touch "$T/launched"
X
chmod 755 "$T/bin/"*
export T PATH="$T/bin:$PATH" AVALONOS_TEST_HOOKS=1 AVALONOS_TERM="$T/bin/term" AVALONOS_PALETTE_ENV="$P" AVALONOS_NIRI="$T/bin/niri" AVALONOS_DNF5="$T/bin/dnf" AVALONOS_NOTIFY_SEND="$T/bin/notify" AVALONOS_LAUNCH="$T/bin/launch"
unset NIRI_SOCKET
"$L" 2>"$T/err"
if /usr/bin/python3 - "$T/term-args" "$P" <<'PY'
import sys
args=open(sys.argv[1],'rb').read().split(b'\0')[:-1]
v=dict(line.strip().split('=',1) for line in open(sys.argv[2]) if line.startswith('AVALONOS_'))
names='black red green yellow blue magenta cyan white'.split()
slots=[('primary.background','BG'),('primary.foreground','FG'),('cursor.text','BG'),('cursor.cursor','NEON'),('selection.text','BG'),('selection.background','NEON')]
slots += [('normal.'+n,t) for n,t in zip(names,'BG ACCENT NEON FG BORDER_IDLE ACCENT_DIM BG_ALT FG'.split())]
slots += [('bright.'+n,t) for n,t in zip(names,'BORDER_IDLE ACCENT NEON FG BG_ALT ACCENT NEON FG'.split())]
expected=['--class','avalonos-update-center','-o','font.size=13.0']
for s,t in slots: expected += ['-o','colors.%s="%s"'%(s,v['AVALONOS_'+t])]
expected += ['-e','/usr/bin/avalonos-update-center']
assert [x.decode() for x in args] == expected
PY
then pass 'launcher exact argv and 22 palette mappings'; else fail 'launcher exact argv and 22 palette mappings'; fi
ln -s "$P" "$T/link"
/usr/bin/python3 -c 'import sys; open(sys.argv[1],"w").write("#"+"x"*65536)' "$T/huge"
printf 'AVALONOS_BG=garbage\n' > "$T/garbage"
for bad in link huge garbage; do
    rm -f "$T/term-args"
    AVALONOS_PALETTE_ENV="$T/$bad" "$L" 2>"$T/err"
    if [ "$(tr '\0' '\n' < "$T/term-args" | wc -l | tr -d ' ')" = 6 ] && [ "$(wc -l < "$T/err" | tr -d ' ')" = 1 ]; then pass "palette $bad fallback"; else fail "palette $bad fallback"; fi
done
if ! grep -Eiq '#[0-9a-f]{6}' "$L"; then pass 'no literal colors in launcher'; else fail 'no literal colors in launcher'; fi
rm -f "$T/term-args" "$T/niri-args"
printf '[{"app_id":"avalonos-update-center","id":73}]' > "$T/windows"
NIRI_SOCKET=test "$L"
if [ ! -e "$T/term-args" ] && grep -Fxq 'msg action focus-window --id 73' "$T/niri-args"; then pass 'focus existing window'; else fail 'focus existing window'; fi
rm -f "$T/term-args" "$T/niri-args"
AVALONOS_TEST_HOOKS=0 NIRI_SOCKET= "$L" >/dev/null 2>&1 || :
if [ ! -e "$T/term-args" ] && [ ! -e "$T/niri-args" ]; then pass 'production launcher ignores hooks'; else fail 'production launcher ignores hooks'; fi
if /usr/bin/python3 - "$ROOT/overlay/etc/niri/config.kdl" "$ROOT/overlay/etc/xdg/avalonos/waybar/config.jsonc" "$ROOT/overlay/usr/share/applications/avalonos-update-center.desktop" <<'PY'
import configparser,json,re,sys
k=open(sys.argv[1]).read()
blocks=re.findall(r'window-rule\s*\{((?:[^{}]|\{[^{}]*\})*)\}', k)
r=[x for x in blocks if 'match app-id="^avalonos-update-center$"' in x]
assert len(r)==1 and re.search(r'open-floating\s+true',r[0]) and re.search(r'default-column-width\s*\{\s*fixed\s+1100\s*;',r[0]) and re.search(r'default-window-height\s*\{\s*fixed\s+700\s*;',r[0])
# Strip line comments only outside strings.
s=open(sys.argv[2]).read(); s=re.sub(r'("(?:\\.|[^"\\])*"|//[^\n]*)',lambda m: '' if m[0].startswith('//') else m[0],s)
w=json.loads(s); assert 'custom/updates' not in w and 'custom/hw' not in w
assert 'custom/btop' in w['modules-right']
c=configparser.ConfigParser(interpolation=None); c.read(sys.argv[3]); d=c['Desktop Entry']; assert d['Exec']=='/usr/bin/avalonos-update-center-launch' and d['Terminal']=='false'
assert {'System','Settings'} <= set(d['Categories'].split(';'))
PY
then pass 'niri waybar and desktop wiring'; else fail 'niri waybar and desktop wiring'; fi
if command -v desktop-file-validate >/dev/null 2>&1; then check 'desktop-file-validate' desktop-file-validate "$ROOT/overlay/usr/share/applications/avalonos-update-center.desktop"; else echo 'SKIP desktop-file-validate (not installed)'; fi
printf '[{"type":"reboot","reboot_required":false}]' > "$T/dnf-json"
: > "$T/action"
rm -f "$T/notify-args" "$T/launched"
"$N"
if [ ! -e "$T/notify-args" ]; then pass 'no restart means no notification'; else fail 'no restart means no notification'; fi
printf '[{"type":"reboot","reboot_required":true,"packages":["kernel"]}]' > "$T/dnf-json"
printf 'default\n' > "$T/action"
"$N"
if [ -e "$T/launched" ] && /usr/bin/python3 - "$T/notify-args" "$T/dnf-args" <<'PY'
import sys
a=open(sys.argv[1],'rb').read().split(b'\0')[:-1]
assert a == [b'--app-name=AvalonOS Update Center',b'--urgency=normal',b'--action=default=Open Update Center',b'--wait',b'Restart required',b'kernel; restart when convenient. AvalonOS never restarts automatically.']
assert open(sys.argv[2],'rb').read().split(b'\0')[:-1] == [b'-q',b'--disablerepo=*',b'needs-restarting',b'--json']
PY
then pass 'restart notification and open action'; else fail 'restart notification and open action'; fi
rm -f "$T/launched"; : > "$T/action"; "$N"
if [ ! -e "$T/launched" ]; then pass 'dismissed notification does not launch'; else fail 'dismissed notification does not launch'; fi
# dnf5 needs-restarting exits 1 when a restart is needed: still notify.
printf '1' > "$T/dnf-rc"; rm -f "$T/notify-args" "$T/launched"; printf 'default\n' > "$T/action"; "$N"
if [ -e "$T/notify-args" ] && [ -e "$T/launched" ]; then pass 'needs-restarting rc=1 still notifies'; else fail 'needs-restarting rc=1 still notifies'; fi
printf '2' > "$T/dnf-rc"; rm -f "$T/notify-args"; "$N"
if [ -e "$T/notify-args" ] && grep -aq 'Restart status unknown' "$T/notify-args"; then pass 'needs-restarting error rc=2 notifies unknown'; else fail 'needs-restarting error rc=2 notifies unknown'; fi
printf '1' > "$T/dnf-rc"; : > "$T/dnf-json"; rm -f "$T/notify-args"; "$N"
if [ -e "$T/notify-args" ] && grep -aq 'Restart status unknown' "$T/notify-args"; then pass 'empty restart output notifies unknown'; else fail 'empty restart output notifies unknown'; fi
printf '{}' > "$T/dnf-json"; rm -f "$T/notify-args"; "$N"
if [ -e "$T/notify-args" ] && grep -aq 'Restart status unknown' "$T/notify-args"; then pass 'non-list restart output notifies unknown'; else fail 'non-list restart output notifies unknown'; fi
printf '{"mode":"all","result":"ok","reboot_pending":true}' > "$T/status.json"
rm -f "$T/notify-args"; : > "$T/action"; AVALONOS_AUTOUPDATE_STATUS="$T/status.json" "$N"
if [ -e "$T/notify-args" ] && grep -aq 'Restart required' "$T/notify-args" && ! grep -aq 'Restart status unknown' "$T/notify-args"; then pass 'pending restart suppresses unknown notice'; else fail 'pending restart suppresses unknown notice'; fi
rm -f "$T/dnf-rc"
rm -f "$T/dnf-args"; AVALONOS_TEST_HOOKS=0 "$N"
if [ ! -e "$T/dnf-args" ]; then pass 'production notification ignores hooks'; else fail 'production notification ignores hooks'; fi
if ! grep -En '(^|[;&|[:space:]])(reboot|poweroff|shutdown|systemctl|loginctl)([[:space:];&|]|$)' "$L" "$N"; then pass 'no power control commands'; else fail 'no power control commands'; fi
if /usr/bin/python3 - "$L" "$N" "$ROOT/testing/offline/update-center-wiring-test.sh" <<'PY'
import os,stat,sys
assert all(stat.S_IMODE(os.stat(p).st_mode)==0o755 for p in sys.argv[1:])
PY
then pass 'executable modes'; else fail 'executable modes'; fi
echo "$ok passed, $nok failed"
[ "$nok" -eq 0 ]
