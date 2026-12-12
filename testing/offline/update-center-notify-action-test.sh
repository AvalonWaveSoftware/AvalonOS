#!/usr/bin/env bash
set -eu
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
export T AVALONOS_TEST_HOOKS=1 AVALONOS_DNF5="$T/dnf" AVALONOS_NOTIFY_SEND="$T/notify" AVALONOS_LAUNCH="$T/launch"
cat > "$T/dnf" <<'X'
#!/bin/sh
printf '[{"type":"reboot","reboot_required":true}]'
X
cat > "$T/notify" <<'X'
#!/bin/sh
printf '%s\n' "$@" > "$T/args"
cat "$T/action"
X
cat > "$T/launch" <<'X'
#!/bin/sh
printf 'launch\n' >> "$T/launched"
X
chmod +x "$T/dnf" "$T/notify" "$T/launch"
for action in default empty other; do
 : > "$T/action"; rm -f "$T/launched"
 [ "$action" = empty ] || printf '%s\n' "$action" > "$T/action"
 "$ROOT/overlay/usr/libexec/avalonos/update-center-notify"
 grep -Fxq -- '--action=default=Open Update Center' "$T/args"
 ! grep -q -- '--action=open=' "$T/args"
 if [ "$action" = default ]; then [ "$(wc -l < "$T/launched" | tr -d ' ')" = 1 ]; else [ ! -e "$T/launched" ]; fi
 echo "PASS action $action"
done
python3 - "$ROOT" <<'PY'
import re,sys
from pathlib import Path
r=Path(sys.argv[1]); d=(r/'overlay/etc/xdg/avalonos/dunst/dunstrc').read_text(); n=(r/'overlay/usr/libexec/avalonos/update-center-notify').read_text(); spec=(r/'packaging/rpm/avalonos.spec').read_text()
active='\n'.join(x.split('#',1)[0] for x in d.splitlines())
assert re.search(r'^\s*mouse_left_click\s*=\s*do_action\s*,\s*close_current\s*$',active,re.M)
assert re.search(r'^\s*mouse_middle_click\s*=\s*close_current\s*$',active,re.M)
assert re.search(r'^\s*mouse_right_click\s*=\s*close_all\s*$',active,re.M)
assert not re.search(r'\bcontext(?:_all)?\b',active)
assert 'dmenu' not in (d+n).lower()
assert not re.search(r'^Requires:.*\bdmenu\b',spec,re.M|re.I)
print('PASS dunst bindings and dependencies')
PY
