#!/usr/bin/env bash
set -u
ROOT="${1:-$(cd "$(dirname "$0")/../.." && pwd)}"
python3 - "$ROOT" <<'PY'
import json,re,sys
from pathlib import Path
r=Path(sys.argv[1]); failures=[]
def check(label, value):
 print(('PASS ' if value else 'FAIL ')+label)
 if not value: failures.append(label)
s=(r/'overlay/etc/xdg/avalonos/waybar/config.jsonc').read_text()
s=re.sub(r'("(?:\\.|[^"\\])*"|//[^\n]*)',lambda m: '' if m[0].startswith('//') else m[0],s)
w=json.loads(s)
def strings(x):
 if isinstance(x,str): yield x
 elif isinstance(x,dict):
  for k,v in x.items(): yield from strings(k); yield from strings(v)
 elif isinstance(x,list):
  for v in x: yield from strings(v)
check('waybar non-ASCII glyph range', all(ord(c)<128 or 0xf000<=ord(c)<=0xf8ff for t in strings(w) for c in t))
check('waybar has no updates icon', 'custom/updates' not in w)
check('waybar monitors icon', '\uf390' in w['custom/monitors']['format'])
check('btop braille', bool(re.search(r'^\s*graph_symbol\s*=\s*"braille"', (r/'overlay/usr/share/AvalonOS/btop.conf').read_text(),re.M)))
check('kickstart braille font', bool(re.search(r'^\s*gnu-free-mono-fonts\s*$',(r/'kickstart/packages.inc').read_text(),re.M)))
spec=(r/'packaging/rpm/avalonos.spec').read_text(); section=re.search(r'(?ms)^%package desktop-tools[^\S\n]*\n(.*?)(?=^%package\b|^%description\b)',spec)
check('desktop-tools braille font', bool(section and re.search(r'^Requires:\s+gnu-free-mono-fonts\s*$',section[1],re.M)))
check('alacritty JetBrains Mono', 'JetBrains Mono' in (r/'overlay/etc/xdg/alacritty/alacritty.toml').read_text())

def scroll_ok(mod, up_need, down_need):
    if not isinstance(mod, dict):
        return False
    for flag in ("reverse-scrolling", "reverse-mouse-scrolling"):
        if mod.get(flag) in (True, "true", "True", 1):
            return False
    up, down = str(mod.get("on-scroll-up","")), str(mod.get("on-scroll-down",""))
    if any(k in up.lower() for k in ("reverse", "--negative")):
        return False
    return up_need in up and down_need in down and up_need not in down and down_need not in up
def touchpad_scroll_ok(mod, up_need, down_need):
    # reverse-scrolling: true corrects niri touchpad natural-scroll; the
    # mouse wheel (reverse-mouse-scrolling) stays uninverted.
    if not isinstance(mod, dict) or mod.get("reverse-scrolling") is not True:
        return False
    if mod.get("reverse-mouse-scrolling") in (True, "true", "True", 1):
        return False
    copy = dict(mod)
    del copy["reverse-scrolling"]
    return scroll_ok(copy, up_need, down_need)
volume = w.get("pulseaudio")
check("waybar volume scroll-up increases", touchpad_scroll_ok(volume, "0.05+", "0.05-"))
check("volume negative control", not touchpad_scroll_ok(dict(volume, **{"reverse-mouse-scrolling": True}), "0.05+", "0.05-"))
brightness = w.get("custom/brightness")
check("waybar brightness scroll-up increases", touchpad_scroll_ok(brightness, "5%+", "5%-"))
check("brightness negative control", not touchpad_scroll_ok(dict(brightness, **{"reverse-mouse-scrolling": True}), "5%+", "5%-"))
a=(r/'overlay/etc/xdg/rofi/config.rasi').read_text(); b=(r/'overlay/etc/skel/.config/rofi/config.rasi').read_text()
check('rofi sorting configuration', all(re.search(p,a) for p in [r'\bmatching\s*:\s*"fuzzy"\s*;',r'\bsort\s*:\s*true\s*;',r'\bsorting-method\s*:\s*"fzf"\s*;']) and a==b)
sys.exit(bool(failures))
PY
