#!/bin/bash
# launcher-pane-gate.sh: 0.3.1 two-pane selector of the rofi launcher, without
# a compositor. Drives overlay/usr/bin/avalonos-launcher with a stand-in rofi
# that replays key presses the way rofi 2.0 does (kb-custom-1/2 -> the mode
# script with ROFI_RETV=10/11, kb-mode-next/previous -> next/previous mode),
# and checks rofi-grouped's state handling directly.
# Usage: launcher-pane-gate.sh [--negative-control]
#   --negative-control runs the 0.3.0 launcher (no pane keys) and expects the
#   pane cases to FAIL.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
neg=0
[ "${1:-}" = --negative-control ] && neg=1
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
pass=0 fail=0
ok() { echo "ok: $*"; pass=$((pass + 1)); }
bad() { echo "FAIL: $*"; fail=$((fail + 1)); }

share=$work/share/AvalonOS
mkdir -p "$share/rofi-modes" "$work/bin" "$work/apps/applications" "$work/rt"
chmod 700 "$work/rt"
sed "s#/usr/share/AvalonOS#$share#g" "$root/overlay/usr/share/AvalonOS/rofi-grouped" > "$share/rofi-grouped"
chmod 755 "$share/rofi-grouped"
for f in "$root"/overlay/usr/share/AvalonOS/rofi-modes/*; do
    sed "s#/usr/share/AvalonOS#$share#g" "$f" > "$share/rofi-modes/$(basename "$f")"
    chmod 755 "$share/rofi-modes/$(basename "$f")"
done
launcher_src=$root/overlay/usr/bin/avalonos-launcher
if [ "$neg" = 1 ]; then
    launcher_src=$root/testing/offline/fixtures/avalonos-launcher-0.3.0
fi
sed "s#/usr/share/AvalonOS#$share#g" "$launcher_src" > "$work/bin/avalonos-launcher"
chmod 755 "$work/bin/avalonos-launcher"
mk_app() { # id name categories
    printf '[Desktop Entry]\nType=Application\nName=%s\nExec=true\nCategories=%s\n' "$2" "$3" > "$work/apps/applications/$1.desktop"
}
mk_app app.zen_browser.zen "Zen Browser" "Network;WebBrowser;"
mk_app pavucontrol "Volume Control" "AudioVideo;Audio;"
mk_app alacritty Alacritty "System;TerminalEmulator;"
mk_app gedit "Text Editor" "Utility;TextEditor;"

# Stand-in rofi: reads key names from $KEYS (one rofi run consumes keys up to
# the first one that closes it) and logs what it shows.
cat > "$work/bin/rofi" <<'EOR'
#!/bin/bash
set -uo pipefail
show="" modi="" declare_custom1="" declare_custom2="" declare_next="" declare_prev=""
while [ $# -gt 0 ]; do
    case $1 in
        -show) show=$2; shift ;;
        -modi) modi=$2; shift ;;
        -kb-custom-1) declare_custom1=$2; shift ;;
        -kb-custom-2) declare_custom2=$2; shift ;;
        -kb-mode-next) declare_next=$2; shift ;;
        -kb-mode-previous) declare_prev=$2; shift ;;
        -kb-*|-theme-str|-matching) shift ;;
    esac
    shift
done
IFS=, read -r -a modes <<< "$modi"
idx=0
for i in "${!modes[@]}"; do [ "${modes[$i]%%:*}" = "$show" ] && idx=$i; done
has() { case ",$1," in *",$2,"*) return 0 ;; esac; return 1; }
script() { local m=${modes[$idx]}; ROFI_RETV=$1 "${m#*:}" ${2:+"$2"}; }
echo "rofi show=${modes[$idx]%%:*}" >> "$LOG"
while :; do
    key=$(head -n1 "$KEYS"); sed -i 1d "$KEYS"
    [ -n "$key" ] || exit 1
    echo "key $key mode=${modes[$idx]%%:*}" >> "$LOG"
    if has "$declare_custom1" "$key"; then out=$(script 10 x); [ -z "$out" ] && exit 0; continue; fi
    if has "$declare_custom2" "$key"; then out=$(script 11 x); [ -z "$out" ] && exit 0; continue; fi
    if has "$declare_next" "$key"; then idx=$(( (idx + 1) % ${#modes[@]} )); echo "mode ${modes[$idx]%%:*}" >> "$LOG"; continue; fi
    if has "$declare_prev" "$key"; then idx=$(( (idx - 1 + ${#modes[@]}) % ${#modes[@]} )); echo "mode ${modes[$idx]%%:*}" >> "$LOG"; continue; fi
    case $key in
        Escape) exit 1 ;;
        *) echo "row-or-text $key" >> "$LOG" ;;
    esac
done
EOR
chmod 755 "$work/bin/rofi"

run() { # keys...
    printf '%s\n' "$@" > "$work/keys"
    : > "$work/log"
    : > "$work/trace"
    PATH="$work/bin:$PATH" XDG_DATA_DIRS="$work/apps" XDG_RUNTIME_DIR="$work/rt" HOME="$work" \
        KEYS="$work/keys" LOG="$work/log" AVALONOS_TEST_HOOKS=1 AVALONOS_LAUNCHER_TRACE="$work/trace" \
        timeout 20 "$work/bin/avalonos-launcher" >/dev/null 2>&1 || true
}
expect_trace() { # label pattern...
    local label=$1; shift
    local got; got=$({ grep '^open' "$work/trace" || true; } | tr '\n' '|')
    # Cross-check with what the stand-in rofi actually showed.
    local shown; shown=$({ grep '^rofi show=' "$work/log" || true; } | wc -l)
    [ "$shown" -eq "$#" ] || got="$got (rofi opened $shown times, want $#)"
    local want; want=$(printf '%s|' "$@")
    if [ "$got" = "$want" ]; then ok "$label"; else bad "$label (got: $got want: $want)"; fi
}

# 1. programs -> categories with Left, Down x2 moves the category, Right back.
run Down Left Down Down Right Escape
expect_trace "Left to categories, Down x2, Right back to programs of that category" \
    "open pane=programs mode=All" "open pane=categories mode=All" "open pane=programs mode=Audio & Video"
# 2. Shift+Tab (ISO_Left_Tab and Shift+Tab) to categories, Tab back.
run ISO_Left_Tab Down Tab Escape
expect_trace "ISO_Left_Tab to categories, Tab back" \
    "open pane=programs mode=All" "open pane=categories mode=All" "open pane=programs mode=Internet"
run Shift+Tab Up Return Escape
expect_trace "Shift+Tab to categories, Up wraps to the last category, Enter back" \
    "open pane=programs mode=All" "open pane=categories mode=All" "open pane=programs mode=Utilities"
# 3. Up/Down in the programs pane never switch the category.
run Down Down Up Escape
expect_trace "Up/Down stay in programs" "open pane=programs mode=All"
if grep -q '^mode ' "$work/log"; then bad "Up/Down changed the category in the programs pane"; else ok "no category change from programs Up/Down"; fi
# 4. Escape closes from either pane; no state file is left behind.
run Left Escape
expect_trace "Escape in categories closes" "open pane=programs mode=All" "open pane=categories mode=All"
if ls "$work/rt"/avalonos-launcher.* >/dev/null 2>&1; then bad "state file left in XDG_RUNTIME_DIR"; else ok "state file removed"; fi

if [ "$neg" = 0 ]; then
    # 5. rofi-grouped: pane keys write the state file and print no rows.
    st=$work/rt/state; : > "$st"
    out=$(AVALONOS_LAUNCHER_STATE=$st ROFI_RETV=10 XDG_DATA_DIRS="$work/apps" "$share/rofi-modes/internet" x)
    if [ -z "$out" ] && [ "$(cat "$st")" = "$(printf 'categories\tInternet')" ]; then ok "retv 10 -> categories state, no rows"; else bad "retv 10 (out=$out state=$(cat "$st"))"; fi
    out=$(AVALONOS_LAUNCHER_STATE=$st ROFI_RETV=11 XDG_DATA_DIRS="$work/apps" "$share/rofi-modes/audio" x)
    if [ -z "$out" ] && [ "$(cat "$st")" = "$(printf 'programs\tAudio & Video')" ]; then ok "retv 11 -> programs state, no rows"; else bad "retv 11"; fi
    # Symlinked state path is never followed; rows are listed instead.
    echo keep > "$work/target"; ln -sf "$work/target" "$work/rt/link"
    out=$(AVALONOS_LAUNCHER_STATE=$work/rt/link ROFI_RETV=10 XDG_DATA_DIRS="$work/apps" "$share/rofi-modes/all" x | tr -d "\\000")
    if [ "$(cat "$work/target")" = keep ] && [ -n "$out" ]; then ok "symlinked state path not followed"; else bad "symlinked state path followed"; fi
    # No state env (plain rofi use): pane keys just relist.
    out=$(ROFI_RETV=10 XDG_DATA_DIRS="$work/apps" "$share/rofi-modes/all" x | tr -d "\\000")
    if [ -n "$out" ]; then ok "no launcher state: relist"; else bad "no launcher state: closed rofi"; fi
    # Header enables custom keys for the script.
    if ROFI_RETV=0 XDG_DATA_DIRS="$work/apps" "$share/rofi-modes/all" | grep -qa 'use-hot-keys'; then ok "use-hot-keys header"; else bad "use-hot-keys header missing"; fi
fi

echo "launcher-pane-gate: $pass passed, $fail failed"
if [ "$neg" = 1 ]; then
    if [ "$fail" -gt 0 ]; then echo "ok: NEGATIVE CONTROL 0.3.0 launcher fails the pane cases"; exit 0; fi
    echo "FAIL: NEGATIVE CONTROL 0.3.0 launcher passed"; exit 1
fi
[ "$fail" -eq 0 ]
