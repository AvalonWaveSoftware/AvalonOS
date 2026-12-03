#!/usr/bin/env bash
# QA L-5: rofi ranked "PulseAudio Volume Control" above "Update Center" for the
# query "update center". Runs the real launcher flow (rofi -show All with the
# rofi-grouped script and the launcher's own flags), types the query with
# xdotool, presses Return and checks WHICH program started: the first row must
# be Update Center. The two .desktop files only run `touch`.
# Needs rofi, xdotool and a display (starts Xvfb when there is none); else SKIP.
# Usage: rofi-rank-probe.sh [CONFIG.rasi]   (default: the shipped config)
set -eu
for c in rofi xdotool; do command -v "$c" >/dev/null 2>&1 || { echo "SKIP $c not installed"; exit 0; }; done
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
CFG="${1:-$ROOT/overlay/etc/xdg/rofi/config.rasi}"
T="$(mktemp -d)"; XV=""; R=""
cleanup() { [ -z "$R" ] || kill "$R" 2>/dev/null || :; [ -z "$XV" ] || kill "$XV" 2>/dev/null || :; rm -rf "$T"; }
trap cleanup EXIT
if [ -z "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then
    command -v Xvfb >/dev/null 2>&1 || { echo 'SKIP no display and no Xvfb'; exit 0; }
    Xvfb :97 -screen 0 1024x768x24 >/dev/null 2>&1 & XV=$!
    export DISPLAY=:97; sleep 1.5
fi
mkdir -p "$T/data/applications" "$T/config/rofi/themes" "$T/home"
cp "$ROOT/overlay/usr/share/rofi/themes/AvalonOS.rasi" "$T/config/rofi/themes/"
# Update Center: the shipped metadata, with Exec replaced by a marker.
sed "s#^Exec=.*#Exec=/usr/bin/touch $T/ran-update-center#" \
    "$ROOT/overlay/usr/share/applications/avalonos-update-center.desktop" > "$T/data/applications/avalonos-update-center.desktop"
# The entry that sorts first alphabetically and has the long metadata of a real one
# (pavucontrol-qt of Fedora 44).
cat > "$T/data/applications/pavucontrol-qt.desktop" <<X
[Desktop Entry]
Type=Application
Name=PulseAudio Volume Control
GenericName=Volume Control
Comment=Adjust the volume level
Keywords=pulseaudio;mixer;sound;volume;audio;
Exec=/usr/bin/touch $T/ran-pavucontrol
Icon=multimedia-volume-control
Categories=AudioVideo;Audio;Mixer;Qt;
X
export XDG_DATA_DIRS="$T/data" XDG_CONFIG_HOME="$T/config" HOME="$T/home"
modi="$("$ROOT/overlay/usr/share/AvalonOS/rofi-grouped" --modi)"
rofi -config "$CFG" -show All -modi "$modi" -show-icons -matching fuzzy -i -sidebar-mode >/dev/null 2>&1 & R=$!
sleep 2.5
xdotool type --delay 60 'update center'; sleep 1
xdotool key Return
for _ in 1 2 3 4 5 6 7 8 9 10; do [ -e "$T/ran-update-center" ] || [ -e "$T/ran-pavucontrol" ] && break; sleep 0.5; done
if [ -e "$T/ran-update-center" ] && [ ! -e "$T/ran-pavucontrol" ]; then
    echo 'PASS rofi: Return on "update center" starts Update Center (it is ranked first)'
else
    echo "FAIL rofi: Return on \"update center\" started: $(cd "$T" && ls ran-* 2>/dev/null | tr '\n' ' ')(nothing means no row was selected)"
    exit 1
fi
