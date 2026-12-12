#!/usr/bin/env bash
# AvalonOS Update Center offline tests (no daemon, no root, no network).
#   testing/offline/update-center-test.sh
# Needs Fedora 44's python3-textual, python3-rich, python3-dasbus,
# python3-gobject-base, python3-pytest and python3-pytest-asyncio (run it in
# a fedora:44 container on hosts without them). Covers: Textual pilot tests
# against the fake backend, the dnf5daemon backend against a mocked bus, no
# gpgcheck-disabling option anywhere, the palette coming from
# /usr/share/AvalonOS/palette.env, and (via update-center-wiring-test.sh)
# the launcher, niri window rule, waybar, rofi entry and restart notifier.
# Also runs the other low-fix tests (see below).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
export PYTHONDONTWRITEBYTECODE=1 AVALONOS_ROOT="$ROOT"
rc=0
python3 -m pytest -q -p no:cacheprovider -W ignore::DeprecationWarning \
    "$ROOT/testing/offline/update-center" || rc=1
bash "$ROOT/testing/offline/update-center-wiring-test.sh" || rc=1
# Low-fix round: launcher single-instance race, notifier action (dunst "default"),
# waybar/btop/rofi/kickstart config checks, real-rofi ranking (SKIPs without
# rofi, xdotool and Xvfb), monitor-menu window paint, nvim-parsers build.
bash "$ROOT/testing/offline/update-center-launch-race-test.sh" || rc=1
bash "$ROOT/testing/offline/update-center-notify-action-test.sh" || rc=1
bash "$ROOT/testing/offline/desktop-lowfix-test.sh" || rc=1
bash "$ROOT/testing/offline/rofi-rank-probe.sh" || rc=1
python3 "$ROOT/testing/offline/monitor-menu-test.py" || rc=1
bash "$ROOT/testing/offline/nvim-parsers-repro-test.sh" || rc=1
if [ "$rc" = 0 ]; then echo "update-center-test: all passed"; else echo "update-center-test: FAILED"; fi
exit "$rc"
