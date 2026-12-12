#!/usr/bin/env bash
# Guest-side observations for the 0.2.0 niri live checklist. Does not start QEMU.
# Default is read-only. Pass --toggle-mute only when you intend to flip mute.
# P-I49-011: the binding checks below are PRESENCE checks (independent greps
# for the key and the action); they do not prove the key is bound to that
# action. `niri validate` and the manual checklist cover behaviour.
set -uo pipefail
fail=0
say() { printf '%s\n' "$*"; }
pass() { say "PASS: $*"; }
failm() { say "FAIL: $*"; fail=1; }

toggle=0
[ "${1:-}" = --toggle-mute ] && toggle=1

cfg=
for c in "${NIRI_CONFIG:-}" "$HOME/.config/niri/config.kdl" /etc/niri/config.kdl; do
    [ -n "$c" ] && [ -r "$c" ] && cfg=$c && break
done
if [ -z "$cfg" ]; then
    failm "no niri config found (set NIRI_CONFIG)"
else
    say "Config: $cfg"
    if command -v niri >/dev/null 2>&1; then
        if niri validate -c "$cfg"; then
            pass "niri config validates"
        else
            failm "niri config validation failed"
        fi
    else
        say "SKIP: niri config validation (niri not in PATH)"
        fail=1
    fi
    if grep -qE '^[[:space:]]*natural-scroll([[:space:]]|$)' "$cfg"; then
        pass "natural-scroll is set"
    else
        failm "natural-scroll is not set in $cfg"
    fi
    if grep -q 'Mod+P' "$cfg" && grep -q 'monitor-menu' "$cfg"; then
        pass "presence: Mod+P and monitor-menu both appear"
    else
        failm "Mod+P / monitor-menu binding not found"
    fi
    if grep -q 'XF86AudioMute' "$cfg" && grep -q 'set-mute @DEFAULT_AUDIO_SINK@ toggle' "$cfg"; then
        pass "presence: XF86AudioMute and the default-sink mute toggle both appear"
    else
        failm "XF86AudioMute toggle binding not found"
    fi
    if grep -q 'Mod+WheelScrollDown' "$cfg" && grep -q 'focus-column-right' "$cfg" \
       && grep -q 'Mod+WheelScrollUp' "$cfg" && grep -q 'focus-column-left' "$cfg"; then
        pass "presence: Mod+WheelScrollDown/Up and focus-column-right/left all appear"
    else
        failm "Mod+wheel column-focus bindings not found"
    fi
fi

if command -v wpctl >/dev/null 2>&1; then
    say "Audio state: $(wpctl get-volume @DEFAULT_AUDIO_SINK@ 2>&1)"
    if [ "$toggle" = 1 ]; then
        if wpctl set-mute @DEFAULT_AUDIO_SINK@ toggle; then
            say "After toggle: $(wpctl get-volume @DEFAULT_AUDIO_SINK@ 2>&1)"
        else
            failm "wpctl set-mute toggle failed (rc=$?)"
        fi
        say "Toggle once more to restore if you are done observing."
    fi
else
    say "NOTE: wpctl not found (expected if this is not the live session)"
fi

if command -v niri >/dev/null 2>&1; then
    say "Niri outputs:"
    niri msg outputs 2>&1 || failm "niri msg outputs failed"
else
    say "NOTE: niri not in PATH (expected if this is not the live session)"
fi

say "Manual (see LIVE-CHECKLIST.md): Super+P 1st/2nd/3rd press + Esc; green focus border, dark panel, no solid green background; mute/unmute vs waybar; touchpad/wheel vs natural-scroll."
[ "$fail" = 0 ] && say 'SUMMARY: PASS (config/observation helpers only; manual UI checks remain)' || say 'SUMMARY: FAIL'
exit "$fail"
