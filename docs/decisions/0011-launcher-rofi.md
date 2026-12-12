# ADR 0011: Launcher is rofi 2 (Wayland)

- Status: accepted
- Date: 2026-09-06
- Fedora: 44

## Decision

Install Fedora `rofi` 2.0.0 (Provides `rofi-wayland`). There is no
separate `rofi-wayland` RPM. Do not install fuzzel or wofi.

## Alternatives

- fuzzel: niri Recommends it, smaller; user chose rofi.
- wofi: extra.

## Consequences

`rofi-themes` is a hard Requires. Super+D runs `avalonos-launcher`,
which starts rofi in a custom script mode (`rofi-grouped` +
`rofi-modes/*`): left column search + category tabs, right column
programs. Theme: `usr/share/rofi/themes/AvalonOS.rasi`.

## System and user configuration

Rofi loads `/etc/rofi.rasi` before the user configuration; it supplies the
AvalonOS defaults and theme. New users receive a thin config that selects the
theme and leaves room for personal overrides. At login, unmodified historical
AvalonOS configs are migrated to that thin config. User-edited configs are
never overwritten. `/etc/xdg/rofi/config.rasi` is retained for tools, but
rofi 2 does not load it.

## Two-pane selector (0.3.1)

rofi keeps keyboard focus on its list, so the categories pane is a second rofi
state run by `avalonos-launcher`. Programs pane: Up/Down move the program
selector; Left or Shift+Tab (kb-custom-1) move the selector to the
categories. Categories pane: Up/Down (kb-mode-previous/next) pick a category,
the programs list follows; Right, Tab or Enter (kb-custom-2) move the
selector back to that category's programs. `rofi-grouped` enables custom keys
(`use-hot-keys`), writes the requested pane and category to the launcher's
private state file ($XDG_RUNTIME_DIR, opened with O_NOFOLLOW) and prints no
rows, which closes rofi; the launcher reopens it on that pane. Clicking a
category (rofi mode button) or a program works in both panes. Gate:
`testing/offline/launcher-pane-gate.sh` (with a 0.3.0 negative control).

