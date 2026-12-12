# Monitors

Open the monitor menu from the waybar display icon or **Super+P**.

The menu can change mode, scale, position, rotation, and on/off for
each display, through `niri msg output`. **Save as kanshi profile**
writes `~/.config/kanshi/config` (mode 0600) and reloads kanshi so
the layout can apply automatically when a display is connected or
disconnected.

AvalonOS starts kanshi with the niri session (`avalonos-kanshi.service`).
The first start copies a comment-only starter into
`~/.config/kanshi/config` if that file is missing. There are no
`output { }` blocks in the system niri config, so the first boot
leaves niri's preferred modes alone until you save a profile.

Rotation names in the saved profile use kanshi's spellings (for
example `normal`, `90`, `flipped-90`). The menu translates what niri
reports.

Turning a display off is refused when it is the last enabled monitor.
If a display is unplugged while the menu is still open, the menu
re-checks the current outputs before Off, so it will not turn off the
last remaining screen from a stale list. After Off, confirm within
10 seconds or the display is turned back on.

If a save is written but kanshi cannot reload the file, the menu
reports the reload error instead of "Saved".
