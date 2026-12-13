# Screen recording

AvalonOS records a screen region with `wf-recorder` and `slurp` (both Fedora
packages, installed with the desktop tools).

| Shortcut | Action |
| --- | --- |
| **Super+Ctrl+Shift+P** | Start: drag to select a region, recording starts |
| **Super+Ctrl+Shift+P** again | Stop and save the recording |
| **Esc** while selecting | Cancel; nothing is recorded |

- Recordings go to `~/Videos/AvalonOS-recording-YYYYmmdd-HHMMSS.mp4`
  (VP9 video in MP4, real-time encoder settings). An existing file is never
  overwritten; a `-1`, `-2`, … suffix is added instead.
- Audio is **not** recorded.
- A desktop notification shows when recording starts and when the file is
  saved. There is no waybar button; the shortcut is the only control.
- Only one recording runs at a time. The state file lives in
  `$XDG_RUNTIME_DIR` and is cleared at logout, so a stale state after a crash
  is detected and ignored.
- The recording captures whatever is shown in the region, including
  passwords or private data on screen. Check the region before you share a
  recording.

See also [Auto-typer](Auto-typer.md) for the Ctrl+1 shortcut and [Monitors](Monitors.md) for Super+P.
