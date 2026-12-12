# Auto typer

The auto typer types copied text for you, which helps in VM consoles that have no shared clipboard.

1. Click the keyboard button in Waybar to start it. Click it again to stop it. The button is green while it runs. It does not start by itself at login.
2. Copy some text.
3. Click into the target window, such as a VM console, and press **Ctrl+1**. Typing starts about a third of a second after you let go of every Ctrl, Shift, Alt and Super key, so it is fine to keep holding Ctrl for a moment. If a modifier is still held after 4 seconds, nothing is typed and a notification asks you to let go and press Ctrl+1 again.

The auto typer keeps its own copy of the last text you copied, including password-manager copies, for **30 seconds**, then wipes it from memory. After that, Ctrl+1 types nothing until you copy something again. Typing does not wipe the copy, so you can press Ctrl+1 again within the 30 seconds. Your normal clipboard is never changed or cleared. The copied text is never written to the journal or to disk.

Limits:

- It types using a US keyboard layout. If the target uses another layout, symbols may come out wrong.
- It types printable ASCII, newlines and tabs. Curly quotes, dashes, the ellipsis and no-break spaces from web pages are typed as their plain ASCII forms. Other characters, such as accented letters, are skipped.
- A newline at the end of the copied text is not typed, so pasting a command into a terminal never presses Enter for you. Newlines inside the text still press Enter. Windows line ends (CRLF) are typed as one Enter.
- Caps Lock is taken into account, so letters come out exactly as copied.
- Pressing Ctrl, Shift, Alt or Super during a run stops it (with a "Typing stopped" notification), so typed text never turns into application shortcuts.
- **Ctrl+1 is a global shortcut.** niri takes Ctrl+1 in every application whenever AvalonOS is running, even when the auto typer is stopped, so applications no longer receive Ctrl+1 (for example, Ctrl+1 no longer switches to the first browser tab). The bind uses `allow-inhibiting=false`, so Ctrl+1 still works while a VM viewer (virt-manager, remote viewer) has grabbed the keyboard.
- Stopping the service from Waybar interrupts a long typing run.

Security: `/dev/uinput` is root-only. The system service types for the user who owns the active, unlocked desktop display session on seat0. Any process running as that user, including `systemd-run --user`, a lingering job or an app without a sandbox, can ask it to type arbitrary text up to 4 KiB, including Enter and Tab, into that user's desktop. It is not a boundary against malware running as you. It never types for another user (or that user's services and ssh logins), for root, into the login greeter, a text console (getty) or a locked screen. A process inside a different login session of yours, such as an ssh login shell, is refused; a process of yours outside any login session is not.

The service checks before every key press (logind's session state, the kernel's active VT and whether a modifier key is held) and stops when the screen locks, the session changes, you switch VT, or the requesting program exits. At most one character can still land at the instant of a VT switch or lock. Each request must arrive within 2 seconds.

To see whether a modifier is held, the service asks the kernel for the current up/down state of the keys on each keyboard (read-only access to `/dev/input/event*`). It never reads the stream of key presses and records nothing.

The test hooks (`AVALONOS_AUTOTYPER_TEST_*`) exist only in a separate test build; the shipped program ignores them.
