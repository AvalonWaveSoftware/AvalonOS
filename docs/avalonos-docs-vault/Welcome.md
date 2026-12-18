# AvalonOS Admin Reference Manual

This is the AvalonOS Admin Reference Manual. A read-only copy ships on the
system at `/usr/share/avalonos/docs`. At first login, AvalonOS copies it
to `~/AvalonOS-Docs` (it will not overwrite that folder if it already
exists). You can edit the copy in Obsidian.

AvalonOS is a minimal custom desktop on Fedora 44. Official Fedora
packages are used, plus RPM Fusion only for NVIDIA. After install, when
the network is up, Flathub is added and Obsidian (`md.obsidian.Obsidian`)
and the default browser Zen (`app.zen_browser.zen`) are installed. Offline,
login works but there is no browser until the network is up and Zen installs.

## Notes in this vault

- [Install](Install.md) — write a USB stick, first boot, and first login

> [!IMPORTANT]
> **You need an internet connection to install AvalonOS.** The ISO is a net install: it downloads packages from Fedora and RPM Fusion mirrors while it installs. Plug in wired Ethernet before you start, since it's the most reliable option.

- Dolphin is the file manager, picked so AvalonOS can build on KDE's ongoing work on network sharing.

- [Network](Network.md) — Wi-Fi and IPsec (libreswan)
- [Email-Alerts](Email-Alerts.md) — where alert emails go (address, relay, test email)
- [Monitors](Monitors.md) — monitor menu and kanshi profiles
- [Updates](Updates.md) — installing updates, the Software Center, and the DNF repository
- [Automatic-Updates](Automatic-Updates.md) — opt-in automatic updates (off by default) and rollback
- [GPU](GPU.md) — GPU selection, software rendering, and NVIDIA Secure Boot
- [Boot-integrity-recovery](Boot-integrity-recovery.md) — boot integrity checks and recovery
- [Hardening](Hardening.md) — the AvalonOS hardening standard
- [Partitions](Partitions.md) — disk layout and mount options
- [Resizing-partitions](Resizing-partitions.md) — resizing or merging partitions, and what it does to the hardening scan
- [First-boot](First-boot.md) — first-boot passwords
- [Root-account](Root-account.md) — root locked or set, and what the scan reports
- [Bluetooth](Bluetooth.md) — policy and enabling Bluetooth
- [Waivers](Waivers.md) — four rules excluded from the tailored profile
- [Scan](Scan.md) — run a hardening scan

Open this folder in Obsidian if it is not already listed as a vault:
`~/AvalonOS-Docs`.

The Obsidian Flatpak is installed after first-boot user creation, once
the network is up (`avalonos-flathub-obsidian.service`). AvalonOS does
not pre-register `~/AvalonOS-Docs` in the Flatpak's `obsidian.json`:
that config path does not exist until Obsidian has been installed and
first run, and writing it earlier could be overwritten. Open the
folder in Obsidian if it is not already listed.

Audit emails go to `root` through the loopback-only postfix on
the machine; there is no off-machine collector. To have them sent to
your own address, use [Email-Alerts](Email-Alerts.md) in the network menu.

## Screenshots

- **Super+Shift+P** — snip: drag to select an area. The image is saved to `~/Pictures/screenshot-<date>-<time>.png` and copied to the clipboard.
- **Print** — the whole screen, saved and copied the same way.
- Super+Shift+/ shows all niri hotkeys.
