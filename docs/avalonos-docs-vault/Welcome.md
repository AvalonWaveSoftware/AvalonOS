# AvalonOS Docs

This is the AvalonOS documentation vault. A read-only copy ships on the
system at `/usr/share/avalonos/docs`. At first login, AvalonOS copies it
to `~/AvalonOS-Docs` (it will not overwrite that folder if it already
exists). You can edit the copy in Obsidian.

AvalonOS is a minimal custom desktop on Fedora 44. Official Fedora
packages are used, plus RPM Fusion only for NVIDIA. After install, when
the network is up, Flathub is added and the Obsidian Flatpak
(`md.obsidian.Obsidian`) is installed.

## Notes in this vault

- [[Install]] — write a USB stick, first boot, and first login

> [!IMPORTANT]
> **You need an internet connection to install AvalonOS.** The ISO is a net install: it downloads packages from Fedora and RPM Fusion mirrors while it installs. Plug in wired Ethernet before you start, since it's the most reliable option.

- Dolphin is the file manager, picked so AvalonOS can build on KDE's ongoing work on network sharing.

- [[Network]] — Wi-Fi and IPsec (libreswan)
- [[Monitors]] — monitor menu and kanshi profiles
- [[Updates]] — DNF repository for AvalonOS packages
- [[GPU]] — GPU selection, software rendering, and NVIDIA Secure Boot
- [[Hardening]] — the AvalonOS hardening standard
- [[Partitions]] — disk layout and mount options
- [[Resizing-partitions]] — resizing or merging partitions, and what it does to compliance
- [[First-boot]] — first-boot passwords
- [[Root-account]] — root locked or set, and what the scan reports
- [[Bluetooth]] — policy and enabling Bluetooth
- [[Waivers]] — four rules excluded from the tailored profile
- [[Scan]] — run a hardening scan

Open this folder in Obsidian if it is not already listed as a vault:
`~/AvalonOS-Docs`.

The Obsidian Flatpak is installed after first-boot user creation, once
the network is up (`avalonos-flathub-obsidian.service`). AvalonOS does
not pre-register `~/AvalonOS-Docs` in the Flatpak's `obsidian.json`:
that config path does not exist until Obsidian has been installed and
first run, and writing it earlier could be overwritten. Open the
folder in Obsidian if it is not already listed.

Audit emails go to `root` through the loopback-only postfix on
the machine; there is no off-machine collector.

## Screenshots

- **Super+Shift+P** — snip: drag to select an area. The image is saved to `~/Pictures/screenshot-<date>-<time>.png` and copied to the clipboard.
- **Print** — the whole screen, saved and copied the same way.
- Super+Shift+/ shows all niri hotkeys.
