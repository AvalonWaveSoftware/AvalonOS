# AvalonOS

AvalonOS is a lean desktop Linux distribution from
[AvalonWave Software](https://avalonwavesoftware.com). It is built on
**Fedora 44** so you can rely on Fedora packages, and it takes some of
Omarchy's quality-of-life ideas while staying leaner. The session is
Wayland-only and uses the **niri** compositor (scrollable tiling). The
default config is set up for people coming from i3: stock i3-style
keybindings for the terminal, launcher, closing a window, focus and
move, and numbered workspaces, plus i3-style tabbed stacking (one
window visible in a column, the others as tabs).

> [!IMPORTANT]
> **You need an internet connection to install AvalonOS.** The ISO is a net install: it downloads packages from Fedora and RPM Fusion mirrors while it installs. Plug in wired Ethernet before you start, since it's the most reliable option.

![Installer disk picker listing /dev/vda, a 25 GiB virtio disk.](docs/screenshots/installer-disk-picker.png)

The installer disk picker. The chosen disk is erased completely; other disks are not touched.

![First-boot create-your-user screen, with empty username, password, and confirm fields.](docs/screenshots/firstboot-create-user.png)

First boot: create your user. Root stays locked; admin is via sudo.

## Features

- Fedora 44 base. Official Fedora packages, with RPM Fusion used only
  for the NVIDIA driver (`akmod-nvidia`).
- Wayland session on niri, with X11 applications through
  xwayland-satellite. Press Super+Shift+/ for the on-screen keybind
  overlay.
- i3-style default binds (Super+Return terminal, Super+D launcher,
  Super+Shift+Q close, Super+j/k/l/; or arrows to focus, Super+Shift
  plus those keys to move, Super+1…0 workspaces) and tabbed stacking.
  niri is still a scrollable-tiling compositor, not an i3 clone.
- AvalonOS RPMs and repository metadata are signed. The installer
  checks signatures during installation.
- Root is locked. The daily user is created on first boot. The SSH
  server is not installed.
- The default installer entry offers a disk picker and asks you to
  type the chosen disk's name before erasing it.
- Desktop tools include Firefox, Dolphin, Alacritty, Neovim, Waybar,
  Rofi, PipeWire, and NetworkManager with iwd. The network menu can
  also set up a Libreswan IPsec VPN with a pre-shared key or a
  certificate already in the NSS database. IKEv2 EAP
  username/password is unsupported.
- Dolphin file manager.
- When a network route is up on first boot, Flathub is added and
  Obsidian is installed. An offline install still reaches login and
  gets Obsidian later. The ISO itself stays RPM-signed only.
- `bluez` and `blueman` are installed; `bluetooth.service` is disabled
  by default. Enable the unit if you want Bluetooth.
- SELinux is Enforcing.

## Quality-of-life tools

AvalonOS includes a few custom tools for everyday desktop use.

![The AvalonOS launcher, with a search box and category tabs on the left, All selected, and programs with icons on the right.](docs/screenshots/qol/rofi-launcher.png)

The launcher (Super+D). Search and category tabs are on the left;
programs for the selected tab are on the right. The default tab is
All, which lists every installed program.

![The AvalonOS launcher with the System tab selected, listing Alacritty, btop++ and Dolphin.](docs/screenshots/qol/rofi-launcher-category.png)

The same launcher with the System tab selected, listing Alacritty,
btop++ and Dolphin.

![The AvalonOS top bar, with workspaces on the left, the clock in the center, and tool icons on the right.](docs/screenshots/qol/waybar.png)

The top bar, with no menus open. Workspaces are on the left, the clock
is in the center, and the right side has the hardware, btop,
brightness, volume, network, and monitors icons.

![The AvalonOS network menu, titled network, with buttons for Edit connections, Bluetooth, Wifi, VPN, Copy IPv4, nmtui, and Disconnect.](docs/screenshots/qol/net-menu.png)

The network icon in the top bar opens the network menu. From there you
can manage Wi-Fi, IPsec VPN, Bluetooth, and saved connections.
Bluetooth Manager opens from the Bluetooth item; the Bluetooth service
is off until you turn it on.

![The AvalonOS Wi-Fi page, listing two nearby networks and a Refresh button.](docs/screenshots/qol/net-menu-wifi.png)

The Wi-Fi page lists nearby networks. You can join, forget, or
reconnect to them.

![The AvalonOS hardware window, titled hardware, showing cpu, load, memory, swap, disk, temp, and uptime.](docs/screenshots/qol/hw-stats.png)

The hardware icon in the top bar opens a small window with CPU, load,
memory, swap, disk, temperature, and uptime.

![The niri Important Hotkeys overlay, listing AvalonOS keyboard shortcuts.](docs/screenshots/qol/keybind-overlay.png)

Press Super+Shift+/ for the on-screen keybind overlay (niri's
Important Hotkeys). It lists binds such as Super+D for the launcher,
Super+P for the monitor menu, and Super+Enter for the terminal.

<!-- add once fixed: monitor-menu.png
     Left out of this revision: the menu background renders neon green
     and the title is invisible (Low, with Architect).
     Intended caption: The monitor menu (Super+P, or the display icon
     in the top bar) can change a display's mode, scale, position,
     rotation, and power, and save that layout as a kanshi profile.
     Image: docs/screenshots/qol/monitor-menu.png
-->

<!-- add once fixed: btop.png
     Left out of this revision: graph glyphs show as empty boxes.
     Intended caption: The btop icon in the top bar opens a themed
     btop window in Alacritty. Click the icon again to close it.
     Image: docs/screenshots/qol/btop.png
-->

## Get it

> [!WARNING]
> **Internet connection required.** The AvalonOS ISO is a net install: it downloads packages from Fedora and RPM Fusion mirrors while it installs, so you need a working internet connection during installation. A wired Ethernet connection is the most reliable option.

The current release is **[v0.1.1](https://github.com/AvalonWaveSoftware/AvalonOS/releases/tag/v0.1.1)**
(published 28 November 2026, 12:49 PM CT, America/Chicago).

Download these two files into the same directory:

- [AvalonOS-netinst-x86_64.iso](https://github.com/AvalonWaveSoftware/AvalonOS/releases/download/v0.1.1/AvalonOS-netinst-x86_64.iso)
  (about 1.24 GB)
- [AvalonOS-netinst-x86_64.iso.sha256](https://github.com/AvalonWaveSoftware/AvalonOS/releases/download/v0.1.1/AvalonOS-netinst-x86_64.iso.sha256)

Then verify the ISO:

```bash
sha256sum -c AvalonOS-netinst-x86_64.iso.sha256
```

The expected SHA-256 is:

```text
6627955d256b25c1f7afd28afb8f8811f40aaa7f5b9ba7e6f886ba040d35c5f7
```

A checksum downloaded with the ISO detects corruption. It does not by
itself prove who published the file. The release also includes
`SHA256SUMS` and the public key `RPM-GPG-KEY-avalonos` (fingerprint
`F0AA82E5FEB779364658A18D96508B1357FDAB48`). Check that fingerprint
before importing the key.

The image is a remaster of the Fedora 44 Everything netinst ISO.
Installation needs a network connection (see the note above).

How to write the image to a USB stick (BIOS and UEFI), first login,
and troubleshooting are in [How-to-Install.md](How-to-Install.md).

## Before you install

- Connect to the internet first, wired Ethernet if you can. The
  installer can't finish without it.
- Architecture: x86_64.
- The default menu entry erases the whole disk you select after you
  type its name. Back up first. Do not use the separate
  “AUTOMATIC INSTALL - ERASES ALL DISKS” entry unless you intend to
  wipe every disk.
- If you want the NVIDIA akmod driver, turn Secure Boot off in
  firmware before installing. That driver is unsigned and will not
  load with Secure Boot enabled; otherwise the system stays on
  nouveau. Machines without an NVIDIA GPU can leave Secure Boot on.
- The desktop needs a display adapter with a render device. Basic
  adapters (for example QEMU `-vga std`) can show a “no render
  device” message instead of a desktop. In a VM, use a virtio GPU.

## Help

- [GitHub Issues](https://github.com/AvalonWaveSoftware/AvalonOS/issues)
- [AvalonWave Software](https://avalonwavesoftware.com)

On an installed system, user documentation is also copied to
`~/AvalonOS-Docs`.

## Contributing

"I dunno know, make a pull request or something man, I don't even know why you're here"

[Open a pull request](https://github.com/AvalonWaveSoftware/AvalonOS/pulls)

## License

AvalonOS is licensed under the [Apache License 2.0](LICENSE).

## Further documentation

- [How-to-Install.md](How-to-Install.md) — USB install, first login, troubleshooting
- [docs/RELEASE-NOTES.md](docs/RELEASE-NOTES.md) — release notes for v0.1.1
- [docs/iso.md](docs/iso.md) — installer ISO, signature checks, and rebuilds
- [docs/decisions/](docs/decisions/) — design decisions (including niri and the first-boot Obsidian exception)
- [docs/hardware.md](docs/hardware.md) — reference laptop used in development, not a minimum-spec list

This repository is the source for the netinst installer ISO. Rebuild
steps are in `docs/iso.md`.
