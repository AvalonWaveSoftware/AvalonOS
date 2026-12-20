<p align="center">
  <img src="overlay/usr/share/AvalonOS/wallpaper.png" alt="The default AvalonOS wallpaper: a neon spiral, two planets and a small ship on a dark background." width="720">
</p>

<h1 align="center">AvalonOS</h1>

<p align="center">
  <b>Practical security, on by default. Hardened to a tailored CIS Level 2 Workstation profile.</b><br>
  Fedora 44 underneath. niri on top. Your i3 muscle memory intact.
</p>

<p align="center">
  <img alt="Fedora 44 base" src="https://img.shields.io/badge/base-Fedora%2044-51A2DA">
  <img alt="Wayland session on niri" src="https://img.shields.io/badge/session-Wayland%20%2F%20niri-7B61FF">
  <img alt="Hardening: tailored CIS Level 2 Workstation" src="https://img.shields.io/badge/hardening-CIS%20L2%20Workstation%20(tailored)-2E7D32">
  <img alt="Architecture x86_64" src="https://img.shields.io/badge/arch-x86__64-555555">
  <img alt="License Apache 2.0" src="https://img.shields.io/badge/license-Apache%202.0-blue">
</p>

AvalonOS is a lean desktop Linux distribution from
[AvalonWave Software](https://avalonwavesoftware.com) built around
**practical security that is on by default**. It ships hardened to a
tailored **CIS Red Hat Enterprise Linux 10 Level 2 Workstation**
profile, applied where it makes sense on a desktop: SELinux is Enforcing, no SSH server is installed, root stays
locked unless you choose a password, GRUB is password-protected, and
AvalonOS packages and repository metadata are signed. On your first
login it scans itself and hands you a hardening report. Every waiver is
listed openly in [Hardening.md](docs/avalonos-docs-vault/Hardening.md).

Underneath, it is built on
**Fedora 44** so you can rely on Fedora packages, and it takes some of
Omarchy's quality-of-life ideas while staying leaner. The session is
Wayland-only and uses the **niri** compositor (scrollable tiling). The
default config is set up for people coming from i3: stock i3-style
keybindings for the terminal, launcher, closing a window, focus and
move, and numbered workspaces, plus i3-style tabbed stacking.

> [!IMPORTANT]
> **You need an internet connection to install AvalonOS.** The ISO is a net install: it downloads packages from Fedora and RPM Fusion mirrors while it installs. Plug in wired Ethernet before you start, since it's the most reliable option.

## What you get

- **A desktop that is already set up.** niri, Waybar, a Rofi launcher
  (Super+D) with category tabs, dunst notifications, PipeWire audio, and
  a swayidle and swaylock screen lock. Zen Browser is installed from
  Flathub at first boot and uses its own defaults and theme. Alacritty,
  Neovim and the Dolphin file manager are installed.
- **Menus that do one job.** The network menu handles Wi-Fi, IPsec VPN
  and saved connections. The monitor menu (Super+P) sets a display's
  mode, scale, rotation and position and saves the layout as a kanshi
  profile. The network and monitor menus and the first-boot setup form
  are written in Rust.
- **Software Center.** The terminal UI has Browse, Search, Installed,
  Categories, Updates, and Sources tabs for RPM and Flatpak software.
  Seven privileged helpers each require an administrator polkit check.
  It shows a banner when a restart is needed and keeps an action history.
  Open it from the launcher, where the entry is named "Update Center".
- **Boot and hardening integrity.** The greeter (login screen) stays down
  until the hardening and boot-integrity check passes.
- **Email Alerts.** An admin-only page in the Waybar network menu
  sends alerts to one address. You can set a mail relay, with an
  optional login, and send a test email. Relays use TLS with a
  verified certificate: a public CA by default, or a fingerprint
  pin or a custom CA for a self-signed relay. Alerts never go out
  in plaintext, even if you don't set a relay.
- **Night light.** Click the moon in the top bar to turn it on or off.
  When it is on, the screen stays at a fixed warm temperature of
  4000 K. It is off by default.
- **Snips and screen recording.** Super+Shift+P grabs an area, saves it
  to `~/Pictures` and copies it to the clipboard. Super+Ctrl+Shift+P
  records a region to an MP4 in `~/Videos`; press it again to stop.
- **An auto typer for VM consoles.** Copy text, click into the console,
  press Ctrl+1, and AvalonOS types it for you. It only works for you,
  in your own active, unlocked desktop session.
- **A time zone that suggests itself.** First boot suggests a zone from
  your public IP address after hardening verification passes. You confirm it or pick another.
- **A hardening report on day one.** About two minutes after your first
  login, AvalonOS runs one read-only scan against its tailored CIS
  Workstation Level 2 profile and leaves the report in your home folder.
  It shows what passes and what does not.
- **The small things.** fastfetch, bash-completion, btop on a top-bar
  button, ripgrep, fzf and fd.

## Keys

Super is the Windows key. These are the defaults; the overlay shows the
full list.

| Keys | Action |
| --- | --- |
| Super+Return | Terminal |
| Super+D | Launcher |
| Super+Shift+Q | Close window |
| Super+J / K / L / ; or arrows | Focus |
| Super+Shift+(same keys) | Move |
| Super+1 … 0 | Workspaces |
| Super+V / Super+S | Stack a window to the right / stack all windows in the workspace |
| Super+P | Monitor menu |
| Super+Shift+X | Lock the screen |
| Super+Shift+P | Snip an area |
| Print | Screenshot the whole screen |
| Super+Ctrl+Shift+P | Start or stop region recording |
| Ctrl+1 | Auto typer: type your last copy |
| Super+Shift+/ | Show all shortcuts |

> [!NOTE]
> Ctrl+1 belongs to AvalonOS system-wide. Applications no longer receive
> it. Details are in
> [Auto-typer.md](docs/avalonos-docs-vault/Auto-typer.md).

## See it

<p align="center">
  <img src="docs/screenshots/0.3.2/keybind-overlay.png" alt="The niri Important Hotkeys overlay over the AvalonOS wallpaper, listing the AvalonOS shortcuts, including Super+Shift+P for a snip, Ctrl+1 for the auto typer and Super+Ctrl+Shift+P for screen recording." width="820">
  <br>
  <sub>Super+Shift+/ shows every shortcut.</sub>
</p>

<p align="center">
  <img src="docs/screenshots/0.3.2/waybar.png" alt="The AvalonOS top bar: workspaces on the left, the clock in the center, and btop, brightness, volume, network, monitors, night light and auto typer buttons on the right. The moon button is pale." width="820">
  <br>
  <sub>The top bar. btop, brightness, volume, network, monitors, night light and the auto typer each have an icon.</sub>
</p>

<p align="center">
  <img src="docs/screenshots/0.3.2/launcher.png" alt="The AvalonOS application launcher, sitting top-center just under the top bar, with category tabs on the left and a list of programs on the right. Alacritty is selected. Zen Browser is in the list." width="820">
  <br>
  <sub>The launcher (Super+D). Categories on the left, programs on the right.</sub>
</p>

<p align="center">
  <img src="docs/screenshots/0.3.2/zen.png" alt="Zen Browser's first-run page, with the title Welcome! — Zen Browser in the top bar and the words Welcome to a calmer internet above a green arrow button." width="820">
  <br>
  <sub>Zen Browser, on its first-run welcome page.</sub>
</p>

<table>
  <tr>
    <td align="center" valign="top">
      <img src="docs/screenshots/0.3.2/net-menu.png" alt="The AvalonOS network menu with buttons for Edit connections, Bluetooth, Wifi, VPN, Email Alerts, Copy IPv4, nmtui and Disconnect." width="380"><br>
      <sub>The network menu</sub>
    </td>
    <td align="center" valign="top">
      <img src="docs/screenshots/0.3.2/monitor-menu.png" alt="The AvalonOS monitor menu, with mode, scale, rotation and position controls and a Save as kanshi profile button." width="380"><br>
      <sub>The monitor menu (Super+P)</sub>
    </td>
  </tr>
</table>

<table>
  <tr>
    <td align="center" valign="top">
      <img src="docs/screenshots/0.3.2/email-alerts-top.png" alt="The AvalonOS Email Alerts page, with fields for an alert address, relay host, port 587, Public CA (default) and empty optional username and password." width="380"><br>
      <sub>Email Alerts: address, relay, port and Public CA (default)</sub>
    </td>
    <td align="center" valign="top">
      <img src="docs/screenshots/0.3.2/email-alerts-bottom.png" alt="The lower part of the AvalonOS Email Alerts page, with empty optional username and password fields and buttons for Save, Send test email and Clear." width="380"><br>
      <sub>Save, Send test email and Clear</sub>
    </td>
  </tr>
</table>

<!-- Screenshot pending: Software Center (0.4.0). -->

<p align="center">
  <img src="docs/screenshots/0.4.0/greeter.png" alt="The AvalonOS 0.4.0 login screen: a green box titled Authenticate into avalonos with AvalonOS and a Username field, and key hints for Reset, Change command, Choose session and Power along the bottom." width="820">
  <br>
  <sub>The login screen. Since 0.4.0 it appears only after the hardening and boot-integrity check passes.</sub>
</p>

<p align="center">
  <img src="docs/screenshots/0.3.2/nightlight-on.png" alt="The AvalonOS desktop with night light on. The moon button in the top bar is green." width="820">
  <br>
  <sub>Night light on. The moon button in the top bar is green.</sub>
</p>

## What's new in 0.4.6

- The NVIDIA first-boot lockout fix corrects the `/var/cache/akmods/tmp` group verification mismatch. Verification accepts only owner `root`, mode `1770`, and group `root` or `akmods`. The timezone prompt waits for hardening verification, and timezone and user-setup screens cannot interrupt recovery. Fresh installs were verified in UEFI and BIOS VMs; confirmation on physical NVIDIA systems is pending a user install.
- Hardening verification now includes `rpm -V avalonos-rs` and fails on changes to security-critical configuration files. Recovery shows a bounded, sanitized report; once an administrator account exists, authentication is required before details or baseline acceptance are offered (default No). No unauthenticated shell is offered. Automatic-update settings, including symlinks, are checked more strictly, and disallowed links are refused.
- The release build's key-isolation check safely inspects compressed ELF `.gnu_debugdata` while preserving strict fail-closed blocking of embedded disk images. This build-time check does not change installed-system behavior.

See the [0.4.6 release notes](https://github.com/AvalonWaveSoftware/AvalonOS/releases/tag/v0.4.6) for details.

## Known issues

Fresh installs and upgrades were verified in UEFI and BIOS virtual machines only. Confirmation on physical NVIDIA systems is pending a user install. The recovery path before any user account exists, including ISO rescue, was not directly demonstrated. A repair path for a machine already locked out on 0.4.5 was not tested. Direct upgrades from versions other than 0.4.5 to 0.4.6 were not tested; upgrades from the published GitHub release repository and through Software Center were not separately tested for 0.4.6.

Carried over from v0.4.5 (not re-tested for 0.4.6):

- Manual command-line upgrades need `sudo dnf upgrade --refresh` to refresh repository metadata.
- Running `pkexec sc-autoupdate autoupdate-set` as root through `sudo` is refused by design.
- Independent RPM rebuilds across different environments are not reproducible in `avalonos-rs` payloads because `avalonos-monitor-menu` embeds a build path. Same-environment ISO builds are byte-identical.

See the [release notes](https://github.com/AvalonWaveSoftware/AvalonOS/releases/tag/v0.4.6) for details.

## Get it

> [!WARNING]
> **Internet connection required.** The AvalonOS ISO is a net install: it downloads packages from Fedora and RPM Fusion mirrors while it installs, so you need a working internet connection during installation. A wired Ethernet connection is the most reliable option.

The current release is **[v0.4.6](https://github.com/AvalonWaveSoftware/AvalonOS/releases/tag/v0.4.6)**.

Download these two files into the same directory:

- [AvalonOS-netinst-x86_64.iso](https://github.com/AvalonWaveSoftware/AvalonOS/releases/download/v0.4.6/AvalonOS-netinst-x86_64.iso)
  (1,246,298,112 bytes; about **1.2** GB)
- [AvalonOS-netinst-x86_64.iso.sha256](https://github.com/AvalonWaveSoftware/AvalonOS/releases/download/v0.4.6/AvalonOS-netinst-x86_64.iso.sha256)

Then verify the ISO:

```bash
sha256sum -c AvalonOS-netinst-x86_64.iso.sha256
```

The expected SHA-256 is:

```text
29782fa6b22f284610008850febf9a97db5df034cad429bcd926ee36c439e070
```

A checksum downloaded with the ISO detects corruption. It does not by
itself prove who published the file. The release also includes
`SHA256SUMS` and the public key `RPM-GPG-KEY-avalonos` (fingerprint
`F0AA82E5FEB779364658A18D96508B1357FDAB48`). Check that fingerprint
before importing the key. With the release assets in the same directory,
you can verify the checksums and RPM signatures:

```bash
sha256sum -c SHA256SUMS --ignore-missing
rpmkeys --import RPM-GPG-KEY-avalonos && rpm -K avalonos-*.rpm
```

The image is a remaster of the Fedora 44 Everything netinst ISO. How to
write it to a USB stick (BIOS and UEFI), first login, and
troubleshooting are in [How-to-Install.md](How-to-Install.md).

Updates come from the Software Center, whose launcher entry is named
"Update Center", or from `sudo dnf upgrade --refresh`; see
[Updates.md](docs/avalonos-docs-vault/Updates.md). During installation
AvalonOS tries to install current updates before its single reboot. There
are optional automatic updates, Off by default. AvalonOS never restarts
automatically; the Software Center restart banner is a notification only.

### Upgrading from 0.4.5 to 0.4.6

Upgrading from 0.4.5 to 0.4.6 was verified in UEFI and BIOS virtual machines using a local copy of the signed 0.4.6 repository with `gpgcheck=1` and `repo_gpgcheck=1`, running `dnf5 upgrade -y` and rebooting.

For manual command-line upgrades from the remote repository, use `sudo dnf upgrade --refresh`, then reboot. That command, upgrades from the published GitHub release repository, and upgrades through Software Center were not separately tested for 0.4.6. Direct upgrades from versions other than 0.4.5 to 0.4.6 were not tested. A repair path for a machine already locked out on 0.4.5 was not tested.

### Upgrading from 0.4.0 to 0.4.5 (history)

This historical path was tested on UEFI and BIOS. Run `sudo dnf upgrade --refresh` from the signed AvalonOS repository, then reboot. Automatic updates remain Off by default on upgrade.

### Upgrading from 0.3.2 to 0.4.0 (history)

Run `sudo dnf upgrade --refresh` from the signed AvalonOS repository, then reboot. This historical path was tested from 0.3.2 to 0.4.0.

On a normal 0.3.2 system, the first boot into 0.4.0 sets a root-owned `/var/lib/avalonos` to mode `0700`, writes a non-empty root-owned mode `0600` marker beginning `avalonos-hardening v1`, and accepts a repository-policy warning. The greeter appears after `hardening-verify` and `boot-baseline verify` succeed.

If root has already put `/var/lib/avalonos/hardening.ok` in a mode other than `0600`, fix that file before the upgrade: remove it, or run `chmod 0600` on it. Online `hardening-recovery` leaves a wrong-mode marker in place. If the login screen does not appear after the upgrade, see
[Boot-integrity-recovery.md](docs/avalonos-docs-vault/Boot-integrity-recovery.md).

### Before you install

- Connect to the internet first, wired Ethernet if you can. The
  installer can't finish without it.
- Architecture: x86_64.
- The default menu entry erases the whole disk you select after you
  type its name. Back up first. Disks smaller than 32 GiB are refused.
  Do not use the separate "AUTOMATIC INSTALL - ERASES ALL DISKS" entry
  unless you intend to wipe every disk.
- If you want the NVIDIA akmod driver, turn Secure Boot off in
  firmware before installing. That driver is unsigned and will not
  load with Secure Boot enabled; otherwise the system stays on
  nouveau. Machines without an NVIDIA GPU can leave Secure Boot on.
- The desktop needs a display adapter with a render device. Basic
  adapters (for example QEMU `-vga std`) can show a "no render
  device" message instead of a desktop. In a VM, use a virtio GPU.

<details>
<summary><b>Under the hood</b>: security, privacy and the honest fine print</summary>

<br>

**Accounts**

- Root is locked unless you set a password at first boot. Leave the
  root fields empty and you administer the machine with `sudo`. A locked
  root fails one rule in the hardening scan (CIS 5.4.2.4), and the
  report says so. See
  [Root-account.md](docs/avalonos-docs-vault/Root-account.md).
- Root never ends up with an empty password.
- The GRUB password is required at first boot.
- The SSH server is not installed. SELinux is Enforcing.
- AvalonOS RPMs and repository metadata are signed, and the installer
  checks signatures during installation.

**Hardening**

- The hardening baseline uses a tailored CIS Red Hat Enterprise Linux 10
  Benchmark v1.0.1, Level 2 Workstation profile. It is not endorsed by CIS.
- Four rules are waived and the login banner rules are excluded. The
  list is in [Hardening.md](docs/avalonos-docs-vault/Hardening.md) and
  [Waivers.md](docs/avalonos-docs-vault/Waivers.md).
- Some rules may fail on a fresh install. The first-login report names
  each one and how to fix it. The scan checks the system and changes
  nothing. Details: [CIS-first-scan.md](docs/avalonos-docs-vault/CIS-first-scan.md).
- Merging a separate system volume into `/` fails the partition checks.
  [Resizing-partitions.md](docs/avalonos-docs-vault/Resizing-partitions.md)
  explains what to grow and what to avoid.
- Bluetooth is off by policy. See
  [Bluetooth.md](docs/avalonos-docs-vault/Bluetooth.md).

**Integrity**

- `hardening-verify` requires a root-owned, mode `0600`, non-empty `/var/lib/avalonos/hardening.ok`, a clean `rpm -V` including `rpm -V avalonos-rs`, a repository scan result of 0 or 1, and a successful `boot-baseline verify`. Changes to security-critical configuration files fail verification. It checks `/var/cache/akmods/tmp` for owner `root`, mode `1770`, and group `root` or `akmods`, and checks automatic-update settings more strictly, including symlinks; disallowed links are refused.
- No GRUB rescue entry ships.
- Once an administrator account exists, interactive recovery requires administrator authentication before showing details or offering baseline acceptance (default No); it offers no unauthenticated shell. The pre-user-account and ISO-rescue recovery path was not directly demonstrated. See
  [Boot-integrity-recovery.md](docs/avalonos-docs-vault/Boot-integrity-recovery.md).
- The DNF repository policy check rejects unlisted repositories and repository settings that do not match the policy.

**The auto typer**

- It keeps its own copy of your last copy for 30 seconds, then wipes it.
  Your normal clipboard is never changed, and the text is never written
  to the journal or to disk.
- A system service does the typing and refuses root, the login screen,
  text consoles, ssh and other users' sessions. It stops on lock or
  logout. A program running as you in your own unlocked desktop session
  can ask it to type, so treat copied text as visible to your own
  processes.
- It starts only when you click the keyboard button in the top bar.

**Network calls and time**

- The first-boot time zone suggestion makes one request to
  `ipinfo.io` with no account or token. If you are offline, or it takes
  more than about four seconds, it suggests America/Chicago.
- chrony uses Fedora's pool and `time.nist.gov`.
- The IPsec VPN in the network menu supports a pre-shared key or a
  certificate already in the NSS database. IKEv2 EAP username and
  password is unsupported. `ipsec.service` is not enabled at boot.
- Screen recordings capture everything in the region, including any
  passwords on screen, and have no audio.

**Layout and base**

- GPT disk, LVM, EXT4 on every volume, no LUKS, swap on zram only.
  The EFI partition stays FAT. EXT4 volumes can grow online; shrink
  them only offline. See
  [Partitions.md](docs/avalonos-docs-vault/Partitions.md).
- Official Fedora packages, with RPM Fusion used only for the NVIDIA
  driver (`akmod-nvidia`).
- When a network route is up on first boot, Flathub is added and
  Obsidian (`md.obsidian.Obsidian`) and Zen Browser
  (`app.zen_browser.zen`) are installed. An offline install still
  reaches login; both installs retry later.

</details>

## Admin Reference Manual

The Admin Reference Manual is the admin reference for AvalonOS. The same
pages are copied to `~/AvalonOS-Docs` on an installed system, where the
copy opens as an Obsidian vault starting at Welcome. Browse the
[docs/avalonos-docs-vault/](docs/avalonos-docs-vault/) folder or start at
[Welcome.md](docs/avalonos-docs-vault/Welcome.md).

**Overview**

- [Welcome.md](docs/avalonos-docs-vault/Welcome.md) — Admin Reference Manual and its notes

**Install and first boot**

- [Install.md](docs/avalonos-docs-vault/Install.md) — install guide
- [First-boot.md](docs/avalonos-docs-vault/First-boot.md) — first-boot setup
- [Root-account.md](docs/avalonos-docs-vault/Root-account.md) — root password choices and scan results
- [Partitions.md](docs/avalonos-docs-vault/Partitions.md) — disk layout and mount options
- [Resizing-partitions.md](docs/avalonos-docs-vault/Resizing-partitions.md) — resizing or merging partitions
- [CIS-first-scan.md](docs/avalonos-docs-vault/CIS-first-scan.md) — first-login scan and report

**Updates**

- [Updates.md](docs/avalonos-docs-vault/Updates.md) — installing updates and the DNF repository
- [Automatic-Updates.md](docs/avalonos-docs-vault/Automatic-Updates.md) — automatic update settings

**Desktop**

- [Monitors.md](docs/avalonos-docs-vault/Monitors.md) — monitor menu and kanshi profiles
- [Night-light-and-time.md](docs/avalonos-docs-vault/Night-light-and-time.md) — night light and time settings
- [Screen-recording.md](docs/avalonos-docs-vault/Screen-recording.md) — recording a screen region
- [Auto-typer.md](docs/avalonos-docs-vault/Auto-typer.md) — typing copied text

**Network and hardware**

- [Network.md](docs/avalonos-docs-vault/Network.md) — Wi-Fi and IPsec connections
- [Email-Alerts.md](docs/avalonos-docs-vault/Email-Alerts.md) — alert address and relay settings
- [Bluetooth.md](docs/avalonos-docs-vault/Bluetooth.md) — Bluetooth policy and enabling it
- [GPU.md](docs/avalonos-docs-vault/GPU.md) — GPU selection, software rendering, and NVIDIA

**Security and hardening**

- [Hardening.md](docs/avalonos-docs-vault/Hardening.md) — AvalonOS hardening settings
- [Scan.md](docs/avalonos-docs-vault/Scan.md) — running a scan and reviewing its report
- [Waivers.md](docs/avalonos-docs-vault/Waivers.md) — waived and deselected rules
- [Boot-integrity-recovery.md](docs/avalonos-docs-vault/Boot-integrity-recovery.md) — boot integrity verification and recovery

## Help

- [GitHub Issues](https://github.com/AvalonWaveSoftware/AvalonOS/issues)
- [AvalonWave Software](https://avalonwavesoftware.com)

On an installed system, the Admin Reference Manual is also copied to
`~/AvalonOS-Docs`. It is an Obsidian vault; start at `Welcome`.

## Contributing

"I dunno know, make a pull request or something man, I don't even know why you're here"

[Open a pull request](https://github.com/AvalonWaveSoftware/AvalonOS/pulls)

## License

AvalonOS is licensed under the [Apache License 2.0](LICENSE).

## Further documentation

- [How-to-Install.md](How-to-Install.md) — USB install, first login, troubleshooting
- [docs/RELEASE-NOTES.md](docs/RELEASE-NOTES.md) — release notes
- [docs/avalonos-docs-vault/](docs/avalonos-docs-vault/) — the Admin Reference Manual, including
  [Root-account.md](docs/avalonos-docs-vault/Root-account.md) and
  [Resizing-partitions.md](docs/avalonos-docs-vault/Resizing-partitions.md)
- [Boot-integrity-recovery.md](docs/avalonos-docs-vault/Boot-integrity-recovery.md) — what the login-screen integrity check needs, and recovery
- [docs/iso.md](docs/iso.md) — installer ISO, signature checks, and rebuilds
- [docs/decisions/](docs/decisions/) — design decisions (including niri and the first-boot Flathub exception for Obsidian and Zen)
- [docs/hardware.md](docs/hardware.md) — reference laptop used in development, not a minimum-spec list

This repository is the source for the netinst installer ISO. Rebuild
steps are in `docs/iso.md`.
