# Install

This note is the AvalonOS install guide shipped with the system.


> Rewritten in October 2026 from `docs/iso.md`; the original page was not
> on the ISO.

> [!IMPORTANT]
> **You need an internet connection to install AvalonOS.** The ISO is a net install: it downloads packages from Fedora and RPM Fusion mirrors while it installs. Plug in wired Ethernet before you start, since it's the most reliable option.

## Requirements

- Connect to the internet first, wired Ethernet if you can. The installer can't finish without it.
  The ISO is a net install and downloads packages from Fedora and RPM
  Fusion mirrors.
- A USB stick written raw from a verified ISO (BIOS or UEFI).
- On a machine with an NVIDIA GPU: Secure Boot off (see step 3).
- A disk you are willing to erase. The default menu entry asks which
  disk to install to and **erases that whole disk** after you type its
  name. Back up first.

## 1. Get the ISO

Current release: [v0.4.6](https://github.com/AvalonWaveSoftware/AvalonOS/releases/tag/v0.4.6).
Download [AvalonOS-netinst-x86_64.iso](https://github.com/AvalonWaveSoftware/AvalonOS/releases/download/v0.4.6/AvalonOS-netinst-x86_64.iso)
(`1,246,298,112` bytes) and
[AvalonOS-netinst-x86_64.iso.sha256](https://github.com/AvalonWaveSoftware/AvalonOS/releases/download/v0.4.6/AvalonOS-netinst-x86_64.iso.sha256)
from the GitHub Release. Expected ISO SHA-256:

```text
29782fa6b22f284610008850febf9a97db5df034cad429bcd926ee36c439e070
```

Verify the download:

```bash
sha256sum -c AvalonOS-netinst-x86_64.iso.sha256
```

## 2. Write a USB stick

The image is hybrid (BIOS + UEFI). Write it raw; do not copy files:

```bash
sudo dd if=AvalonOS-netinst-x86_64.iso of=/dev/sdX bs=4M conv=fsync status=progress
```

(Fedora Media Writer or `dd` on Windows/macOS equivalents also work.)
Do not relabel the stick: the installer finds its files by the volume label
`Fedora-E-dvd-x86_64-44`.

## 3. NVIDIA machines: turn off Secure Boot first

**Why.** AvalonOS installs the NVIDIA driver from RPM Fusion as
`akmod-nvidia`: the kernel module is compiled on your machine and is not
signed with a key your firmware trusts. With Secure Boot on, the kernel
refuses to load an unsigned module, so the NVIDIA driver cannot work.
AvalonOS does not enroll its own Machine Owner Key (MOK).

**How.** Exact menus differ by vendor; in general:

1. Enter the firmware setup: power on and press the setup key (often `F2`,
   `Del`, `F10`, `F12` or `Esc`; Lenovo laptops may have a Novo button). From
   a running Linux system, `sudo systemctl reboot --firmware-setup` does it.
2. Find **Secure Boot**, usually under *Security*, *Boot* or
   *Authentication*. Some firmware asks you to set a supervisor/admin
   password before the option can be changed.
3. Set Secure Boot to **Disabled** (on some machines: set *OS type* to
   *Other OS*, or clear the Secure Boot keys / switch to *Setup Mode*). Leave
   UEFI mode on; do not switch to Legacy/CSM unless you also want a BIOS
   install.
4. Save and exit (often `F10`).

Check from Linux afterwards: `mokutil --sb-state` should print
`SecureBoot disabled` (or `od -An -tu1 -j4 -N1
/sys/firmware/efi/efivars/SecureBoot-*` prints `0`).

**If you leave it on.** The install still finishes, but unless the driver is
signed by a key your firmware trusts (never the case on a fresh install), the
NVIDIA step counts as failed and fails closed: AvalonOS removes the NVIDIA packages,
does not blacklist nouveau, and the machine runs on the open-source
**nouveau** driver (if nouveau cannot drive the card either, see
Troubleshooting: "no render device"). The reason
is logged in `/var/log/avalonos-hw.log` ("Secure Boot is on"). The same
happens if AvalonOS cannot read the Secure Boot state on a UEFI machine
("Secure Boot state unreadable"): it then assumes Secure Boot is on. To switch
later, turn Secure Boot off, boot AvalonOS and run:

```bash
sudo /usr/libexec/avalonos/hw-setup && sudo dracut -f --regenerate-all && sudo reboot
```

Machines without an NVIDIA GPU can keep Secure Boot on.

Plug in wired Ethernet before you start; you need an internet connection to install AvalonOS.

## 4. Boot

- UEFI: pick the USB entry in the firmware boot menu. UEFI-only machines
  boot the ESP inside the image; it carries the same menu.
- BIOS/legacy: pick the USB disk.

The GRUB menu waits; nothing starts on its own. Pick **Install AvalonOS
(Fedora 44) - choose disk**, then follow the disk prompt on the text screen:
type the disk name (and `ERASE` if it holds data or is a USB disk). Use
*Troubleshooting → basic graphics mode* if the screen stays blank. Do not
pick **AUTOMATIC INSTALL - ERASES ALL DISKS**: it is for VMs and testing and
wipes every disk without asking.

The installer then runs on its own and reboots when done. Remove the USB stick.

## 5. First login

On the first boot, hardening verification runs first. The first-boot time zone
prompt waits until hardening verification passes, and hardening recovery cannot
be interrupted by the time zone or user-setup screens. Once verification passes
and you confirm the time zone, a text screen on tty1 asks for a **username and
password** for the daily account, then a root password and a GRUB password (no
default account exists; admin via `sudo` still works). See
[First-boot](First-boot.md) for what happens if a prompt is skipped or fails,
and [Boot-integrity-recovery](Boot-integrity-recovery.md) if hardening
verification fails. During installation AvalonOS attempts to install current
updates before its single reboot. If the update is deferred, a notice appears
at login; retry with `sudo dnf upgrade --refresh` (the 0.4.0 Software Center
'Update all' issue was fixed in 0.4.5; see [Updates](Updates.md)). The Software
Center's launcher entry is still named "Update Center". See
[Updates](Updates.md).

The installer image includes the Fedora `flatpak` package only. When a
network route is up, first boot adds Flathub and installs Obsidian
(`md.obsidian.Obsidian`) and the default browser, Zen
(`app.zen_browser.zen`). Login works offline; both installs retry later.
There is no browser until the network is up and Zen installs. Links wait
for Zen. The ISO does not contain Flathub content.

First-boot user creation also copies the Admin Reference Manual
from `/usr/share/avalonos/docs` to `~/AvalonOS-Docs` (it will not
overwrite that folder if it already exists). Open that folder in
Obsidian to read the install guide, network, monitor, updates, GPU,
and hardening notes.

Machines with an NVIDIA GPU build `akmod-nvidia` during install (Secure Boot
off; see step 3); the first boot may take a little longer. AvalonOS 0.4.6 fixes
the 0.4.5 first-boot lockout caused by a `/var/cache/akmods/tmp` group
verification mismatch (`1770 root:akmods` or `root:root`). Fresh installs and
upgrades for 0.4.6 were verified in UEFI and BIOS virtual machines only;
confirmation on physical NVIDIA hardware is pending a user install.


## Upgrading from 0.4.5 to 0.4.6

The current tested upgrade path is 0.4.5 to 0.4.6, verified in UEFI and BIOS virtual machines using a local copy of the signed 0.4.6 repository with `gpgcheck=1` and `repo_gpgcheck=1` (`dnf5 upgrade -y`, then reboot). For manual command-line upgrades from the published repository, run `sudo dnf upgrade --refresh`, then reboot (carried over from 0.4.5 so DNF refreshes repository metadata). Upgrading from the published GitHub release repository, upgrading through the Software Center, and `sudo dnf upgrade --refresh` were not separately tested for 0.4.6. Automatic updates remain **Off** by default on upgrade. Direct upgrades from versions other than 0.4.5 directly to 0.4.6 were not tested. A repair path for a machine already locked out on 0.4.5 was not tested. The greeter appears after `hardening-verify` and `boot-baseline verify` succeed. See [Updates](Updates.md), [Automatic-Updates](Automatic-Updates.md), and [Boot-integrity-recovery](Boot-integrity-recovery.md).

### Earlier upgrades: 0.4.0 to 0.4.5 and 0.3.2 to 0.4.0

For historical reference, earlier tested upgrade paths were 0.4.0 to 0.4.5 (tested on UEFI and BIOS) and 0.3.2 to 0.4.0. Direct upgrades from versions other than 0.4.5 (such as 0.4.0 or 0.3.2) directly to 0.4.6 were not tested. On 0.3.2, if root had put `/var/lib/avalonos/hardening.ok` in a mode other than `0600`, remove it or change its mode to `0600` before upgrading to 0.4.0. A wrong-mode marker can lock you out, and online recovery does not repair it on that path. ISO rescue is another workaround, but the pre-user-account / ISO-rescue recovery route was not directly demonstrated and remains untested.

## Monitors

AvalonOS 0.1.1 starts kanshi with the niri session so monitor layouts can
apply automatically when a display is connected or disconnected. The first
start copies a comment-only starter to `~/.config/kanshi/config` if that
file is missing (mode 0600). There are no `output { }` blocks in the system
niri config, so the first boot leaves niri's preferred modes alone until you
save a profile.

Open the monitor menu from the waybar display icon or Super+P. It can change
mode, scale, position, rotation, and on/off through `niri msg output`, and
can save the current layout as a kanshi profile in `~/.config/kanshi/config`.
Changes are temporary until saved. Do not also enable Fedora's
`kanshi.service` (AvalonOS already starts kanshi), and do not add niri
`output { }` blocks for layouts kanshi should own.

## Troubleshooting

- The install cannot download packages, or Anaconda stops because there
  is no network: you need an internet connection to install AvalonOS.
  The ISO is a net install and downloads packages from Fedora and RPM
  Fusion mirrors. Plug in wired Ethernet before you start, since it's
  the most reliable option.
- Install logs: `/root/avalonos-post.log`, `/root/avalonos-nochroot.log`,
  `/root/avalonos-hw-post.log`, `/var/log/avalonos-hw.log`.
- NVIDIA GPU but nouveau in use (`lspci -k | grep -A3 -i nvidia`): see
  `/var/log/avalonos-hw.log`; "Secure Boot is on" or "Secure Boot state
  unreadable" means step 3.
- The installer stops right away with "AvalonOS installer: … Refusing to
  install" (or the install aborts with "Signature verification failed"): the
  ISO or a package from the mirror did not pass the signature checks. Write
  the ISO again from a verified download (`sha256sum -c`); do not add
  `inst.repo=`, `inst.addrepo=` or `noverifyssl` to the boot line.
- "RPM repo (avalonos/repo) not found on installation media": the stick was relabeled
  or the ISO was copied as a file instead of written raw.
- After login: "this display adapter has no render device; the desktop
  (niri) cannot draw on it". The only display is a plain framebuffer adapter
  (QEMU `-vga std`/cirrus, Hyper-V video, server BMC VGA) with no GPU behind
  it. In QEMU/libvirt use a virtio GPU (`-vga virtio`, or `virtio-vga-gl` with
  `gl=on` for 3D). On a machine that also has a real GPU, plug the monitor
  into that GPU. The text console (Ctrl+Alt+F2) still works.
- Alacritty is started through `avalonos-alacritty`. When `gpu-select`
  chose software GL (the exact line `MESA_LOADER_DRIVER_OVERRIDE=kms_swrast`
  is in `/run/avalonos/gpu.env`), the wrapper sets `LIBGL_ALWAYS_SOFTWARE=1`
  for that Alacritty process and what it launches. It never passes
  `MESA_LOADER_DRIVER_OVERRIDE` to the client and unsets an inherited
  value: that override is for niri only (niri.service EnvironmentFile,
  plus a niri `environment { MESA_LOADER_DRIVER_OVERRIDE null }` block
  so niri-spawned clients do not inherit it). Hardware GL and virtio-gpu
  3D (virgl) get neither the override nor `LIBGL_ALWAYS_SOFTWARE`.
  Journal logging (identifier `avalonos-alacritty`) is best-effort: if
  systemd-cat or journald is unavailable (including a leftover journal socket after journald stops), Alacritty still starts. niri starts xwayland-satellite through `avalonos-xwayland-satellite`, which uses the same client GPU policy. The
  launcher fallback prefers `/usr/bin/avalonos-alacritty` and may fall
  back to raw alacritty or xterm. Display-only adapters (QEMU `-vga std`
  or QXL, no render node) still cannot start the niri desktop; use a
  virtio GPU (2D or 3D), as in the previous item. Live confirmation of
  the virtio-gpu 2D / `avalonos.gpu=sw` path is pending QA re-test.


New ext4 filesystems use `noatime,commit=30`, alongside the CIS mount options. After a crash or power loss, up to about 30 seconds of recent writes, including audit and log records, may be lost. Applications can use `fsync` for durability. Administrators who need stronger audit durability can set `flush = sync` or `flush = data` in `/etc/audit/auditd.conf`.

After manually running `dracut`, `grub2-mkconfig`, `grubby`, or `akmods-run`,
run the following before rebooting:

```sh
sudo /usr/libexec/avalonos/hardening-recovery rebaseline
```

The command requires effective root privileges, verifies the RPM packages and
requires an existing baseline. Review the displayed differences and type
`REBASELINE` only if you trust the current files. This command-line path does
not invoke PAM; sudo may require authentication. Rebaselining re-trusts current
boot files; it does not restore a known-good image. On tty1, the interactive
recovery unit shows a bounded, sanitized report of what failed and offers no
unauthenticated shell (`tty2` stays blank); once an administrator account
exists, it requires a `root` or `wheel` account and password through PAM
**before** showing changed-file details or offering to accept the current boot
files as the new baseline (default answer **No**). For offline rescue, see
[Boot-integrity-recovery](Boot-integrity-recovery.md); the pre-user-account
recovery path and ISO-rescue chroot route were not directly demonstrated and
remain untested end to end.
