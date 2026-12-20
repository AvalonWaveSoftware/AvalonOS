# AvalonOS 0.4.6

AvalonOS is a minimal desktop based on Fedora 44 with a Wayland desktop built around niri. The installer is a remaster of the Fedora 44 Everything netinst image and needs a network connection while it installs. AvalonOS 0.4.6 is a hotfix release that resolves the v0.4.5 first-boot lockout on NVIDIA systems, strengthens hardening verification, and hardens the release build's key-isolation check.

## What changed since 0.4.5

- **First-boot lockout on NVIDIA systems:** Fixes the `/var/cache/akmods/tmp` group verification mismatch that could cause the first-boot hardening check to fail. Verification accepts only owner `root`, mode `1770`, and group `root` or `akmods`. The first-boot timezone prompt now waits for hardening verification and cannot interrupt hardening recovery; the user-setup screen cannot interrupt it either.
- **Hardening verification:** The hardening check now includes `rpm -V avalonos-rs`, and changes to security-critical configuration files fail verification. Recovery shows a bounded, sanitized report. Once an administrator account exists, recovery requires administrator authentication before showing details or offering to accept a new baseline (default No); no unauthenticated shell is offered. Automatic-update settings, including symlinks, are checked more strictly, and disallowed links are refused.
- **Release build check:** The key-isolation check now safely inspects compressed ELF `.gnu_debugdata` sections while preserving strict fail-closed blocking of embedded disk images. This build-time check does not change installed-system behavior.

## Known limitations and untested areas

- Fresh installs and upgrades were verified in UEFI and BIOS virtual machines only. Confirmation on physical NVIDIA systems is pending a user install.
- The recovery path before any user account exists was not directly demonstrated.
- A repair path for a machine already locked out on 0.4.5 was not tested.

Carried over from v0.4.5 (not re-tested for 0.4.6):

- Manual command-line upgrades need `sudo dnf upgrade --refresh` to refresh repository metadata.
- Running `pkexec sc-autoupdate autoupdate-set` as root through `sudo` is refused by design.
- Independent RPM rebuilds across different environments are not reproducible in `avalonos-rs` payloads because `avalonos-monitor-menu` embeds a build path. Same-environment ISO builds are byte-identical.

## Verify the ISO

`AvalonOS-netinst-x86_64.iso` is 1,246,298,112 bytes. Its SHA-256 is:

```text
29782fa6b22f284610008850febf9a97db5df034cad429bcd926ee36c439e070
```

Verify the ISO checksum directly:

```sh
sha256sum AvalonOS-netinst-x86_64.iso
```

Verify the checksum with either checksum file:

```sh
sha256sum -c AvalonOS-netinst-x86_64.iso.sha256
sha256sum -c SHA256SUMS
```

Import `RPM-GPG-KEY-avalonos` and check that its fingerprint is `F0AA82E5FEB779364658A18D96508B1357FDAB48`, then verify the signatures:

```sh
gpg --import RPM-GPG-KEY-avalonos
gpg --fingerprint F0AA82E5FEB779364658A18D96508B1357FDAB48
gpg --verify SHA256SUMS.asc SHA256SUMS
gpg --verify AvalonOS-netinst-x86_64.iso.asc AvalonOS-netinst-x86_64.iso
```

The signed 21-RPM repository tarball is `avalonos-0.4.6-signed-repo.tar`. Its SHA-256 is:

```text
a54cfc6d5456cda73d04fb1ca7f1343d0a281a486ea8d82cea3e1bda50808f7e
```

All 21 AvalonOS packages are `0.4.6-1.fc44`, signed with the AvalonOS GPG key. Same-environment ISO builds are byte-identical. The source commit is `d99cf117d645673fe2e1e34b45f0ede107e351a8`.

## Upgrading from 0.4.5

Upgrading from 0.4.5 to 0.4.6 was verified in UEFI and BIOS virtual machines using a local copy of the signed 0.4.6 repository with `gpgcheck=1` and `repo_gpgcheck=1`, running:

```sh
dnf5 upgrade -y
```

Reboot after the upgrade completes.

Upgrades from versions other than 0.4.5 directly to 0.4.6 were not tested. Upgrading from the published GitHub release repository, upgrading through Software Center, and running `sudo dnf upgrade --refresh` (documented for earlier releases) were not separately tested for 0.4.6.

# AvalonOS 0.4.5

- **Automatic updates (opt-in, off by default)** (Master Chief, Dec 12, 2026):
  restores an automatic system patching option **only** as an explicit user
  opt-in, off by default on both fresh installs and upgrades from 0.4.0 (the
  old automatic security-patching service was removed in 0.3.2). Open
  **Software Center > More > Settings** to choose between **Off** (default),
  **Security updates only**, and **All updates**. Changing or resetting the
  setting requires administrator approval (system password through polkit).
  Settings also displays the last automatic run (time, result, and whether a
  restart is pending) and shows `?` without guessing if state is unknown or
  tampered.
- **No automatic reboots (Master Chief decision):** automatic updates never
  restart the system (`reboot=never` is enforced in shipped mode configs and
  the distribution DNF automatic drop-in). When a restart is needed, AvalonOS
  shows a pending-reboot notification instead.
- **Same trust path and rollback:** automatic runs use `dnf5-plugin-automatic`
  (`avalonos-autoupdate.timer` / `avalonos-autoupdate.service` via
  `/usr/libexec/avalonos/autoupdate-run`) with the same signed repositories,
  GPG checks, `dnf-config-scan` gate, config integrity checks, and
  `boot-baseline` verification as manual updates. To undo an automatic update,
  run `sudo dnf history undo <id>` in a terminal with admin rights (the boot
  baseline re-records through the normal update path; use `hardening-recovery`
  if the boot-integrity login gate shows). See `Automatic-Updates` and
  `Updates` in the Admin Reference Manual.
- **Manual CLI upgrades:** run `sudo dnf upgrade --refresh` so DNF refreshes
  repository metadata before upgrading (running `dnf upgrade` without
  `--refresh` can reuse stale cached metadata).
- **Helper authorization by design:** invoking
  `pkexec /usr/libexec/avalonos/sc-autoupdate autoupdate-set` as `root` via
  `sudo` is refused by design (`unauthorized`, logged with `from=unknown`)
  because the helper requires a `wheel` caller (`PKEXEC_UID`). Use
  **Software Center > More > Settings** or run `pkexec` as a `wheel` user.
- **Build reproducibility note:** same-environment ISO builds are
  byte-identical, while RPM rebuilds across different build environments are
  currently non-reproducible in `avalonos-rs` payloads (embedded build path in
  `avalonos-monitor-menu`). See `notes/RELEASE-NOTES-0.4.5.md`.

# AvalonOS 0.4.0

AvalonOS is a minimal desktop based on Fedora 44 with a Wayland desktop built around niri, hardened to a tailored CIS Level 2 Workstation profile. The installer is a remaster of the Fedora 44 Everything netinst image and needs a network connection while it installs. This release adds the Software Center and holds the greeter until a hardening and boot-integrity check passes.

## What changed since 0.3.2

- **Software Center (`avalonos-software-center`):** Replaces `avalonos-update-center`. The terminal UI has Browse, Search, Installed, Categories, Updates, and Sources tabs for RPM and Flatpak software. Five privileged helpers (`sc-apps`, `sc-core-source`, `sc-docs`, `sc-source`, `sc-update-all`) each require an administrator polkit check (`auth_admin`). The center shows a banner when a restart is needed and keeps an action history.
- **Boot and hardening integrity (`avalonos-integrity`):** Adds `hardening-verify`, `boot-baseline`, `hardening-recovery`, `avalonos-hardening-verify.service`, and `avalonos-integrity-migrate.service`. The greeter stays down until `hardening-verify` confirms a root-owned, mode `0600`, non-empty `/var/lib/avalonos/hardening.ok`, a clean `rpm -V`, `dnf-config-scan` exiting 0 or 1 (warning), and a successful `boot-baseline verify`. `hardening-recovery rebaseline` asks for an administrator. `boot-baseline init` refuses to run when a baseline or a baseline log is already present.
- **Login on install and on upgrade from 0.3.2:** The 0.4.0-e candidate stopped before the greeter on a fresh install (`QA-C2`) and on an upgrade from 0.3.2 (`QA-C1`). `dnf-config-scan` now accepts the `dnf5` header (`======== Main configuration: ========`) and unset options written as bare keys. A `/var/lib/avalonos` directory that 0.3.2 left at mode `0755` is repaired to `0700` when it is a real directory owned by root. The open does not follow a symlink. The installer writes the marker with `hardening-verify --write-marker`, and the gate accepts that non-empty file. The marker text starts with `avalonos-hardening v1`.
- **Upgrade migration:** On upgrade, a post-transaction stamp and `avalonos-integrity-migrate.service` run before `hardening-verify`. The migration accepts a repository-policy warning (scanner exit 1). When no baseline exists yet, a successful migration records the current boot files and then consumes the stamp. `hardening-recovery` can enroll an upgraded system that has no baseline yet. Replacing an existing baseline by planting a stamp takes root or offline write access to `/var/lib/avalonos`, and `rpm -V` still runs.
- **DNF configuration and repository policy (`avalonos-dnf-config`, `dnf-config-scan`):** Ships managed DNF performance defaults and enforces repository policy at runtime. `dnf-config-scan --diagnose` reports the failing step and a reason class. Configuration values stay out of that report. `fedora-cisco-openh264` is allowed only when the repo id, the Fedora-shipped metalink and gpgkey, `gpgcheck=1`, `sslverify=1`, an empty `baseurl`, and the pinned priority, cost, and `skip_if_unavailable` all match. A look-alike id, the real id with any of those fields changed, or a repository the policy does not list is rejected. `repo_gpgcheck=0` on the approved repo is a warning (scanner exit 1). A stock install reports a warning and still reaches the greeter. Exit 2 or higher fails the check. RPM Fusion policy data uses `skip_if_unavailable=1` when the option is unset, matching the effective `dnf5` default, and the scanner still requires an exact match. An unreachable RPM Fusion mirror can be skipped at runtime. The install-time package upgrade sets `skip_if_unavailable=0`.
- **Installer scan result:** Preflight and the check after the install-time upgrade accept scanner exit 0 and exit 1. Exit 2 or higher, exit 127, or a signal aborts the install script, so a warning still reaches the initramfs rebuild (`dracut`), `aide --init`, and `hardening-verify --write-marker`.
- **Packaging:** Drops the unused Python dependencies `python3-textual`, `rich`, `dasbus`, and `gobject-base`. The package transaction removes a leftover CIS banner from older installs. `email-alerts-helper` stays up when a reader closes the pipe (`SIGPIPE`).

## Known issues

- Software Center 'Update all' refuses on stock installs (scanner warning treated as an error). Update with `sudo dnf upgrade --refresh` until the fix ships.
- **P-H3 (owner-accepted, carried from 0.3.1):** a keyboard plugged in *while* the auto typer is typing is not covered by the modifier check. Don't plug in or switch keyboards during a Ctrl+1 run.
- **Wrong-mode hardening marker (QA-M1, same as P-M13a, Medium):** A 0.3.2 system that already has a `hardening.ok` with the wrong mode (for example `0644`, only possible by manual root action) is locked out after upgrading, and online recovery does not repair it. Stock 0.3.2 does not write that file. Workaround: before upgrading, remove or `chmod 0600` `/var/lib/avalonos/hardening.ok`, or use ISO rescue.
- **P-M13b (Medium):** The migration stamp's owner and mode are unchecked.
- **P-M13c (Medium):** Recovery can write the boot baseline before the repository scan finishes. A scan that then fails leaves a baseline and no marker, and the next boot refuses `boot-baseline init`. Run `hardening-recovery rebaseline`.
- **P-L57 (Low):** The upgrade stamp is written with a normal shell redirect, so a symlink can be followed and the state directory's owner and mode go unchecked. Writing it takes root access to that directory.
- **P-L58 (Low):** Writing the hardening marker skips a new check that the state directory is private, and it skips the boot-baseline lock. The caller prepares the directory first, and `hardening-verify` rejects a bad marker.
- **P-L59 (Low):** The private state directory check ignores group or world write permission on parent directories, and it does not keep that directory open for the writes that follow.
- **P-L60 (Low):** The RPM signing script skips an owner check on the passphrase file and the key directory, follows symlinks on those paths, and leaves the passphrase path unquoted in an rpm macro.
- **P-L61 (Low):** Test only, and not shipped on a release system. The install-upgrade test pulls a Fedora 44 container image by a moving tag, turns SELinux labels off for that run, and skips a comma check on the work-directory path.
- **P-L62 (Low):** Test only, runs as root, and not shipped on a release system. The Software Center polkit test leaves `PATH` and `LC_ALL` unchanged, follows a symlink when it checks a helper path, and deletes the test user without waiting for its processes to exit.
- **Test seed (Low):** The test-only `avalonos-testseed` package is broken. It tries to load the user-creation program as a Python module, but that program is a Rust binary, so the seeded user is never created and the normal first-boot screen appears. Release systems do not install this package.
- **`serde_json` advisories:** Ignores for `RUSTSEC-2026-0649`, `RUSTSEC-2026-0650`, and `RUSTSEC-2026-0659` stay in place until review by 2027-01-11, along with yanked `serde`, `serde_core`, and `serde_derive` 1.0.229. Unmaintained `zvariant`, `zbus_names`, and `lru` stay ignored as before.
- **P-L54 (Low, accepted):** A user in the `wheel` group can stop `dnf5daemon-server` and `flatpak-system-helper` without a password.
- **P-L51 (Low, accepted):** Software Center actions rotated into `history.1.jsonl` cannot be undone.
- **QA-L1 (Low):** `dnf-config-scan` repeats repository-section ids taken from the `dnf5` dump in its findings, in normal output and in `--diagnose`. Configuration values stay out of the report. The diagnose line itself is only a step and a reason.

## Upgrading

`sudo dnf upgrade --refresh` from the signed AvalonOS repository, then reboot. The tested path is 0.3.2 to 0.4.0.

On a normal 0.3.2 system the first boot into 0.4.0 sets a root-owned `/var/lib/avalonos` to mode `0700`, writes a non-empty root-owned mode `0600` marker beginning `avalonos-hardening v1`, and accepts a repository-policy warning (scanner exit 1). The greeter appears after `hardening-verify` and `boot-baseline verify` succeed.

If root has already put `/var/lib/avalonos/hardening.ok` in a mode other than `0600`, fix that file before the upgrade. See Known issues. Online `hardening-recovery` leaves a wrong-mode marker in place. The ISO-rescue recovery route is untested.

`avalonos-update-center` is replaced by `avalonos-software-center`. Later updates come from the Software Center or `sudo dnf upgrade` (see Known issues for 'Update all').

# AvalonOS 0.3.2 (draft, unreleased)

- **Update Center:** documented and regression-tested the existing limited, password-free helper shutdown rule (P-L54); behavior is unchanged.

- Install filesystems are ext4 again for `/boot` and every LV; the ESP stays vfat. Sizes, CIS mount options, and the 32 GiB floor are unchanged. The audit volume has no root reserve. Only new installs change; existing XFS installs keep XFS.
- **Email Alerts** (Master Chief, Dec 6, 2026): the network menu lets an administrator forward root mail to one address, configure a relay and login, and send a test. A relay is required for non-local addresses. TLS and certificate verification are required: Public CA (default), SHA-256 fingerprint pin, or custom CA file. Port 465 uses implicit TLS; ports 587 and 25 use STARTTLS. Verification failures leave mail queued and the test reports certificate failure; TLS and login failures and timeouts are also reported. Public-CA settings remain without a relay or after Clear. CIS apply retains the managed mode and warns about TLS policy overrides, which block Save and Test. The password remains in the root-only SASL file. See the Email-Alerts page in the Admin Reference Manual and `docs/decisions/0023-email-alerts.md`.
- **Zen replaces Firefox** (Master Chief, Dec 5, 2026). Zen (Flathub `app.zen_browser.zen`, labeled beta there) is installed on first boot when a network route is up, by `avalonos-flathub-zen.service` (same path as Obsidian, decision 0021: Flathub remote and GPG checked, retry every 120 s, never delays the login screen). Offline first boot means no browser until the network is up: there is no fallback browser, and no browser keybind. Zen uses its own defaults and theme. The `avalonos-firefox` package and its `/etc/firefox` policies are retired (a Firefox you already installed stays). Links and `.html` files open in Zen. Zen's Flatpak sees only `~/Downloads`, so a file elsewhere in your home folder may not open in it; copy it to Downloads. See `docs/decisions/0022-zen-browser-flathub.md`.
- **Updates:** AvalonOS has no automatic or background update service. The only automatic update is the single `dnf upgrade` and restart on first boot. After that, install updates from the Update Center (or `sudo dnf upgrade --refresh`); nothing restarts the machine on its own. Docs now say so (no behaviour change).
- **QA Lows from 0.3.1-b:** `nightlight-migrate` now skips users without a live login (no D-Bus errors or timeouts for lingering-only users, QA-L5) and uses absolute paths with a 60 s overall budget (P-L39); `verify-iso.sh` no longer pipes into `cpio` for the RPM seed scan or `updates.img` (QA-L1); the offline gates now skip (exit 77) instead of failing when the host lacks ptrace, `/dev/uinput` or a usable private mount (QA-L2, QA-L3, QA-L4, P-L37). Test infrastructure only; no shipped behaviour changes except `nightlight-migrate`.

# AvalonOS 0.3.1 (draft, unreleased)

Draft only: not a published release and not tagged. avalonos, avalonos-rs and
avalonos-autotyper packages are 0.3.1-1 (avalonos-rs only follows the suite
version: its programs are unchanged); avalonos-nvim-lsp 0.1.0-2,
avalonos-nvim-parsers 0.1.0-4 and avalonos-scap-l2 0.1.0-3 are unchanged.

- **Thinner top bar:** waybar sits flush against the top edge, 26 px tall
  (was 42), with 5 px side margins. No modules removed.
- **Streamlined launcher:** the rofi launcher is smaller (840x440), opens top
  center 5 px under the bar, with flatter rows, tighter corners and an 11pt
  font. System defaults now live in /etc/rofi.rasi (rofi always loads it);
  a user's ~/.config/rofi/config.rasi is migrated to a thin file only when it
  is byte-identical to a shipped default, so personal edits are never
  overwritten.
- **Launcher navigation fixed:** the selector moves between the categories
  and the programs. Left or Shift+Tab moves it to the categories; there
  Up/Down pick a category and Right, Tab or Enter move it back to that
  category's programs. Clicking a category or a program works in both.
- **Auto typer:** Ctrl+1 now waits until Ctrl, Shift, Alt and Super are
  physically released (up to 4 s; otherwise nothing is typed and a
  notification says why), and pressing a modifier mid-run stops typing, so
  typed text never fires application shortcuts. Steadier pacing, a virtual
  keyboard kept between runs, Caps Lock handling, browser punctuation and CRLF
  normalization, and a trailing newline never presses Enter.
- **Session guard (P-L34):** stale session ids are cleared before import,
  ids and the poll interval are validated, unexpected logind states end the
  session and every stop command is time-bounded.
- **Gates (QA-L1):** banner-cleanup-gate takes a real old-banner repo via
  run-gates --banner-from-repo (skipped otherwise) and installs
  avalonos-scap-l2 with the new packages.
- **Night light is a plain on/off toggle:** the moon button in the top bar
  turns it on or off at a fixed warm temperature (4000 K by default). It no
  longer follows sunset or sunrise and uses no location or time zone. On or
  off is remembered across logout and reboot. If you set `TEMP_LOW` in
  `~/.config/avalonos/nightlight.conf` that still sets the warm temperature;
  the old `SUNRISE`, `SUNSET`, `LATITUDE`, `LONGITUDE` and `TEMP_HIGH` lines
  are ignored. On upgrade from 0.3.0, a night light that is on is restarted
  once so it holds the fixed temperature right away.

# AvalonOS 0.3.0 (Phase A draft, unreleased)

Draft only: not a published release and not tagged. AvalonOS packages are
0.3.0-1; avalonos-scap-l2 stays 0.1.0-3.

- **First boot:** one window for the daily user, an optional root password
  (empty keeps root locked) and the required GRUB password. Root is never
  left with an empty password. Locked root fails CIS 5.4.2.4 in the scan;
  see `Root-account` in the Admin Reference Manual.
- **Update Center:** opened from the rofi launcher only (not waybar), with a
  13pt font. Closing it stops `dnf5daemon-server` and
  `flatpak-system-helper` unless an update transaction is running.
- **Waybar:** the hardware tab is removed (btop stays). Touchpad scrolling on
  brightness and volume now goes the right way (scroll up raises the level).
- **IPsec:** `ipsec.service` is no longer enabled at boot. The net-menu VPN
  still works on demand (NetworkManager-libreswan starts pluto). An upgrade
  from 0.2.0-4 disables the unit once if our preset had enabled it. QA should
  retest the IPsec VPN.
- **Snip:** the area screenshot moved from Super+Print to Super+Shift+P. Print
  (whole screen) is unchanged.
- **fastfetch** and **bash-completion** are installed by default. AvalonOS
  adds no login hook or MOTD for fastfetch.
- **Admin Reference Manual:** new `Root-account` and `Resizing-partitions` notes.
- **Audit:** the 64-bit time-change rule loads again (it named `stime`,
  which x86_64 rejects). The Fedora stock `audit.rules` that disables
  syscall auditing is moved aside by `cis-apply` when it is unmodified.

# AvalonOS 0.2.0

This file is the source for the v0.2.0 GitHub Release notes. It is not the
published v0.1.1, v0.1.0-7 or v0.1.0-8 notes, and it must not be used to edit
those releases or their tags. 0.2.0 is a new product version based on the
0.1.1-2 tree. The 0.1.1 and 0.1.0-9 sections below are history and are not
rewritten as if this work shipped in those versions. AvalonOS packages are 0.2.0-4; avalonos-scap-l2 is 0.1.0-3. nvim-lsp stays 0.1.0-2;
nvim-parsers is 0.1.0-4. The Python grammar is pinned to commit 293fdc02
(v0.25.0) with sha256-verified sources; the python.so build-id changed with
identical sources.

## What changed

- **Monitor menu:** the kanshi helper lines are gone. The window uses a thin
  2px accent border from the shipped `palette.env`, and niri's neon focus-ring
  is off for `AvalonOS-mon` so it does not stack on that border. The green
  panel paint fix is unchanged.
- **Waybar popups toggle:** left-click on volume opens or closes a single
  `pavucontrol-qt`. hw-stats, btop, net-menu and the monitor menu use the same
  `avalonos-toggle` helper (niri app-id lookup, a lock, close by window id or
  our own PID). Right-click mute is unchanged.
- **Scroll direction:** scrolling up on volume or brightness raises the value;
  scrolling down lowers it.
- **Install filesystems are XFS** for `/boot` and every LV; `/boot/efi` stays
  vfat. Sizes, CIS mount options, the 32 GiB floor, LVM without LUKS, `/tmp`
  on tmpfs, and zram are unchanged. `xfsprogs` is in the package set. XFS
  volumes cannot shrink.
- **Disk picker parses `lsblk -P`:** an empty TRAN (virtio-scsi) no longer
  skips a writable disk in erase-all or the interactive picker.
- **CIS Workstation L2:** `avalonos-cis` ships auditd, sysctl, PAM,
  AIDE, and Bluetooth mask aliases. First boot prompts for the root and GRUB
  passwords. `avalonos-scap-l2` 0.1.0-3 and `openscap-scanner` are on the
  ISO; the meta package does not Require `avalonos-scap-l2`.
- **Login banner dropped (Master Chief 2026-12-02):** avalonos-cis no longer installs /etc/issue, /etc/issue.net or /etc/motd banner text and the tuigreet greeter shows 'AvalonOS' again; the 16 banner rules are excluded in the avalonos-scap-l2 0.1.0-3 tailoring. A cleanup scriptlet restores Fedora issue and motd defaults when the files contain exactly the old AvalonOS banner (also accepting the Fedora default followed by that banner), and leaves admin-edited files alone. A normal `dnf upgrade` to 0.3.0-1 runs the cleanup scriptlet.
- **Update Center (P-L16, P-L17):** daemon progress and error text have
  control characters stripped; the beyond-selection notice is literal; a large
  transaction preview scrolls while Continue and Cancel stay on screen.
- **Kickstart (P-L18):** the `/dev/shm` fstab rewrite keeps mode 0644, fails
  closed on grep or printf errors, and replaces indented entries.
- **Infos P-I30 to P-I33:** the Update Center launcher refuses a missing
  `XDG_RUNTIME_DIR` and caps lock retries; akmods tmpdir setup uses
  `chown -h`; obsoletes match on (name, arch); nvim-parsers verifies its
  sha256 list in prep and pins the Python grammar by commit; the package
  is 0.1.0-4 because python.so's build-id changed with identical sources.

# AvalonOS 0.1.1

This file was the source for the v0.1.1 GitHub Release notes. It is not the
published v0.1.0-7 or v0.1.0-8 notes, and it must not be used to edit those
releases or their tags. 0.1.1 is a product version based on the released
0.1.0-9 tree (v0.1.0-9 / r8 WRITE-TREE 608cfda6); the 0.1.0-9 and 0.1.0-8
sections below are history and are not rewritten as if this work shipped in
those versions. nvim-lsp and nvim-parsers stay 0.1.0-2 (P-I17).

## What changed

- **Kanshi:** Fedora's `kanshi` package (1.9.0-1.fc44 in Fedora 44) is installed
  through the signed RPM / `packages.inc` flow. The user unit
  `avalonos-kanshi.service` is WantedBy `niri.service` and runs
  `/usr/libexec/avalonos/kanshi`, which copies a comment-only starter to
  `~/.config/kanshi/config` (0600) if that file is missing, waits for
  `WAYLAND_DISPLAY`, and execs `/usr/bin/kanshi -c` on the user file so
  `kanshictl reload` rereads it. Fedora's own `kanshi.service` is not enabled
  (that would start kanshi twice). The default niri config still has no
  `output { }` blocks, so niri uses preferred modes until a kanshi profile
  applies a layout through wlr-output-management. This 0.1.1 r2 rebase
  carries that work onto released 0.1.0-9 (r1 was based on 0.1.0-9 r4).
- **Monitor menu:** `/usr/share/AvalonOS/monitor-menu` is a GTK3 popup in the
  same style as net-menu (not rofi; GTK3 was chosen to match net-menu, which
  is already GTK3). It uses `niri msg output` (niri 26.04) for mode, scale,
  position, rotation, and on/off, and can save the current layout as a
  kanshi profile in `~/.config/kanshi/config` (0600, merge by profile name).
  Wired like net-menu on waybar (`custom/monitors`) plus Super+P, with a
  floating window-rule for app-id `AvalonOS-mon`.
- **Not shipped:** nwg-displays and any other output GUI. Research only.
- **Cleanup on the 0.1.0-9 baseline:** rpmlint spelling and
  explicit-lib-dependency filters; known-networks parser (P-L32); skip the
  gcc probe test when gcc is missing (P-I41); EAP classification (P-L33)
  and a kind re-check in `connect_libreswan` (P-I43); test gaps (P-I44);
  dead EAP code (P-I45); `avalonos.gpu=sw` sets `LIBGL_ALWAYS_SOFTWARE=1` in
  `gpu.env` so niri-spawned clients inherit software GL (QA L-1); iwd
  "stopped" is fail-closed without an `iwctl` call that would D-Bus-activate
  the service (QA L-2). P-I42 is closed by the P-L32 header check and
  per-name `show`.

## Using the monitor menu

Open it from the waybar display icon or Super+P. Changes through
`niri msg output` are transient (they are not written to `config.kdl`).
Use "Save as kanshi profile" to keep a layout across reconnects. Do not
add `output { }` blocks to niri's config for layouts kanshi should own:
niri issue #676 documents a race when both are in play.

## Known limitations

- Live multi-monitor and hotplug confirmation is still pending QA. Offline
  tests cover parsing, apply argv, save/merge, failure paths, and the kanshi
  wrapper/unit.
- A display-only adapter (QEMU `-vga std` / QXL, no render node) still cannot
  start niri; use a virtio GPU (2D or 3D). The 0.1.0-9 Alacritty/gpu-select
  behaviour is otherwise unchanged, except L-1 above.

# AvalonOS 0.1.0-9

This file is the source for the v0.1.0-9 GitHub Release notes. It is not the published v0.1.0-7 or v0.1.0-8 notes, and it must not be used to edit those releases or their tags.

AvalonOS 0.1.0-9 ships the post-0.1.0-8 fix batch listed below. The v0.1.0-8 tag, tree (`460b644`, `a6aec004`), and ISO are unchanged. nvim-lsp and nvim-parsers stay 0.1.0-2 (P-I17).

## What changed

- **AOS-SEC-09:** `bluetooth.service` is disabled by default. `bluez` and
  `blueman` stay installed. ADR 0006b is revised. Users who want Bluetooth
  can enable the unit after install.
- **P-L16 / R9-B1:** extra volume-descriptor sets at GPT-start-as-2048-LBA
  alias slots (including unused 64/80) are exempted when they match the
  corresponding offset view (64 vs 16, 80 vs 32). The PVD volume-space size
  field (bytes 80-87) may differ when the candidate size is still a valid
  PVD volume-space (at least 17 sectors and no larger than the reference);
  a zero or tiny volume-space, or a planted nonidentical validated set at
  those slots, is not exempted. Legitimate partition-offset copies may
  differ and remain exempted when they validate. S0-style split payloads
  in already-owned file extents remain outside the unowned-byte scan by
  design.
- **P-I21:** partition-offset views may differ and still validate.
- **P-I22:** the unowned-byte U7 live boot-replay may skip only when the
  xorriso version is successfully parsed and is older than 1.5.8. On
  1.5.8 or newer, or when the version is unparseable or unknown, a missing
  PVD at LBA 80 or a failed replay is FAIL, not skip.
- **P-I23:** `check-iso-unowned.sh` and `verify-iso.sh` wrap xorriso in
  `timeout` (60 seconds for report/find-style calls in the unowned-byte
  checker; 30 seconds for `verify-iso` report/extract of small trees; 10
  minutes for a whole-image extract). A hang or timeout is FAIL. A
  volume-space-size 0 alias at LBA 64 is covered by a regression that must
  not hang (30-second backstop).
- **P-L20 / P-I19 / QA-L2 / QA-L3 / P-I24:** the network menu matches
  saved Wi-Fi profiles by SSID, using `nmcli -t -f UUID,TYPE connection
  show` and `nmcli -g 802-11-wireless.ssid connection show uuid` per
  UUID — the list-mode setting field `802-11-wireless.ssid` is rejected
  by Fedora 44 nmcli 1.56.1 (QA-L2 / P-I20). It checks the `connection
  add` return code, always adds a fresh profile on the password path, and
  forgets iwd's stored PSK for that SSID (`iwctl known-networks <ssid>
  forget`) before activation so a wrong passwd-file cannot authenticate
  against `/var/lib/iwd` (QA-L3; this was already a limitation in
  0.1.0-8, not a regression introduced there). Menu-created profiles are
  recorded in a 0600 UUID registry under `$XDG_STATE_HOME/avalonos` (P-I24);
  a user profile whose name merely starts with `avalonos-` is not deleted.
  A profile created on a failed activation is deleted. PSK validation
  (reject CR/LF/NUL; 8–63 printable ASCII or 64 hex) and stale
  `avalonos-nm-*` cleanup under `$XDG_RUNTIME_DIR` at start-up are
  unchanged. Secrets never appear on argv; the 0600 tempfile form and
  `nmcli connection up … passwd-file` (Fedora 44) are unchanged.
  `wifi-sec.key-mgmt` stays `wpa-psk` (WPA3-only/SAE, enterprise, and WEP
  still fail from the menu). Tempfile cleanup still cannot survive SIGKILL;
  start-up cleanup is the mitigation.
- **IPsec VPN:** the top-bar network menu can configure, connect, and
  disconnect a Libreswan IPsec VPN using the signed Fedora packages
  `NetworkManager-libreswan` and `libreswan`. Authentication types are
  pre-shared key, certificate (NSS certificate nickname already present
  in the NSS database; the menu never takes a private key), and IKEv2
  EAP (username and password). PSK and EAP secrets use the same 0600
  passwd-file under `$XDG_RUNTIME_DIR` and `nmcli connection up …
  passwd-file`; secrets are never placed on argv or logged. Menu-created
  VPN profiles use the same UUID registry as Wi-Fi (P-I24).
- **First-boot Obsidian (ADR 0021):** the ISO ships the Fedora `flatpak`
  RPM and stays RPM-signed only. When a default route is up, first boot
  adds the Flathub remote and installs `md.obsidian.Obsidian` system-wide.
  The unit is not ordered before greetd, so an offline first boot still
  reaches login; the service retries until the install succeeds. An
  offline install gets Obsidian later.
- **P-L18:** the shipped installer guard no longer honours
  `AVALONOS_INSTGUARD_ROOT`. A missing or unreadable `/proc/cmdline`
  fails closed.
- **Alacritty on VMs (r5):** Super+Return, `avalonos-btop`, net-menu
  nmtui, and the launcher's Terminal=true wrapper start Alacritty
  through `avalonos-alacritty`. When `gpu-select` wrote the exact
  `MESA_LOADER_DRIVER_OVERRIDE=kms_swrast` line in `/run/avalonos/gpu.env`,
  the wrapper sets `LIBGL_ALWAYS_SOFTWARE=1` for that Alacritty process and what it launches, and
  never passes the Mesa loader override to the client (r4 QA B-1:
  `kms_swrast` SIGSEGVs Wayland clients on virtio-gpu 2D). The override
  remains on niri only (niri.service EnvironmentFile; niri config
  unsets it for spawned processes). Hardware GL and virtio-gpu 3D
  (virgl) get neither the override nor `LIBGL_ALWAYS_SOFTWARE`. Journal
  logging (identifier `avalonos-alacritty`) is best-effort: if
  systemd-cat or journald is down, Alacritty still starts. The rofi
  fallback prefers `/usr/bin/avalonos-alacritty`, then raw alacritty or
  xterm. Live confirmation of virtio-gpu 2D / `avalonos.gpu=sw` is
  pending QA re-test. Display-only adapters (QEMU `-vga std` / QXL, no
  render node) still cannot start niri; use a virtio GPU (2D or 3D).
- **IPsec on a fresh install (r5 / r6 / H-1 / P-L29):** `ipsec.service`
  (Fedora libreswan / pluto) is enabled on a fresh install via
  `80-avalonos.preset` and kickstart `%post`. The network RPM `%post`
  uses `%systemd_post ipsec.service` (preset on first install only),
  not `systemctl enable`. The r5 tmpfiles.d wants link is gone so an
  admin `systemctl disable` survives reboot. NetworkManager-libreswan
  does not start pluto itself. Menu-created road-warrior profiles set
  `leftsubnet=0.0.0.0/0` with `leftmodecfgclient=yes` and
  `narrowing=yes` so TSi can cover a pool VIP (r5 QA R5-M3); certificate
  profiles also set `rightca=%same` so a CERTREQ is sent (R5-V3a).
  Live confirmation that the Child SA comes up with TSi equal to the
  assigned VIP, and that CERTREQ works against a default strongSwan
  responder, is pending QA re-test.
- **P-I18 / P-L22:** `.gitleaks.toml` allowlist sets `regexTarget =
  "line"` so the treesitter `revision = '<40 hex>'` regex matches the
  line, not the secret value. The public Fedora fingerprint is allowed
  only as the exact fully anchored line forms present in the tree
  (`FEDORA_KEY_FPR=…` in `upstream.env`, the quoted KEYS entry in
  `build-updates-img.sh`, and the PINNED-FINGERPRINTS line). A planted
  token on the same line is not hidden.
- **P-L9:** accepted; no change (pinned LSP binaries, unpinned Mason
  installs).
- **P-I17:** no change. 0.1.0-8 already shipped the signed nvim 0.1.0-2
  RPMs, byte-identical to v0.1.0-7; no residual requiring a rebuild.

## Known limitations

- **Alacritty on VMs:** Live re-test of virtio-gpu 2D and `avalonos.gpu=sw` is pending QA (r6 uses `LIBGL_ALWAYS_SOFTWARE=1` for that Alacritty process and what it launches; the `kms_swrast` override is for niri, not Wayland or X11 clients). niri starts xwayland-satellite through `avalonos-xwayland-satellite` with the same client GPU policy. A leftover `/run/systemd/journal/stdout` socket after journald stops is probed (connect, not existence) before systemd-cat is used. A virtio GPU (2D or 3D) is required for the desktop; display-only adapters (QEMU `-vga std` / QXL, no render node) still cannot start niri.
- **IPsec narrowing (P-I38):** `narrowing=yes` lets the gateway shrink traffic selectors. It is not a full-tunnel or kill-switch guarantee.
- **IPsec pluto (P-I36):** `ipsec.service` starts pluto as root when enabled. Inbound UDP 500/4500 stays firewalled closed. An on-demand start was not implemented (it would risk leaving pluto down on a fresh install).
- **Display adapters:** Basic adapters (for example QEMU `-vga std`) can show a no-render-device login message instead of a desktop.
- **NVIDIA / Secure Boot:** The NVIDIA akmod driver is unsigned and will not load with Secure Boot enabled. Turn Secure Boot off before installation if that driver is needed; otherwise the system stays on nouveau.
- **P-L16 residual (S0):** split payloads in already-owned file extents stay out of the unowned-byte scan by design. Unused 64/80 alias slots no longer accept a planted nonidentical validated set; the volume-space size field may differ from the principal copy (R9-B1).
- **P-L9 residual:** Language-server binaries are pinned upstream builds, not rebuilt from source; user Mason installs are unpinned (accepted).
- **P-I19 residual:** `wifi-sec.key-mgmt` stays `wpa-psk` (WPA3-only/SAE, enterprise, and WEP fail from the menu). Tempfile cleanup cannot survive SIGKILL; start-up cleanup of stale `avalonos-nm-*` files is the mitigation. Wi-Fi WPA3-only/SAE is still not offered from the menu.
- **IKEv2 EAP stack:** the menu offers IKEv2 EAP (username and password) through NetworkManager-libreswan's documented `leftusername` / `leftxauthusername` and `xauthpassword` keys with `ikev2=insist`. Libreswan itself currently implements EAP-TLS, not EAP-MSCHAPv2; a gateway that requires EAP-MSCHAPv2 (or another password EAP method) may not complete. This is a limitation of the signed Fedora stack, not a missing menu field. Certificate profiles need the nickname of a certificate already installed in the NSS database.
- **Obsidian when offline:** if first boot has no network, Obsidian is not installed until a default route appears and the first-boot unit retries successfully.
- **Open Info (unchanged):** P-I1 (sigcheck on an empty rpmdb), P-I2 (`key_trusted` substring match), P-I4 (zizmor cache / persist-credentials), P-I5 (Anaconda 44 repo dirs), P-I6 (stale `overlay.manifest`), P-I7 (SIGKILL mid-create can leave an account), P-I8 (needs rpm ≥ 6), P-I9 (Architect scratch fixture, not in the tree), P-I11 (test vs release nvim-parsers builds differ), P-I14 (scratch make-user harness, not in the tree).
- **Auto typer (P-M5, P-M6):** A root system service owns uinput. It types only for the user whose own logind display session is active, unlocked, class `user`, type wayland or x11, on seat0; it checks again before every key and stops on lock, logout, session change or when the requesting process exits. It refuses root, the greeter, text consoles (getty), ssh sessions, other users' sessions and other seats. The check was reworked in this round (the first version could never authorize anyone in production). The service unit is further sandboxed (empty capability set, system-call allow list, no network or IPC namespace sharing). Test hooks are compiled out of the shipped binary.
- **Auto typer limits (P-L28):** each request has 2 seconds to arrive, oversize requests are refused at once, at most 8 connections are served at a time and only one typing run at a time.
- **Auto typer on SELinux (H-2):** the typist service starts on enforcing installs again. It no longer bind-mounts the D-Bus socket (SELinux refused that mount); the bus is reached through the existing read-only view of `/run`. No SELinux policy is added and the sandbox is otherwise unchanged.
- **Auto typer and VT switches (M-3):** before every key press the typist also checks the kernel's active virtual terminal, so switching to another VT stops typing before logind reports the change. At most one character can still land at the exact instant of a switch or lock.
- **Auto typer fairness (P-L32):** at most 2 connections per user, with 2 of the 8 slots kept for the user at the seat, so another local user cannot crowd out Ctrl+1.
- **Auto typer trust boundary (P-L33):** any process running as you can ask the typist to type into your own active, unlocked desktop; see `Auto-typer` in the Admin Reference Manual for what is and is not protected.
- **Logout cleanup (L-10):** ending a desktop session (including `loginctl terminate-session`) now stops niri, the auto typer and its clipboard watcher.
- **CIS first scan (L-8):** runs only after your first desktop login, not at boot from the login screen.
- **Screen-lock lockout (P-M7):** `/run/faillock` is `0711 root:root`, so failed screen-lock (swaylock) attempts and existing lockouts apply to every account, including users who are not in `wheel`. Other users can still not list or write the directory, but can read the size of a tally file if they know its name (CWE-203, minor).
- **Known limitation (P-L30):** a user can reset their own failed-login tally by truncating their own tally file (it is owned by that user so the unprivileged screen locker can update it). Malware already running as that user can therefore try unlimited screen-lock/sudo password guesses, limited only by pam_unix's failure delay and the 14-character minimum. Splitting the tally directories would break lockout carry-over and was not done.
- **Supply-chain gate (P-L31):** the offline `cargo-deny` gate now checks all unmaintained and unsound advisories, pins cargo-deny 0.21.0 and requires the advisory snapshot to cover every crate name; the `lru` ignore has a review date (2027-03-04).
- **Not detectable by the ISO key scan (by design):** encrypted, XOR-ed or custom-encoded data, raw deflate streams without a header, and base32 or ascii85 encodings. The installed system still trusts only the keys the kickstart `%post` pins.

## Build notes

Release ISOs and repos pin only the production key `F0AA82E5FEB779364658A18D96508B1357FDAB48`. QA `-TEST` ISOs and repos pin only the TEST key `F2BC6934FB6501B6114177A7E221DD18AE8EAAE9` and must not be published.

# AvalonOS 0.1.0-8

This file is the source for the v0.1.0-8 GitHub Release notes. It is not the published v0.1.0-7 notes, and it must not be used to edit that release or its tag.

AvalonOS 0.1.0-8 is a post-release Low batch on the released 0.1.0-7 tree. It ships the checker, documentation, and runtime fixes listed below. The v0.1.0-7 tag, tree, and ISO are unchanged.

## What changed

### ISO checkers and verification

- Unowned-byte volume-descriptor exemptions are accepted only at locations derived from xorriso `-report_system_area` (principal LBA 16, partition-offset copies, and the GPT-start views xorriso actually uses, including 64/80). A same-volume set elsewhere, including an appended embedded ISO, is not exempted (P-L16). A split-payload (S1) regression must fail.
- The unowned-byte test requires a PVD at LBA 80 or reports SKIP, counted in the summary (P-L17).
- Mid-file zlib carving in `--gaps` walks the whole gap, not only the first 64 MiB (P-I16).
- `verify-iso.sh` prints `validated volume-descriptor sectors:` and `check-iso-unowned: ok` on success so build/CI logs show them (QA-L1).
- `--quick` may catch a gzip'd key in ESP free space; only the default path and `--full` ESP compare cover ESP free space in general (P-I15).
- A real squashfs (gzip compression) holding an armored key is reported as `[zlib] foreign public-key material`, not `squashfs data`; it still fails (QA-L2).

### Installer and installed-system runtime

- The installer guard parses boot options with shlex (quoted tokens, bare `addrepo=`, `method=`), also reads Anaconda cmdline files, and refuses `repo`, `addrepo`, `noverifyssl`, and `method`. It fails closed if `python3` is missing (P-L10).
- A missing `packages.inc` entry aborts the install instead of warning (P-L3).
- First-boot user creation requires a password of at least 8 characters and refuses a password equal to the username (P-L5).
- The network menu passes the Wi-Fi PSK to `nmcli connection up` via a `passwd-file` under `XDG_RUNTIME_DIR`, not on the command line (AOS-SEC-10). Fedora 44 `nmcli` does not accept `passwd-file` on `device wifi connect` (R8-B1). The 0600 tempfile is removed even if writing it fails (P-L19).
- `net-menu`, `hw-stats`, and `avalonos-btop` exit if `XDG_RUNTIME_DIR` is unset; they no longer fall back to `/tmp` for pidfiles (AOS-SEC-11).
- The session login-shell re-exec no longer interpolates arguments unsafely (AOS-SEC-12).

### Documentation and packaging hygiene

- LSP binaries remain sha256-pinned upstream builds; this tree does not rebuild them from source. Later Mason installs are outside the pinned set (P-L9).
- Vendored Neovim plugins record upstream URLs, full commits, and a vendored-tree sha256 (AOS-SEC-16). The snapshot may still differ from the upstream commit because `.git` was stripped.
- `bluetooth.service` stays enabled, as accepted in ADR 0006b (AOS-SEC-09).
- `.gitleaks.toml` allowlists only anchored `revision = '<40 hex>'` lines in treesitter parser data, not the whole file (AOS-SEC-13).

## Known limitations

- **Alacritty in a virtual machine** (Master Chief, 2026-11-21 2:39pm CT): Alacritty does not launch in a virtual machine. This is a documented known limitation; it has not been investigated or changed in code.
- **Display adapters:** Basic adapters (for example QEMU `-vga std`) can show a no-render-device login message instead of a desktop.
- **NVIDIA / Secure Boot:** The NVIDIA akmod driver is unsigned and will not load with Secure Boot enabled. Turn Secure Boot off before installation if that driver is needed; otherwise the system stays on nouveau.
- **P-L16 residual:** An unused layout-derived volume-descriptor slot could still host a planted validated set. Split payloads in already-owned file extents stay out of the unowned-byte scan (S0-style residual).
- **P-L9 residual:** Language-server binaries are pinned upstream builds, not rebuilt from source; user Mason installs are unpinned.
- **AOS-SEC-09:** `bluetooth.service` is enabled on every install, by design of ADR 0006b.
- **Open Info (unchanged in 0.1.0-8):** P-I1 (sigcheck on an empty rpmdb), P-I2 (`key_trusted` substring match), P-I4 (zizmor cache / persist-credentials), P-I5 (Anaconda 44 repo dirs), P-I6 (stale `overlay.manifest`), P-I7 (SIGKILL mid-create can leave an account), P-I8 (needs rpm ≥ 6), P-I9 (Architect scratch fixture, not in the tree), P-I11 (test vs release nvim-parsers builds differ), P-I14 (scratch make-user harness, not in the tree).
- **P-M5:** A root system service owns uinput and restricts typing to the active, unlocked seat0 session. **P-M6:** unchanged.
- **Not detectable by the ISO key scan (by design):** encrypted, XOR-ed or custom-encoded data, raw deflate streams without a header, and base32 or ascii85 encodings. The installed system still trusts only the keys the kickstart `%post` pins.

## Build notes

Release ISOs and repos pin only the production key `F0AA82E5FEB779364658A18D96508B1357FDAB48`. QA `-TEST` ISOs and repos pin only the TEST key `F2BC6934FB6501B6114177A7E221DD18AE8EAAE9` and must not be published.
