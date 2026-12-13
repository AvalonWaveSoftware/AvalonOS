# AvalonOS 0.4.5 Release Notes (draft)

## What changed

- **Automatic updates (opt-in, off by default):** restores an automatic system
  patching option only as an explicit user opt-in, off by default on both fresh
  installs and upgrades from 0.4.0. Open **Software Center > More > Settings**
  to choose **Off** (default), **Security updates only**, or **All updates**,
  then press `a` to apply. AvalonOS never restarts automatically (`reboot=never`
  is enforced in shipped configs and drop-ins); a pending-reboot notice is shown
  when a restart is needed.
- **Software Center `dnf5` state-file umask & upgrade repair (QA-045-M2):**
  privileged Software Center helpers (`sc-helper`) keep `umask 077` for their
  own lock, history, and temporary files while temporarily applying `umask 022`
  only when spawning `/usr/bin/dnf5` (via safe `nix::sys::stat::umask`
  save/restore under a subprocess mutex). `avalonos-software-center` `%post`
  repairs `/usr/lib/sysimage/libdnf5` (`root:root`, `0755` directory, `0644`
  top-level regular files via `find -P -maxdepth 1 -type f`, no symlink
  following, no recursion). System CIS `umask 027` hardening is unchanged.
- **Software Center Settings authorization flow (QA-045-L2):** opening
  **More > Settings** now uses one `pkexec` call to load both documentation and
  automatic-update status, and toggling settings stages edits locally until
  applied in one `pkexec` call (`a` Apply, or `r` Restore defaults). All polkit
  actions remain `auth_admin` (`implicit active: auth_admin`); T4 authorization
  enforcement is unchanged.
- **Software Center post-`pkexec` full redraw (QA-045-L3):** returning from a
  `pkexec` authentication prompt clears the terminal buffer and forces a full
  TUI repaint so no blank screen or stray glyphs remain.
- **Manual CLI upgrades (QA-045-L1):** use `sudo dnf upgrade --refresh` when
  upgrading from the command line so DNF refreshes repository metadata rather
  than reusing cached metadata.

## Administration notes

- **Running `pkexec sc-autoupdate autoupdate-set` via `sudo` / `root` is refused
  by design:** invoking `pkexec /usr/libexec/avalonos/sc-autoupdate autoupdate-set`
  as `root` (for example under `sudo`) fails with `unauthorized` (logged as
  `from=unknown`). This is intentional: the helper validates `PKEXEC_UID` and
  requires a member of the `wheel` group so mode changes are attributed to and
  authorized by a `wheel` administrator. Change automatic updates via
  **Software Center > More > Settings** or invoke `pkexec` directly as a `wheel`
  user.

## Known limitations & build notes

- **Non-reproducible cross-environment RPM rebuilds:** same-environment ISO
  builds are byte-identical, but independent RPM rebuilds across different build
  environments are currently non-reproducible in `avalonos-rs` payloads due to
  an embedded build path in `avalonos-monitor-menu`.
- **Carried known limitation (P-H3):** remains open in 0.4.5.
