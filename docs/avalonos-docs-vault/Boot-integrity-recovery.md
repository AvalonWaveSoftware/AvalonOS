# Boot integrity recovery

When integrity verification fails, tty1 shows a bounded, sanitized report of
what failed. Recovery stays active on tty1 and cannot be interrupted by the
first-boot time zone or user-setup screens, and no unauthenticated shell is
offered (`tty2` stays blank). Recovery first checks the integrity and hardening
packages with RPM. If a recovery file has changed, reinstall the integrity
packages from trusted media before proceeding. Configuration failures can be
repaired once and checked again.

## Upgrading from 0.4.5 to 0.4.6

The current tested upgrade path is 0.4.5 to 0.4.6, verified in UEFI and BIOS virtual machines using a local copy of the signed 0.4.6 repository with `gpgcheck=1` and `repo_gpgcheck=1` (`dnf5 upgrade -y`, then reboot). For manual command-line upgrades from the published repository, run `sudo dnf upgrade --refresh`, then reboot (carried over from 0.4.5 so DNF refreshes repository metadata). Upgrading from the published GitHub release repository, upgrading through the Software Center, and `sudo dnf upgrade --refresh` were not separately tested for 0.4.6. Automatic updates remain **Off** by default on upgrade. Direct upgrades from versions other than 0.4.5 directly to 0.4.6 were not tested. A repair path for a machine already locked out on 0.4.5 was not tested. Confirmation on physical NVIDIA hardware is pending a user install.

Before the greeter starts, `hardening-verify` checks for a root-owned, mode `0600`, non-empty `/var/lib/avalonos/hardening.ok`, a clean `rpm -V` (including `rpm -V avalonos-rs`, with changes to security-critical configuration files failing verification), `/var/cache/akmods/tmp` ownership and permissions (accepting only owner `root`, mode `1770`, and group `root` or `akmods`), stricter automatic-update settings checks (including symlinks, refusing disallowed links), `dnf-config-scan` exiting 0 or 1 (warning), and a successful `boot-baseline verify`.

## Earlier upgrades: 0.4.0 to 0.4.5 and 0.3.2 to 0.4.0

For historical reference, earlier tested upgrade paths were 0.4.0 to 0.4.5 (tested on UEFI and BIOS, verified with `hardening.ok` recovery) and 0.3.2 to 0.4.0. Direct upgrades from versions other than 0.4.5 (such as 0.4.0 or 0.3.2) directly to 0.4.6 were not tested. A 0.3.2 system with a `hardening.ok` in the wrong mode could lock you out after upgrading to 0.4.0, and online recovery did not repair it on that path. Before upgrading from 0.3.2 to 0.4.0, remove or `chmod 0600` `/var/lib/avalonos/hardening.ok`, or use ISO rescue. The pre-user-account / ISO-rescue route was not directly demonstrated and has not been tested end to end.

On a normal 0.3.2 system, the first boot into 0.4.0 sets a root-owned `/var/lib/avalonos` to mode `0700`, writes a non-empty root-owned mode `0600` marker beginning `avalonos-hardening v1`, and accepts a repository-policy warning (scanner exit 1). An upgrade migration runs before verification and records the current boot files if no baseline exists. Verification continues on every boot to detect changes. If migration fails, hardening recovery takes over: repair the reported problem and use its rebaseline path to recover.

## If recovery wrote a baseline but the scan then failed

Recovery can write the boot baseline before the repository scan finishes. A scan that then fails leaves a baseline and no marker, and the next boot refuses `boot-baseline init`. Run:

```sh
sudo /usr/libexec/avalonos/hardening-recovery rebaseline
```

## Recovery paths

There is no GRUB rescue entry. On a running system, run
`sudo /usr/libexec/avalonos/hardening-recovery rebaseline`. On tty1, the
interactive recovery unit shows a bounded, sanitized report of what failed and
offers no unauthenticated shell (`tty2` stays blank). Once an administrator
account exists, recovery requires administrator authentication through PAM
(the account name and password of `root` or a `wheel` member) before showing
detailed changes or offering to accept the current boot files as the new
baseline. For offline recovery, boot the AvalonOS install ISO rescue shell,
mount and chroot into the installed system, and run
`/usr/libexec/avalonos/hardening-recovery rebaseline` as described below.

For boot changes, an existing baseline is required. In the interactive recovery
unit, once an administrator account exists, authenticate first with the account
name and password of `root` or a `wheel` member through PAM. After
authentication succeeds, review the displayed changed-file details (changed
paths, old and new digest prefixes and sizes, RPM owners, changes to the
default or saved entry, and the last baseline event when available) and answer
the prompt to accept the current boot files as the new baseline (default answer
**No**). Accept only changes you trust. PAM lockout persists across reboots.
Recovery rechecks the files before writing the baseline and reruns verification
before starting the greeter.

After manually running `akmods-run`, `dracut`, `grub2-mkconfig`, or `grubby`,
run this before rebooting:

```sh
sudo /usr/libexec/avalonos/hardening-recovery rebaseline
```

This command requires effective root privileges, verifies the RPM packages,
and displays differences before asking for confirmation. Type `REBASELINE`
only if you trust the current files. This command-line path does not invoke PAM;
sudo may independently require authentication. Rebaselining re-trusts the
current boot files after review; it does not restore a known-good image.

For offline recovery, boot the AvalonOS install
ISO and choose its troubleshooting/rescue shell. Mount the installed system,
including separate boot and EFI filesystems if present, and chroot into the
installed system using the rescue environment's guidance. From the root shell
inside that chroot, run:

```sh
/usr/libexec/avalonos/hardening-recovery rebaseline
```

The same RPM check, existing baseline, review and `REBASELINE` confirmation are
required. The pre-user-account recovery path and ISO-rescue chroot route were
not directly demonstrated and have not been tested end to end.

Boot-file tampering is detected at the next boot before the greeter, not before
an attacker-selected boot entry can run. Root can use a rescue shell, and the
baseline and RPM database are on the same disk, so this does not protect
against an offline attacker who can modify both.
