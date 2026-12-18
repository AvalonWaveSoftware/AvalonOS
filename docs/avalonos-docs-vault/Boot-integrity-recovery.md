# Boot integrity recovery

When integrity verification fails, tty1 shows the reasons. Recovery first checks
the integrity and hardening packages with RPM. If a recovery file has changed,
reinstall the integrity packages from trusted media before proceeding.
Configuration failures can be repaired once and checked again.

## Upgrading from 0.4.0 to 0.4.5

The current tested upgrade path is 0.4.0 to 0.4.5 (tested on UEFI and BIOS). Upgrade from the signed AvalonOS repository with `sudo dnf upgrade --refresh`, then reboot. Automatic updates remain **Off** by default on upgrade. The 0.4.5 release was verified with `hardening.ok` recovery.

Before the greeter starts, `hardening-verify` checks for a root-owned, mode `0600`, non-empty `/var/lib/avalonos/hardening.ok`, a clean `rpm -V`, `dnf-config-scan` exiting 0 or 1 (warning), and a successful `boot-baseline verify`.

## Earlier upgrade: 0.3.2 to 0.4.0

For historical reference, the earlier tested upgrade path was 0.3.2 to 0.4.0 (a direct 0.3.2 to 0.4.5 upgrade was not tested). A 0.3.2 system with a `hardening.ok` in the wrong mode could lock you out after upgrading to 0.4.0, and online recovery did not repair it on that path. Before upgrading from 0.3.2 to 0.4.0, remove or `chmod 0600` `/var/lib/avalonos/hardening.ok`, or use ISO rescue. The ISO-rescue route has not been tested end to end.

On a normal 0.3.2 system, the first boot into 0.4.0 sets a root-owned `/var/lib/avalonos` to mode `0700`, writes a non-empty root-owned mode `0600` marker beginning `avalonos-hardening v1`, and accepts a repository-policy warning (scanner exit 1). An upgrade migration runs before verification and records the current boot files if no baseline exists. Verification continues on every boot to detect changes. If migration fails, hardening recovery takes over: repair the reported problem and use its rebaseline path to recover.

## If recovery wrote a baseline but the scan then failed

Recovery can write the boot baseline before the repository scan finishes. A scan that then fails leaves a baseline and no marker, and the next boot refuses `boot-baseline init`. Run:

```sh
sudo /usr/libexec/avalonos/hardening-recovery rebaseline
```

## Recovery paths

There is no GRUB rescue entry. On a running system, run
`sudo /usr/libexec/avalonos/hardening-recovery rebaseline`; the tty1 recovery
unit instead provides an interactive acceptance and PAM authentication prompt.
For offline recovery, boot the AvalonOS install ISO rescue shell, mount and
chroot into the installed system, and run
`/usr/libexec/avalonos/hardening-recovery rebaseline` as described below.

For boot changes, an existing baseline is required. Review the displayed
changed paths, old and new digest prefixes and sizes, RPM owners, changes to the
default or saved entry, and the last baseline event when available. Accept only
changes you trust. In the interactive recovery unit, answer the acceptance
prompt and authenticate with the account name and password of root or a wheel
member through PAM. PAM lockout persists across reboots. Recovery rechecks the
files before writing the baseline and reruns verification before starting the
greeter.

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
required. The ISO-rescue chroot route has not been tested end to end.

Boot-file tampering is detected at the next boot before the greeter, not before
an attacker-selected boot entry can run. Root can use a rescue shell, and the
baseline and RPM database are on the same disk, so this does not protect
against an offline attacker who can modify both.
