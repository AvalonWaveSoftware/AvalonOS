# Boot integrity recovery

When integrity verification fails, tty1 shows the reasons. Recovery first checks
the integrity and hardening packages with RPM. If a recovery file has changed,
reinstall the integrity packages from trusted media before proceeding.
Configuration failures can be repaired once and checked again.

## Upgrading from 0.3.x

An upgrade with a ready user but no hardening marker or boot baseline schedules
an integrity migration for the next boot, before login. It scans repository
configuration, initializes the boot baseline, and writes the hardening marker
only after both steps succeed. Under SP 800-193, this protects against blindly
trusting a tampered repository configuration; verification continues on every
boot to detect changes. If migration fails, hardening recovery takes over: repair
the reported problem and use its rebaseline path to recover.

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
required. The ISO-rescue chroot route is untested end to end; QA must test it
once on the target ISO and installed system.

Boot-file tampering is detected at the next boot before the greeter, not before
an attacker-selected boot entry can run. Root can use a rescue shell, and the
baseline and RPM database are on the same disk, so this does not protect
against an offline attacker who can modify both.
