# Boot integrity recovery

When integrity verification fails, tty1 shows the reasons. Recovery first checks the integrity packages with RPM. If a recovery file has changed, reinstall the integrity packages from trusted media before proceeding. Configuration failures can be repaired once and checked again. For boot changes, review the displayed paths, digest prefixes, sizes, RPM owners, default entry, and last baseline event. Accept only changes you trust; the acceptance requires a root or wheel account and its password. PAM lockout persists across reboots. Recovery rechecks the files before writing the new baseline and reruns verification before starting the greeter.

There is no GRUB rescue entry. For offline recovery, boot the AvalonOS ISO, choose troubleshooting/rescue, mount the installed system and chroot into it, then run:

```sh
/usr/libexec/avalonos/hardening-recovery rebaseline
```

Review the changes and type `REBASELINE` only if you trust the current files. This route needs end-to-end validation on the target ISO and installed system.

The installer section 5.7 threat-model row should say boot-file tampering is **detected at next boot before the greeter**, not before any login: root can use a rescue shell and an attacker-selected boot entry can run before the check. The baseline and RPM database are on the same disk, so this does not protect against an offline attacker who can modify both.
