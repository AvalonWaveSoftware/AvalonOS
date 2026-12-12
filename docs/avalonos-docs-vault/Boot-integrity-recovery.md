# Boot integrity recovery

The integrity recovery implementation is not yet available in this tree. Do not enable its staged login-gating units until the executables and their integration have been completed and tested.

There is no GRUB rescue entry. The intended offline recovery route is to boot the AvalonOS installation ISO, choose its troubleshooting/rescue environment, mount the installed system, chroot into it, and run:

```sh
/usr/libexec/avalonos/hardening-recovery rebaseline
```

Review the displayed boot-file changes and type `REBASELINE` only if you trust the current files. This route still needs an end-to-end test with the completed implementation.

For the threat-model table in installer section 5.7, describe boot-file tampering as **detected at next boot before the greeter**. Do not claim detection before any login: root can use a rescue shell, and an attacker-selected boot entry may run before the check. The baseline and RPM database reside on the same disk; this is not protection against an offline attacker who can modify both.
