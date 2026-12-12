# Boot integrity packaging

The RPM ships the integrity units and presets the verifier and baseline-init
units. The three programs are `boot-baseline`, `hardening-verify`, and
`hardening-recovery`. The verifier runs before ordinary login; its success is
required by the login services. After first-boot user setup, baseline init
records the initial boot inventory before the greeter. On verification failure,
the recovery unit runs on tty1. A broken recovery unit can lock out ordinary
login; use the offline rescue fallback below.

## Protect, detect, recover

- **Protect:** The baseline is stored in root-only state and records hashes of
  boot files. The interactive recovery unit requires PAM authentication by root
  or a wheel member before accepting boot changes. The root-only command-line
  rebaseline path described below does not invoke PAM.
- **Detect:** At login, `hardening-verify` checks the boot baseline and uses RPM
  verification on the integrity and hardening packages. DNF transaction and
  akmods service hooks run `boot-baseline` before and after their operations.
  The CIS package also installs AIDE initialization and a periodic AIDE check;
  AIDE is separate from the login verifier. Detection before ordinary login
  cannot prevent an attacker-selected boot entry from running first. An
  attacker able to modify both the baseline and RPM database offline is outside
  this protection.
- **Recover:** `hardening-recovery rebaseline` reviews and re-trusts the current
  boot files. It does not restore a known-good image. Restore trusted files
  separately if the current files are not trustworthy.

There is no GRUB rescue entry; the recovery path uses the interactive tty1
recovery unit, or `hardening-recovery rebaseline` with sudo or from the install
ISO rescue chroot, as described in the Boot integrity recovery document at
`/usr/share/avalonos/docs/Boot-integrity-recovery.md`.

After manually running `akmods-run`, `dracut`, `grub2-mkconfig`, or `grubby`,
rebaseline before rebooting. Run the following as an administrator with sudo:

```sh
sudo /usr/libexec/avalonos/hardening-recovery rebaseline
```

The command must run with effective root privileges. It first checks the RPM
packages and requires an existing baseline; it displays differences for review,
including changed paths, digest prefixes, sizes, RPM ownership and changes to
boot selection, when present. It may display the last baseline event. Type
`REBASELINE` only if the current files are trusted. It checks the snapshot again
before writing. This command does not ask for PAM authentication; sudo may
have its own authentication requirements. The interactive tty1 recovery unit
instead asks for acceptance and then a root or wheel account name and password
through PAM, and reruns verification before starting login services.

## Offline rescue fallback

Boot the install ISO and select its troubleshooting/rescue shell. Mount the
installed system, including its separate boot and EFI filesystems if present,
and chroot into the installed system using the rescue environment's guidance.
From the root shell inside that chroot, run:

```sh
/usr/libexec/avalonos/hardening-recovery rebaseline
```

The same RPM, existing-baseline, review and `REBASELINE` requirements apply.
This ISO-rescue chroot route is untested end to end; QA must test it once on
the target ISO and an installed system.

### DNF configuration scan diagnostics

Run `dnf-config-scan --diagnose` to add a single JSON diagnostic line before the
normal report when the scan cannot complete. Its `diagnose.step` identifies the
failed stage and `diagnose.reason` is a fixed error class; neither contains
configuration values, paths, or command error output. Normal findings, result,
and exit codes are unchanged. A completed scan with policy findings does not
produce a diagnostic line.

### Trust widening

The DNF configuration scan accepts the enabled Fedora Cisco OpenH264 repository
for Fedora 44 when its effective settings match the release policy and the exact
Fedora metalink and local Fedora signing key. This widens the trusted repository
set to include Cisco-provided packages delivered through that Fedora endpoint.
The source and debuginfo repositories remain unrecognized when enabled; altered
settings fail the scan. Fedora's unsigned repository metadata produces a warning.
