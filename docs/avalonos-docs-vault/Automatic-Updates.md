# Automatic Updates

AvalonOS provides an automatic patching option (introduced in 0.4.5) **only as
an explicit user opt-in, off by default** on both fresh installs and upgrades.
The old automatic security-patching service was removed in 0.3.2; nothing runs
in the background unless you turn it on.

## Choosing a mode

Open the Software Center (Update Center), press `m` for **More**, and select
**Settings**. Move between **Always install documentation** and **Automatic
updates** with `Up`/`Down`, press `Space` or `Enter` to stage changes, and
press `a` to apply all staged changes in one administrator authorization:

- **Off** (default) — no automatic background updates.
- **Security updates only** — installs security updates automatically.
- **All updates** — installs all available system package updates automatically.

Press `r` to restore defaults (both documentation and automatic updates set
back to off). Opening Settings, applying staged changes, or resetting defaults
asks for the system password (administrator approval through polkit) and applies
to the whole system.

> **Admin note (CLI authorization):** Running
> `pkexec /usr/libexec/avalonos/sc-autoupdate autoupdate-set` as `root` (for
> example via `sudo`) is refused by design (`unauthorized`, logged with
> `from=unknown`), because the helper requires the calling `PKEXEC_UID` to be a
> member of `wheel`. Change the automatic-update mode from **Software Center >
> More > Settings** or by invoking `pkexec` directly as a `wheel` user.

The Settings screen also shows the last automatic run (time, result, and
whether a restart is pending). If the automatic-update configuration is in an
unknown or tampered state, Settings shows `?` and refuses to guess; press `r`
to restore defaults.

## No automatic restarts

By project decision (Master Chief), **AvalonOS never restarts automatically**
after an automatic update. Both shipped mode configurations and the
distribution DNF drop-in enforce `reboot=never`, and no timer or service calls
`reboot` or `shutdown`.

When an automatic update requires a restart (for example after a kernel or
core library update), AvalonOS shows a pending-reboot notification ("Restart
required ... AvalonOS never restarts automatically.") and marks restart
pending in **More > Settings**. You decide when to restart.

## How it works and what it checks

Automatic updates use `dnf5-plugin-automatic` (`dnf5 automatic`) triggered by
`avalonos-autoupdate.timer` (daily at 06:00 with up to 1 hour randomized delay
and `Persistent=true`) and `avalonos-autoupdate.service`, which runs
`/usr/libexec/avalonos/autoupdate-run`.

- **Same sources and signatures:** automatic runs use the same signed
  repositories, GPG checks (`gpgcheck=1`), and `dnf-config-scan` gate as manual
  updates (see [Updates](Updates.md)).
- **Config integrity check:** before running `dnf5 automatic`, the runner
  verifies that `/etc/dnf/automatic.conf.d/50-avalonos-autoupdate.conf` points
  exclusively to `/usr/share/avalonos/autoupdate/security.conf` or
  `/usr/share/avalonos/autoupdate/all.conf` and refuses to run if local DNF
  automatic configs override `reboot`, `reboot_command`, `upgrade_type`, or
  `emit_via`. Automatic-update settings are also checked more strictly during
  hardening verification, including symlinks, and disallowed automatic-update
  links are refused.
- **Boot baseline and logging:** package changes run through the normal
  `libdnf5` actions hook (`boot-baseline pre/post`) and are verified afterward
  with `/usr/libexec/avalonos/boot-baseline verify`. Every run logs a
  structured `AVALONOS_AUTOUPDATE` entry to the systemd journal, appends to
  Software Center history, and updates `/run/avalonos-autoupdate/status.json` for
  user notifications.

## Undoing an automatic update

If an automatic update causes a problem, roll back the transaction from a
terminal with administrator rights:

1. List recent transactions to find the transaction ID:

```sh
sudo dnf history list
```

2. Undo that transaction:

```sh
sudo dnf history undo <id>
```

Because `dnf history undo` runs through the normal DNF update path, the boot
baseline re-records automatically through the existing `boot-baseline` actions
hook.

If the boot-integrity login gate appears on the next boot, the interactive
tty1 recovery screen shows a bounded, sanitized report of what failed and,
once an administrator account exists, asks the administrator to authenticate
**before** showing detailed changes or offering to accept the current boot
files as the new baseline (default answer **No**). From a running system, you
can also run `sudo /usr/libexec/avalonos/hardening-recovery rebaseline`. See
[Boot-integrity-recovery](Boot-integrity-recovery.md) for the full recovery
procedure.

The privileged helper checks both stock timer names directly. If the compatibility
name is an alias, it accepts only a strictly validated target of
`dnf5-automatic.timer`, which it also checks and disables directly. Unknown
timer states and alias targets fail closed; helper failures are logged to the
journal and standard error with a fixed step and reason.
