# First boot

The ISO and kickstart ship no credential. On first boot, hardening verification runs first. The first-boot time zone prompt waits until hardening verification passes, and if verification fails, hardening recovery stays active on tty1 and cannot be interrupted by the time zone or user-setup screens (see [Boot-integrity-recovery](Boot-integrity-recovery.md) and [Night-light-and-time](Night-light-and-time.md)). Once verification passes and you confirm the time zone, a text screen on tty1 appears before the greeter. One window asks for everything:

- daily username, password and confirmation
- root password and confirmation (optional: leave both empty to keep root locked)
- GRUB password and confirmation (required)

Tab, Shift+Tab or the arrow keys move between fields; Enter on the last field submits. Admin via `sudo` from the daily user always works. No password is stored on the ISO, in the kickstart, or in logs, and none is passed on a command line.

Every field is checked before anything is changed. If a field is wrong, the window names it and keeps what you typed in the other fields.

- The GRUB password and a root password, if you set one, must meet the shipped password-quality policy. `minlen` is read from `/etc/security/pwquality.conf` and `pwquality.conf.d` (currently 14 in `50-avalonos.conf`), not hard-coded in the first-boot program.
- The daily-user password must be at least 8 characters.

Then the daily user is created, root is set or locked, and the GRUB password is written to `/boot/grub2/user.cfg`. Root ends up either locked or with the password you entered; it is never left with an empty password. See [Root-account](Root-account.md) for what each choice means in the hardening scan.

If setup stops part-way (for example the GRUB step fails), the completion marker is not written and the window comes back. A daily user that was already created is kept and shown as already created; you only fill in the root and GRUB fields again. If a root password was set and the GRUB step then fails, the root password is kept.

During installation AvalonOS attempts to install current updates before its single reboot. If the update is deferred, a notice appears at login; retry with `sudo dnf upgrade --refresh` (the 0.4.0 Software Center 'Update all' issue was fixed in 0.4.5; see [Updates](Updates.md)). The Software Center's launcher entry is still named "Update Center". See [Updates](Updates.md) and [Install](Install.md).

When a network route is up, first boot installs Obsidian and the default browser Zen from Flathub. Login works offline, but there is no browser until the network is up and Zen installs. Links wait for Zen.

greetd is gated on the completion marker, so the greeter cannot start with setup unfinished. First-boot setup has no start limit, so failures return to tty1 instead of leaving it idle. If the required `python3-pwquality` binding is missing, setup displays a fixed error and stops restarting; repair the installation from another TTY and restart `avalonos-firstboot-user.service`. (By contrast, during hardening recovery on tty1, no unauthenticated shell is offered on another TTY and `tty2` stays blank; see [Boot-integrity-recovery](Boot-integrity-recovery.md).)
