# Bluetooth: administrator guidance

Bluetooth is disabled by policy. If local policy permits its use, an administrator can remove the shipped `/etc/systemd/system/bluetooth.service` and `bluetooth.target` mask aliases with `sudo systemctl unmask bluetooth.service bluetooth.target`, then run `sudo systemctl enable --now bluetooth.service`. The net-menu Bluetooth action continues to show the policy notice; use another authorized Bluetooth interface if needed.

The aliases are shipped by the AvalonOS RPM and may be restored on an RPM upgrade, remasking Bluetooth. An administrator must account for this packaging policy and remove the aliases again if they are restored; a persistent policy change requires changing the package.

# First boot: root and GRUB passwords

Master Chief decided on 2026-11-29 that first boot asks the user to set
the root password (T1 / D7) and a GRUB password (T4). This replaces the
earlier "root stays locked" outcome when those prompts succeed. The ISO
and kickstart still ship no credential (`rootpw --lock`); the daily user
is still created at first boot, and admin via `sudo` remains available.

If the root prompt (T1) is skipped or fails, root stays locked, no GRUB
`user.cfg` is left behind, and the first-boot screen runs again at the
next boot (the daily user, if already created, is kept). If T1 succeeded
and the GRUB prompt (T4) then fails or is skipped, the new root password
is kept; `user.cfg` is removed, the completion marker is not written, and
first boot resumes at the GRUB prompt. That choice is isolated in
`RELOCK_ROOT_ON_GRUB_FAILURE` in `avalonos-make-user`. At first boot the
GRUB password must meet the shipped pwquality policy (`minlen` is
currently 14 in `50-avalonos.conf`). The daily-user and root passwords
stay at a minimum of 8 characters; pwquality is not enforced for them at
first boot. Passwords are never written to the ISO, the kickstart, or logs.

**0.3.0 update.** The root and GRUB passwords are now fields of the same
first-boot window as the daily user. Leaving both root fields empty keeps
root locked (this fails CIS 5.4.2.4, `ensure_root_password_configured`, in
the shipped L2 scan; that is the user's choice and the rule is not
tailored out). A root password must meet the shipped pwquality policy
(`minlen` 14) and unlocks root. First boot never leaves root with an empty
password (`passwd -S root` is `L` or `P`), including after an abort, a
crash, a signal, or a re-run. The daily-user minimum stays at 8. See the
`Root-account` note in the Admin Reference Manual.

# T3 kernel modules

The ten extra CIS modules (atm, can, cramfs, dccp, firewire-core,
freevxfs, jffs2, rds, sctp, tipc) are blocked with `install /bin/false`
and `blacklist`, the same way as the D1–D4 modules.

# CIS apply: authselect --force on package upgrade

`avalonos-cis` runs `cis-apply` from the RPM `%post` (and from the kickstart
`%post`). That select uses `authselect select custom/avalonos ... --force`.
An upgrade therefore re-applies the AvalonOS CIS profile and overwrites a
custom or SSSD-selected profile. That is accepted for this single-user
desktop. cis-apply failures are written to `/var/log/avalonos-cis.log` and
the journal; the RPM transaction itself is not aborted.


# Login banner

Master Chief ordered the login banner dropped on 2026-12-02. avalonos-cis no longer installs /etc/issue, /etc/issue.net or /etc/motd banner text and the tuigreet greeter shows 'AvalonOS' again; the 16 banner rules are excluded in the avalonos-scap-l2 0.1.0-3 tailoring. A cleanup scriptlet restores Fedora issue and motd defaults when the files contain exactly the old AvalonOS banner (also accepting the Fedora default followed by that banner), and leaves admin-edited files alone. A normal `dnf upgrade --refresh` to 0.3.0-1 runs the cleanup scriptlet.
