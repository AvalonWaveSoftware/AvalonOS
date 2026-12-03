# First boot

The ISO and kickstart ship no credential. On first boot, a text screen on tty1 appears before the greeter. It asks for a daily username and password, then a root password and a GRUB password. Admin via `sudo` still works. No password is stored on the ISO, in the kickstart, or in logs.

The GRUB password must meet the shipped password-quality policy, `minlen` is read from `/etc/security/pwquality.conf` and `pwquality.conf.d` (currently 14 in `50-avalonos.conf`), not hard-coded in the first-boot program. If the GRUB password is too short or otherwise fails the policy, the screen explains why and asks again. The daily-user and root passwords must each be at least 8 characters; pwquality is not enforced for them at first boot.

If the root password prompt is skipped or fails, root stays locked, no GRUB password file is left behind, and the screen runs again at the next boot. If the daily user was already created, it is kept. If the root password was set and the GRUB prompt is then skipped or fails, the new root password is kept (not re-locked); the GRUB password file is removed, the completion marker is not written, and the screen resumes at the GRUB prompt.

After successful first boot, the machine updates, reboots, and tuigreet shows the login screen. See [[Install]].

T4 (the GRUB password) must succeed before greetd can start: greetd is gated on the completion marker. First-boot setup has no start limit, so other failures return to tty1 instead of leaving it idle. Once T1 succeeds, the new root password is kept and root can log in on another TTY for recovery. If the required `python3-pwquality` binding is missing, setup displays a fixed error and stops restarting; repair the installation from another TTY and restart `avalonos-firstboot-user.service`.
