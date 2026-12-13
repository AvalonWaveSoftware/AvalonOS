# Root account

First boot asks for an optional root password in the same window where you create your daily user and set the GRUB password (see [First-boot](First-boot.md)). What you choose there decides how the shipped CIS Workstation L2 scan (see [Scan](Scan.md)) reports root.

## Leave the root field empty: root stays locked

If you leave both root fields empty, root stays locked (`passwd -S root` shows `L`). You administer the machine with `sudo` from your daily user.

This is your choice, and it is not compliant with one rule in the shipped L2 scan. Root locked **fails** `xccdf_org.ssgproject.content_rule_ensure_root_password_configured` (CIS 5.4.2.4, titled "Ensure Authentication Required for Single User Mode" in the datastream). The check requires a password hash for root in `/etc/shadow`, and a locked root has none. AvalonOS does not exclude this rule from the tailored profile, so the scan shows it as `fail`. It is not one of the four [Waivers](Waivers.md).

## Set a root password: root is unlocked

If you enter a root password (it must meet the shipped password-quality policy, see [Hardening](Hardening.md)), root is unlocked with that password (`passwd -S root` shows `P`) and `ensure_root_password_configured` **passes**.

## In both cases

- Root can never have an empty password. First boot only ever leaves root locked (`L`) or with the password you entered (`P`). It never leaves it with no password (`NP`), even if setup is cancelled, crashes, or is run again.
- `xccdf_org.ssgproject.content_rule_no_empty_passwords_etc_shadow` (CIS 7.2.2) **passes** either way. A locked password field counts as non-empty.
- `xccdf_org.ssgproject.content_rule_accounts_passwords_pam_faillock_even_deny_root_or_root_unlock_time` (CIS RHEL 10 v1.0.1 5.3.2.1.3; CIS Fedora workbench 5.3.3.1.3, "Ensure Root Account Lockout on Failed Password Attempts") applies to root's login attempts. AvalonOS sets `even_deny_root` in faillock: after 5 failed root logins, root is locked out for 60 seconds (`root_unlock_time = 60`; other accounts 900 seconds).

## Change your mind later

- To unlock root later, run `sudo passwd root` and set a password that meets the policy. The 5.4.2.4 rule then passes.
- To lock root again, run `sudo passwd -l root`. The 5.4.2.4 rule then fails again.

Source: the AvalonOS 0.3.0 root-account rule check (`avalonos-0.3.0-root-cis-rules.md`, read from the shipped datastream and live `oscap` results).
