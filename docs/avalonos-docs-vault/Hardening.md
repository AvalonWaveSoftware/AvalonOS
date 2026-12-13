# Hardening

The AvalonOS hardening standard is CIS Red Hat Enterprise Linux 10 Benchmark v1.0.1, Level 2 — Workstation, tailored for AvalonOS. It is not endorsed by CIS.

The AvalonOS-SCAP-content profile is titled `AvalonOS Workstation Level 2 (derived from CIS RHEL 10 L2 Workstation)`. It maps to ComplianceAsCode/content v0.1.83, built on the Fedora product.

The base profile is `xccdf_org.ssgproject.content_profile_avalonos_workstation_l2`. The tailored profile, `xccdf_com.avalonwavesoftware_profile_avalonos_workstation_l2_tailored`, extends it. Its title is `AvalonOS Workstation L2 - 4 allowed waivers (Master Chief 2026-11-27); login banner rules excluded (Master Chief 2026-12-02)`. See [Waivers](Waivers.md) and [Scan](Scan.md).

## Audit and integrity

auditd is installed and enabled. It keeps logs, emails on low space, enters single-user mode when the disk is full or admin space is low, and sends disk errors to syslog. Rules are under `/etc/audit/rules.d/`; `-e 2` is only in `99-finalize.rules`. AIDE is installed with a cron job and a first-init oneshot.

Audit emails go to `root`, delivered by loopback-only postfix on the machine. There is no off-machine collector. An administrator can forward root's mail to one address, with a relay unless the address is on this machine, with [Email-Alerts](Email-Alerts.md); postfix stays loopback-only and auditd keeps `action_mail_acct = root`.

## Kernel settings and modules

Persistent settings in `/etc/sysctl.d/99-avalonos-cis.conf` include `kernel.yama.ptrace_scope = 1`, IPv4 `rp_filter = 1` for all and default interfaces, and IPv6 `accept_ra = 0` for all and default interfaces. Forwarding is off; source routing and secure redirects are disabled. The settings also include log_martians and tcp_syncookies.

The modules usb-storage, squashfs, udf, hfs, hfsplus, and overlay are blocked with `install /bin/false` and `blacklist`. Podman uses fuse-overlayfs because overlay is blocked.

The same blocks apply to ten extra modules: atm, can, cramfs, dccp, firewire-core, freevxfs, jffs2, rds, sctp, and tipc. They are configured in `/etc/modprobe.d/avalonos-cis-extra.conf`.

## Accounts and passwords

The `custom/avalonos` authselect profile uses faillock and pwhistory. Five failed attempts cause a 900-second lock; root is included with a 60-second root unlock time. `/run/faillock` is `0711 root:root`, so screen-lock failures count and existing lockouts apply to every account, including non-wheel users. Users cannot list or write the directory, but can stat another user's tally size if they know its name (P-I70 superseded).

A user can truncate their own user-owned tally (P-L30). Malware already running as that user can therefore make unlimited sudo or su guesses, though pam_unix's failure delay throttles them and minlen-14 passwords make this impractical. Separate tally directories (option C) would require a custom `/etc/pam.d/swaylock`, prevent lockouts carrying over between greetd or sudo and the screen lock, and are not a cheap change.

Passwords require at least 14 characters, with `difok = 2`, `maxrepeat = 3`, `maxsequence = 3`, dictionary checks, and enforcement for root. Password history remembers 24 passwords. The minimum category count is a [waiver](Waivers.md). `PASS_MIN_DAYS` is 1.

`su` uses `pam_wheel.so use_uid group=cis`; the `cis` group is empty. The wheel group remains for sudo.

## Crypto

AvalonOS does not install a login warning banner (Master Chief 2026-12-02). tuigreet shows the greeting "AvalonOS"; the banner rules are excluded from the tailored profile (see [Waivers](Waivers.md)).

The crypto policy is set with:

```sh
update-crypto-policies --set DEFAULT:NO-SSHCBC:NO-SSHWEAKCIPHERS:NO-SSHWEAKMACS:NO-WEAKMAC
```

Policy modules are under `/etc/crypto-policies/policies/modules/`.

## Logs and sessions

journald uses persistent, compressed storage and does not forward to syslog. systemd-journal-remote stays disabled; journal upload is not enabled and logs stay local. See [Waivers](Waivers.md).

The umask is 027. Sudo uses a PTY, logs to `/var/log/sudo.log`, and has a 15-minute timestamp timeout. The sudoers fragment has mode 0440. `TMOUT=900` is readonly. Core dumps are disabled.
