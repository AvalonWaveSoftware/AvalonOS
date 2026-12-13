# Waivers

Exactly four rules are waived in the tailored profile; the login banner rules are also deselected (see below).

- `accounts_password_pam_minclass` — “Ensure PAM Enforces Password Requirements - Minimum Different Categories”. L2 wants pwquality minclass=4 (upper, lower, digit, symbol). WAIVE minclass; minlen 14 stays enforced (dictcheck stays on).
- `accounts_maximum_age_login_defs` — “Set Password Maximum Age”. L2 wants PASS_MAX_DAYS 365. “Forces a password change every 365 days on a single-user workstation.” WAIVE; `PASS_MAX_DAYS` stays Fedora default.
- `accounts_password_set_max_life_existing` — “Set Existing Passwords Maximum Age”. L2 wants `chage -M 365` on existing users. “Applies 365-day max age to the existing first-boot user.” WAIVE.
- `service_systemd-journal-upload_enabled` — “Enable systemd-journal-upload Service” (CIS 6.2.2.1.3). ALLOWED-WAIVER (logs stay local). “Requires journal upload to a remote collector; none exists for workstation installs.” systemd-journal-upload is not enabled; no collector.

## Login banner rules (not waivers)

On Master Chief's 2026-12-02 order, these 16 banner rules are also deselected in the tailoring; this is not one of the four waivers.

- `avalonos_banner_text_approved`
- `avalonos_tuigreet_issue_banner`
- `banner_etc_issue_cis`
- `banner_etc_issue_net_cis`
- `banner_etc_motd_cis`
- `dconf_gnome_banner_enabled`
- `dconf_gnome_login_banner_text`
- `file_groupowner_etc_issue`
- `file_groupowner_etc_issue_net`
- `file_groupowner_etc_motd`
- `file_owner_etc_issue`
- `file_owner_etc_issue_net`
- `file_owner_etc_motd`
- `file_permissions_etc_issue`
- `file_permissions_etc_issue_net`
- `file_permissions_etc_motd`

See [Hardening](Hardening.md) and [Scan](Scan.md).
