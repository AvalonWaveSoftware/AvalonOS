# Runtime check coverage

Run `sudo bash testing/vm/scap-runtime-check.sh` on the booted installed VM. The script is read-only and requires root for reliable audit and account inspection. It checks the running kernel, not a mounted image. A pass is evidence of the named condition, not a replacement for a live SCAP evaluation. User checks cover local interactive accounts with UID 1000–59999; no such account is reported as SKIP. Home checks cover matching immediate regular files and directories, not symlinks.

Audit checks establish that auditd runs, is enabled, source rules exist, some kernel rules are loaded, and the audit subsystem is immutable. They do **not** verify that each required syscall, watch, architecture, filter, or privileged executable is represented. AIDE cron content and database integrity are also not verified. Run oscap on the VM to evaluate the individual rule definitions.

The following lists every ID in `still-na.txt`. “Prerequisite only” means the script checks a related condition but cannot prove the individual rule. “Not checked” means no corresponding rule-specific test is made. T1 (root password), T2 (Bluetooth mask), T3 (ten extra modules), and T4 (GRUB password) are in scope; T1/T4 are SKIP until first boot has finished.

| Rule ID | Script coverage |
| --- | --- |
| `account_disable_post_pw_expiration` | Not checked; requires separate evaluation |
| `account_password_pam_faillock_password_auth` | Not checked; requires separate evaluation |
| `account_password_pam_faillock_system_auth` | Not checked; requires separate evaluation |
| `accounts_minimum_age_login_defs` | Not checked; requires separate evaluation |
| `accounts_password_pam_dictcheck` | Not checked; requires separate evaluation |
| `accounts_password_pam_difok` | Not checked; requires separate evaluation |
| `accounts_password_pam_enforce_root` | Not checked; requires separate evaluation |
| `accounts_password_pam_maxrepeat` | Not checked; requires separate evaluation |
| `accounts_password_pam_maxsequence` | Not checked; requires separate evaluation |
| `accounts_password_pam_minlen` | Not checked; requires separate evaluation |
| `accounts_password_pam_pwhistory_enforce_for_root` | Not checked; requires separate evaluation |
| `accounts_password_pam_pwhistory_remember_password_auth` | Not checked; requires separate evaluation |
| `accounts_password_pam_pwhistory_remember_system_auth` | Not checked; requires separate evaluation |
| `accounts_password_pam_pwhistory_use_authtok` | Not checked; requires separate evaluation |
| `accounts_password_pam_unix_authtok` | Not checked; requires separate evaluation |
| `accounts_password_set_min_life_existing` | first-boot user minimum age (local interactive users only) |
| `accounts_passwords_pam_faillock_deny` | Not checked; requires separate evaluation |
| `accounts_passwords_pam_faillock_even_deny_root_or_root_unlock_time` | Not checked; requires separate evaluation |
| `accounts_passwords_pam_faillock_unlock_time_with_zero` | Not checked; requires separate evaluation |
| `accounts_tmout` | Not checked; requires separate evaluation |
| `accounts_umask_etc_login_defs` | Not checked; requires separate evaluation |
| `ensure_pam_wheel_group_empty` | Not checked; requires separate evaluation |
| `ensure_root_password_configured` | `passwd -S root` reports P after first boot (SKIP until `/var/lib/avalonos/user-ready` exists) |
| `no_empty_passwords` | Not checked; requires separate evaluation |
| `sudo_add_use_pty` | Not checked; requires separate evaluation |
| `sudo_custom_logfile` | Not checked; requires separate evaluation |
| `sudo_require_reauthentication` | Not checked; requires separate evaluation |
| `audit_rules_continue_loading` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_dac_modification_chmod` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_dac_modification_chown` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_dac_modification_fchmod` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_dac_modification_fchmodat` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_dac_modification_fchmodat2` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_dac_modification_fchown` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_dac_modification_fchownat` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_dac_modification_fremovexattr` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_dac_modification_fsetxattr` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_dac_modification_lchown` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_dac_modification_lremovexattr` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_dac_modification_lsetxattr` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_dac_modification_removexattr` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_dac_modification_setxattr` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_execution_chacl` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_execution_chcon` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_execution_setfacl` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_file_deletion_events_rename` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_file_deletion_events_renameat` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_file_deletion_events_renameat2` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_file_deletion_events_unlink` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_file_deletion_events_unlinkat` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_immutable` | auditctl status immutable |
| `audit_rules_kernel_module_loading_delete` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_kernel_module_loading_finit` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_kernel_module_loading_init` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_kernel_module_loading_query` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_login_events_faillock` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_login_events_lastlog` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_mac_modification_etc_selinux` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_mac_modification_usr_share` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_media_export` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_networkconfig_modification_etc_hosts` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_networkconfig_modification_etc_networkmanager_system_connections` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_networkconfig_modification_etc_sysconfig_network` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_networkconfig_modification_hostname_file` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_networkconfig_modification_networkmanager` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_networkconfig_modification_setdomainname` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_networkconfig_modification_sethostname` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_privileged_commands` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_privileged_commands_kmod` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_privileged_commands_usermod` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_session_events_btmp` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_session_events_utmp` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_session_events_wtmp` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_suid_auid_privilege_function` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_sysadmin_actions` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_time_adjtimex` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_time_clock_settime` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_time_settimeofday` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_time_watch_localtime` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_unsuccessful_file_modification_creat` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_unsuccessful_file_modification_ftruncate` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_unsuccessful_file_modification_open` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_unsuccessful_file_modification_openat` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_unsuccessful_file_modification_truncate` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_usergroup_modification_group` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_usergroup_modification_gshadow` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_usergroup_modification_nsswitch_conf` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_usergroup_modification_opasswd` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_usergroup_modification_pam_conf` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_usergroup_modification_pamd` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_usergroup_modification_passwd` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_usergroup_modification_shadow` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_sudo_log_events` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `auditd_data_disk_error_action` | auditd.conf disk_error_action |
| `auditd_data_disk_full_action` | auditd.conf disk_full_action |
| `auditd_data_retention_admin_space_left_action` | auditd.conf admin_space_left_action |
| `auditd_data_retention_max_log_file_action` | auditd.conf max_log_file_action |
| `auditd_data_retention_space_left_action` | auditd.conf space_left_action |
| `coredump_disable_backtraces` | Not checked; requires separate evaluation |
| `coredump_disable_storage` | Not checked; requires separate evaluation |
| `disable_users_coredumps` | Not checked; requires separate evaluation |
| `kernel_module_atm_disabled` | module atm blocked (`install /bin/false` + blacklist) and not loaded |
| `kernel_module_can_disabled` | module can blocked (`install /bin/false` + blacklist) and not loaded |
| `kernel_module_cramfs_disabled` | module cramfs blocked (`install /bin/false` + blacklist) and not loaded |
| `kernel_module_dccp_disabled` | module dccp blocked (`install /bin/false` + blacklist) and not loaded |
| `kernel_module_firewire-core_disabled` | module firewire-core blocked (`install /bin/false` + blacklist) and not loaded |
| `kernel_module_freevxfs_disabled` | module freevxfs blocked (`install /bin/false` + blacklist) and not loaded |
| `kernel_module_hfs_disabled` | module hfs blacklist, install override, and not loaded |
| `kernel_module_hfsplus_disabled` | module hfsplus blacklist, install override, and not loaded |
| `kernel_module_jffs2_disabled` | module jffs2 blocked (`install /bin/false` + blacklist) and not loaded |
| `kernel_module_overlayfs_disabled` | module overlay blacklist, install override, and not loaded |
| `kernel_module_rds_disabled` | module rds blocked (`install /bin/false` + blacklist) and not loaded |
| `kernel_module_sctp_disabled` | module sctp blocked (`install /bin/false` + blacklist) and not loaded |
| `kernel_module_squashfs_disabled` | module squashfs blacklist, install override, and not loaded |
| `kernel_module_tipc_disabled` | module tipc blocked (`install /bin/false` + blacklist) and not loaded |
| `kernel_module_udf_disabled` | module udf blacklist, install override, and not loaded |
| `kernel_module_usb-storage_disabled` | module usb-storage blacklist, install override, and not loaded |
| `sysctl_fs_suid_dumpable` | corresponding live sysctl value |
| `sysctl_kernel_dmesg_restrict` | corresponding live sysctl value |
| `sysctl_kernel_kptr_restrict` | corresponding live sysctl value |
| `sysctl_kernel_randomize_va_space` | corresponding live sysctl value |
| `sysctl_kernel_yama_ptrace_scope` | corresponding live sysctl value |
| `sysctl_net_ipv4_conf_all_accept_source_route` | corresponding live sysctl value |
| `sysctl_net_ipv4_conf_all_forwarding` | corresponding live sysctl value |
| `sysctl_net_ipv4_conf_all_log_martians` | corresponding live sysctl value |
| `sysctl_net_ipv4_conf_all_rp_filter` | corresponding live sysctl value |
| `sysctl_net_ipv4_conf_all_secure_redirects` | corresponding live sysctl value |
| `sysctl_net_ipv4_conf_default_forwarding` | corresponding live sysctl value |
| `sysctl_net_ipv4_conf_default_log_martians` | corresponding live sysctl value |
| `sysctl_net_ipv4_conf_default_rp_filter` | corresponding live sysctl value |
| `sysctl_net_ipv4_conf_default_secure_redirects` | corresponding live sysctl value |
| `sysctl_net_ipv4_icmp_echo_ignore_broadcasts` | Not checked; requires separate evaluation |
| `sysctl_net_ipv4_icmp_ignore_bogus_error_responses` | Not checked; requires separate evaluation |
| `sysctl_net_ipv4_ip_forward` | corresponding live sysctl value |
| `sysctl_net_ipv4_tcp_syncookies` | corresponding live sysctl value |
| `sysctl_net_ipv6_conf_all_accept_ra` | corresponding live sysctl value |
| `sysctl_net_ipv6_conf_all_accept_source_route` | Not checked; requires separate evaluation |
| `sysctl_net_ipv6_conf_all_forwarding` | corresponding live sysctl value |
| `sysctl_net_ipv6_conf_default_accept_ra` | corresponding live sysctl value |
| `sysctl_net_ipv6_conf_default_accept_source_route` | Not checked; requires separate evaluation |
| `sysctl_net_ipv6_conf_default_forwarding` | corresponding live sysctl value |
| `aide_build_database` | AIDE database present |
| `aide_check_audit_tools` | Not checked; requires separate evaluation |
| `aide_periodic_cron_checking` | AIDE cron file present (content not evaluated) |
| `file_at_allow_exists` | Not checked; requires separate evaluation |
| `file_cron_allow_exists` | Not checked; requires separate evaluation |
| `firewalld_loopback_traffic_trusted` | Not checked; requires separate evaluation |
| `package_aide_installed` | RPM aide |
| `package_cron_installed` | RPM cronie |
| `package_postfix_installed` | RPM postfix |
| `package_sequoia-sq_installed` | RPM sequoia-sq |
| `package_systemd-journal-remote_installed` | Not checked; requires separate evaluation |
| `service_bluetooth_disabled` | bluetooth.service and bluetooth.target are masked; `/etc/systemd/system/` aliases point at `/dev/null` |
| `service_crond_enabled` | crond enabled |
| `audit_rules_networkconfig_modification_etc_issue` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| `audit_rules_networkconfig_modification_etc_issue_net` | Prerequisite only: audit service, loaded rules, and immutable state; individual rule not checked |
| Login banner rules | 16 rules excluded in the tailoring; not evaluated |
| `journald_compress` | Not checked; requires separate evaluation |
| `journald_disable_forward_to_syslog` | Not checked; requires separate evaluation |
| `journald_storage` | Not checked; requires separate evaluation |
| `grub2_audit_argument` | running kernel cmdline audit=1 (persistent GRUB configuration not checked) |
| `grub2_audit_backlog_limit_argument` | running kernel cmdline audit_backlog_limit=8192 (persistent GRUB configuration not checked) |
| `grub2_password` | `/boot/grub2/user.cfg` exists mode 0600 with GRUB2_PASSWORD after first boot; SKIP until user-ready |

The excluded login banner rules are: `avalonos_banner_text_approved`, `avalonos_tuigreet_issue_banner`, `banner_etc_issue_cis`, `banner_etc_issue_net_cis`, `banner_etc_motd_cis`, `dconf_gnome_banner_enabled`, `dconf_gnome_login_banner_text`, `file_groupowner_etc_issue`, `file_groupowner_etc_issue_net`, `file_groupowner_etc_motd`, `file_owner_etc_issue`, `file_owner_etc_issue_net`, `file_owner_etc_motd`, `file_permissions_etc_issue`, `file_permissions_etc_issue_net`, `file_permissions_etc_motd`.

Additional checks without matching IDs in this list cover the other specified auditd.conf action, auditd and postfix enablement, disabled journal-remote and journal-upload units, dnf settings, some additional live sysctls, the AIDE cron file, and first-boot home init-file modes. A missing or uninspectable required setting fails; disabled units must report disabled or masked. This helper does not change settings, install packages, contact the network, or run oscap.

Run `testing/offline/greeter-args-gate.sh` as root in Fedora 44 to test the shipped tuigreet arguments and a conflicting-arguments control. Run `testing/offline/niri-validate-gate.sh` in Fedora 44 to validate the niri config and a malformed-config control. Both accept an optional path to the script or config under test.
