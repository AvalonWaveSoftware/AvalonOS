#!/usr/bin/env bash
# Offline checks for the CIS Workstation L2 decision-free (a) fixes.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ok=0
fail=0
ok()  { echo "ok    $*"; ok=$((ok+1)); }
nok() { echo "FAIL  $*"; fail=$((fail+1)); }
check() { if "$@"; then ok "$*"; else nok "$*"; fi; }

mod="$ROOT/overlay/etc/modprobe.d/avalonos-cis.conf"
for m in usb-storage squashfs udf hfs hfsplus overlay; do
    grep -q "install $m /bin/false" "$mod" && grep -q "blacklist $m" "$mod" \
        && ok "D1-D4 modprobe blocks $m" || nok "D1-D4 modprobe blocks $m"
done
# T3 shipped (Master Chief, 2026-11-29 10:20 AM CT: block all 10 modules)
extra="$ROOT/overlay/etc/modprobe.d/avalonos-cis-extra.conf"
[ -f "$extra" ] && ok "T3 extra modules shipped in overlay" || nok "T3 extra modules shipped in overlay"
grep -q 'avalonos-cis-extra.conf' "$ROOT/packaging/overlay.manifest" \
    && ok "T3 extra modules listed in overlay.manifest" || nok "T3 extra modules listed in overlay.manifest"
for m in atm can cramfs dccp firewire-core freevxfs jffs2 rds sctp tipc; do
    grep -q "install $m /bin/false" "$extra" && grep -q "blacklist $m" "$extra" \
        && ok "T3 shipped $m" || nok "T3 shipped $m"
    if grep -q "install $m " "$mod"; then nok "T3 $m must stay in cis-extra.conf, not cis.conf"; else ok "T3 $m not mixed into D1-D4 cis.conf"; fi
done

# kmod processes drop-ins by basename; reject a competing packaged install
# command as well as a missing exact block. Check all standard overlay locations.
if python3 - "$ROOT/overlay" <<'PYTEST'
import pathlib, sys
root = pathlib.Path(sys.argv[1])
files = sorted((p for d in ('etc/modprobe.d', 'run/modprobe.d', 'usr/local/lib/modprobe.d', 'usr/lib/modprobe.d', 'lib/modprobe.d')
                for p in (root / d).glob('*.conf')), key=lambda p: p.name)
installs, blacklists = [], []
for p in files:
    for line in p.read_text().splitlines():
        fields = line.split('#', 1)[0].split()
        if len(fields) >= 2 and fields[1].replace('-', '_') == 'can':
            if fields[0] == 'install': installs.append((p, fields))
            if fields[0] == 'blacklist': blacklists.append((p, fields))
sys.exit(not (len(installs) == 1 and installs[0][1] in (['install', 'can', '/bin/false'], ['install', 'can', '/usr/bin/false'])
              and any(fields == ['blacklist', 'can'] for _, fields in blacklists)))
PYTEST
then ok "can has one effective packaged install block and blacklist"; else nok "can has one effective packaged install block and blacklist"; fi

sys="$ROOT/overlay/etc/sysctl.d/99-avalonos-cis.conf"
sysname=${sys##*/}
if [[ "$sysname" > 50-coredump.conf && "$sysname" > 50-default.conf && "$sysname" == 99-* ]]; then
    ok "sysctl filename sorts after Fedora defaults"
else
    nok "sysctl filename sorts after Fedora defaults"
fi
for kv in 'kernel.yama.ptrace_scope = 1' 'net.ipv4.conf.all.rp_filter = 1' \
          'net.ipv4.conf.default.rp_filter = 1' 'net.ipv6.conf.all.accept_ra = 0' \
          'net.ipv6.conf.default.accept_ra = 0' 'fs.suid_dumpable = 0' \
          'net.ipv4.ip_forward = 0' 'kernel.kptr_restrict = 1'; do
    grep -qF "$kv" "$sys" && ok "sysctl $kv" || nok "sysctl $kv"
done

grep -q 'Storage=none' "$ROOT/overlay/etc/systemd/coredump.conf.d/50-avalonos-cis.conf" \
    && grep -q 'ProcessSizeMax=0' "$ROOT/overlay/etc/systemd/coredump.conf.d/50-avalonos-cis.conf" \
    && ok "D11 coredump drop-in" || nok "D11 coredump drop-in"
grep -Fq -- '* hard core 0' "$ROOT/overlay/etc/security/limits.d/50-avalonos-cis.conf" \
    && ok "D11 limits core 0" || nok "D11 limits core 0"

grep -Eq '^typeset -xr TMOUT=900$' "$ROOT/overlay/etc/profile.d/avalonos-tmout.sh" \
    && ok "D8 TMOUT=900" || nok "D8 TMOUT=900"

grep -q 'Storage=persistent' "$ROOT/overlay/etc/systemd/journald.conf.d/50-avalonos-cis.conf" \
    && grep -q 'Compress=yes' "$ROOT/overlay/etc/systemd/journald.conf.d/50-avalonos-cis.conf" \
    && grep -q 'ForwardToSyslog=no' "$ROOT/overlay/etc/systemd/journald.conf.d/50-avalonos-cis.conf" \
    && ok "journald drop-in" || nok "journald drop-in"

sud="$ROOT/overlay/etc/sudoers.d/50-avalonos-cis"
grep -q 'use_pty' "$sud" && grep -q 'logfile="/var/log/sudo.log"' "$sud" \
    && grep -q 'timestamp_timeout=15' "$sud" && ok "sudoers CIS" || nok "sudoers CIS"
grep -Fxq -- '%attr(0440,root,root) %config(noreplace) %{_sysconfdir}/sudoers.d/50-avalonos-cis' "$ROOT/packaging/rpm/avalonos.spec" && ok "sudoers package mode 0440" || nok "sudoers package mode 0440"

grep -q 'minlen = 14' "$ROOT/overlay/etc/security/pwquality.conf.d/50-avalonos.conf" \
    && grep -q 'difok = 2' "$ROOT/overlay/etc/security/pwquality.conf.d/50-avalonos.conf" \
    && grep -q 'enforce_for_root' "$ROOT/overlay/etc/security/pwquality.conf.d/50-avalonos.conf" \
    && ok "pwquality" || nok "pwquality"

tmpl="$ROOT/overlay/usr/share/avalonos/cis"
grep -q 'deny = 5' "$tmpl/faillock.conf" && grep -q 'unlock_time = 900' "$tmpl/faillock.conf" \
    && grep -q 'even_deny_root' "$tmpl/faillock.conf" && grep -q 'root_unlock_time = 60' "$tmpl/faillock.conf" \
    && ok "faillock template" || nok "faillock template"
grep -q 'remember = 24' "$tmpl/pwhistory.conf" && ok "pwhistory template" || nok "pwhistory template"
grep -q 'max_log_file_action = keep_logs' "$tmpl/auditd.conf" \
    && grep -q 'space_left_action = email' "$tmpl/auditd.conf" \
    && grep -q 'disk_full_action = single' "$tmpl/auditd.conf" \
    && grep -q 'admin_space_left_action = single' "$tmpl/auditd.conf" \
    && grep -q 'disk_error_action = syslog' "$tmpl/auditd.conf" \
    && grep -Eq '^[[:space:]]*action_mail_acct[[:space:]]*=[[:space:]]*root[[:space:]]*$' "$tmpl/auditd.conf" \
    && ! grep -q 'T6-PLACEHOLDER' "$tmpl/auditd.conf" \
    && ok "auditd.conf template (T6 root)" || nok "auditd.conf template"

# D4 storage
grep -q 'fuse-overlayfs' "$ROOT/overlay/etc/containers/storage.conf.d/50-avalonos-cis.conf" \
    && ok "D4 fuse-overlayfs storage drop-in" || nok "D4 fuse-overlayfs storage drop-in"

# crypto modules
for m in NO-SSHCBC NO-SSHWEAKCIPHERS NO-SSHWEAKMACS NO-WEAKMAC; do
    [ -f "$ROOT/overlay/etc/crypto-policies/policies/modules/$m.pmod" ] \
        && ok "crypto module $m" || nok "crypto module $m"
done

# Login banner removal
[ ! -e "$ROOT/overlay/usr/share/avalonos/banner.txt" ] && ok "no banner.txt in overlay" || nok "no banner.txt in overlay"
[ ! -e "$ROOT/overlay/usr/libexec/avalonos/cis-install-banner" ] && ok "no cis-install-banner in overlay" || nok "no cis-install-banner in overlay"
spec="$ROOT/packaging/rpm/avalonos.spec"
# Historical changelog entries describe the removed files; check active spec content.
if ! sed '/^%changelog/,$d' "$spec" | grep -qE 'cis-install-banner|banner\.txt|%transfiletriggerin.* /etc/issue'; then
    ok "spec has no banner installation or issue trigger"
else
    nok "spec has no banner installation or issue trigger"
fi
greeter="$ROOT/overlay/usr/bin/avalonos-greeter"
grep -Eq '^[[:space:]]*--greeting '\''AvalonOS'\''[[:space:]]*\\[[:space:]]*$' "$greeter" && ok "tuigreet --greeting" || nok "tuigreet --greeting"
if grep -qE '^[[:space:]]*--issue([[:space:]\\]|$)' "$greeter"; then
    nok "tuigreet --issue argument absent"
else
    ok "tuigreet --issue argument absent"
fi
tailoring="$ROOT/packaging/rpm/scap-l2/avalonos-workstation-l2-tailoring.xml"
for rule in avalonos_banner_text_approved \
    avalonos_tuigreet_issue_banner \
    banner_etc_issue_cis \
    banner_etc_issue_net_cis \
    banner_etc_motd_cis \
    dconf_gnome_banner_enabled \
    dconf_gnome_login_banner_text \
    file_groupowner_etc_issue \
    file_groupowner_etc_issue_net \
    file_groupowner_etc_motd \
    file_owner_etc_issue \
    file_owner_etc_issue_net \
    file_owner_etc_motd \
    file_permissions_etc_issue \
    file_permissions_etc_issue_net \
    file_permissions_etc_motd; do
    grep -qF "<xccdf-1.2:select idref=\"xccdf_org.ssgproject.content_rule_${rule}\" selected=\"false\" />" "$tailoring" \
        && ok "banner rule $rule deselected" || nok "banner rule $rule deselected"
done
if grep -q 'cis_banner_text' "$tailoring"; then nok "cis_banner_text absent"; else ok "cis_banner_text absent"; fi
for rule in accounts_maximum_age_login_defs accounts_password_pam_minclass \
    accounts_password_set_max_life_existing service_systemd-journal-upload_enabled; do
    grep -qF "<xccdf-1.2:select idref=\"xccdf_org.ssgproject.content_rule_${rule}\" selected=\"false\" />" "$tailoring" \
        && ok "waiver $rule deselected" || nok "waiver $rule deselected"
done

# audit rules
rd="$ROOT/overlay/etc/audit/rules.d"
grep -qE '^[[:space:]]*-c[[:space:]]*$' "$rd/01-initialize.rules" && ok "audit -c first" || nok "audit -c first"
grep -qE '^[[:space:]]*-e[[:space:]]+2[[:space:]]*$' "$rd/99-finalize.rules" && ok "audit -e 2 last file" || nok "audit -e 2 last file"
# -e 2 must not appear in earlier files
if grep -lE '^[[:space:]]*-e[[:space:]]+' "$rd"/*.rules | grep -v '99-finalize.rules' >/dev/null; then
    nok "only 99-finalize.rules may contain -e"
else
    ok "only 99-finalize.rules contains -e"
fi
grep -q 'chmod' "$rd/10-perm-mod.rules" && grep -q 'fchmodat2' "$rd/10-perm-mod.rules" \
    && ok "perm_mod syscalls" || nok "perm_mod syscalls"
grep -q 'unlinkat' "$rd/10-delete.rules" && ok "delete syscalls" || nok "delete syscalls"
grep -q 'exit=-EACCES' "$rd/10-access.rules" && grep -q 'exit=-EPERM' "$rd/10-access.rules" \
    && ok "access EACCES/EPERM" || nok "access EACCES/EPERM"
grep -q 'init_module' "$rd/10-modules.rules" && grep -q 'query_module' "$rd/10-modules.rules" \
    && ok "module syscalls" || nok "module syscalls"
grep -q 'euid!=uid' "$rd/10-suid-execve.rules" && ok "suid execve" || nok "suid execve"
grep -q -- '-w /etc/issue ' "$rd/20-watches.rules" && grep -q -- '-w /var/log/sudo.log ' "$rd/20-watches.rules" \
    && grep -q -- '-w /var/run/faillock ' "$rd/20-watches.rules" && ok "key file watches" || nok "key file watches"
grep -q -- '-F path=/usr/bin/chacl' "$rd/30-privileged-fixed.rules" \
    && grep -q -- '-F path=/usr/sbin/usermod' "$rd/30-privileged-fixed.rules" \
    && ok "fixed privileged paths" || nok "fixed privileged paths"
for f in "$rd"/*.rules; do
    entry="%attr(0600,root,root) %config(noreplace) %{_sysconfdir}/audit/rules.d/$(basename "$f")"
    grep -Fxq -- "$entry" "$ROOT/packaging/rpm/avalonos.spec" && ok "package mode 0600 $(basename "$f")" || nok "package mode 0600 $(basename "$f")"
done

# packages / kickstart: add CIS pkgs, do not add ssh server, do not change bluetooth
inc="$ROOT/kickstart/packages.inc"
for p in audit aide cronie cronie-anacron postfix systemd-journal-remote sequoia-sq fuse-overlayfs firewalld authselect crypto-policies-scripts openscap-scanner avalonos-scap-l2; do
    grep -qx "$p" "$inc" && ok "packages.inc $p" || nok "packages.inc $p"
done
grep -qx '\-openssh-server' "$inc" && ok "openssh-server still excluded" || nok "openssh-server still excluded"
grep -qx 'bluez' "$inc" && grep -qx 'blueman' "$inc" && ok "bluez/blueman still listed" || nok "bluez/blueman still listed"
ks="$ROOT/kickstart/AvalonOS.ks"
grep -q 'cis-apply' "$ks" && ok "kickstart calls cis-apply" || nok "kickstart calls cis-apply"
grep -q 'install avalonos avalonos-scap-l2' "$ks" && ok "kickstart %post installs avalonos-scap-l2" || nok "kickstart %post installs avalonos-scap-l2"
grep -q 'avalonos-scap-l2.spec' "$ROOT/scripts/build-rpms.sh" && ok "build-rpms.sh builds avalonos-scap-l2" || nok "build-rpms.sh builds avalonos-scap-l2"
if awk '/^%package /{exit} /^Requires:.*avalonos-scap-l2/{f=1} END{exit !f}' "$ROOT/packaging/rpm/avalonos.spec"; then
    nok "avalonos meta package must not Require avalonos-scap-l2 (users can remove it)"
else
    ok "avalonos meta package does not Require avalonos-scap-l2"
fi
grep -q 'aide --init' "$ks" && ok "kickstart aide --init" || nok "kickstart aide --init"
# T2: still disabled in services=, and masked in %post plus overlay aliases
grep -E -- '--disabled=[^[:space:]]*bluetooth' "$ks" >/dev/null && ok "kickstart still disables bluetooth" || nok "kickstart still disables bluetooth"
grep -E 'systemctl[[:space:]]+mask[[:space:]].*bluetooth.service' "$ks" >/dev/null \
    && grep -E 'systemctl[[:space:]]+mask[[:space:]].*bluetooth.target' "$ks" >/dev/null \
    && ok "kickstart masks bluetooth.service and bluetooth.target" || nok "kickstart masks bluetooth.service and bluetooth.target"
for unit in bluetooth.service bluetooth.target; do
    link="$ROOT/overlay/etc/systemd/system/$unit"
    [ -L "$link" ] && [ "$(readlink "$link")" = /dev/null ] && ok "overlay masks $unit" || nok "overlay masks $unit"
done
for unit in systemd-journal-remote.service systemd-journal-remote.socket systemd-journal-upload.service; do
    link="$ROOT/overlay/etc/systemd/system/$unit"
    [ -L "$link" ] && [ "$(readlink "$link")" = /dev/null ] \
        && grep -Fq "%{_sysconfdir}/systemd/system/$unit" "$ROOT/packaging/rpm/avalonos.spec" \
        && ok "packaged overlay masks $unit" || nok "packaged overlay masks $unit"
done
# T1/T4 implemented in first-boot TUI (stdin secrets, fail-safe)
if grep -q 'chpasswd", "-c", "YESCRYPT"' "$ROOT/overlay/usr/bin/avalonos-make-user" \
   && grep -q 'set_root_password' "$ROOT/overlay/usr/bin/avalonos-make-user"; then
    ok "make-user implements T1 root password via chpasswd -c YESCRYPT"
else
    nok "make-user implements T1 root password via chpasswd -c YESCRYPT"
fi
if grep -q 'grub2-mkpasswd-pbkdf2' "$ROOT/overlay/usr/bin/avalonos-make-user" \
   && grep -q 'start_new_session=True' "$ROOT/overlay/usr/bin/avalonos-make-user"; then
    ok "make-user implements T4 GRUB password via stdin (no tty getpass)"
else
    nok "make-user implements T4 GRUB password via stdin (no tty getpass)"
fi
if grep -q 'root stays locked' "$ROOT/overlay/usr/bin/avalonos-make-user" \
   && grep -q 'This replaces the' "$ROOT/overlay/usr/bin/avalonos-make-user"; then
    ok "make-user flags the T1 change from root-locked"
else
    nok "make-user flags the T1 change from root-locked"
fi

# BOOTARGS
for f in kickstart/avalonos-diskpick.sh kickstart/avalonos-erase-all-pre.sh scripts/render-kickstart.sh; do
    grep -q "audit=1 audit_backlog_limit=8192" "$ROOT/$f" && ok "BOOTARGS audit in $f" || nok "BOOTARGS audit in $f"
    grep -q "rhgb quiet" "$ROOT/$f" && ok "BOOTARGS keeps rhgb quiet in $f" || nok "BOOTARGS keeps rhgb quiet in $f"
done

# greeter still has --remember (D10)
grep -q -- '--remember' "$ROOT/overlay/usr/bin/avalonos-greeter" && ok "D10 tuigreet --remember kept" || nok "D10 tuigreet --remember kept"

# make-user helpers
grep -q 'def harden_home_init_files' "$ROOT/overlay/usr/bin/avalonos-make-user" && ok "make-user harden_home_init_files" || nok "make-user harden_home_init_files"
grep -q 'chage", "-m", "1"' "$ROOT/overlay/usr/bin/avalonos-make-user" && ok "make-user chage -m 1" || nok "make-user chage -m 1"

# cis-apply does the right things and not the forbidden ones
ap="$ROOT/overlay/usr/libexec/avalonos/cis-apply"
bash -n "$ap" && ok "cis-apply bash -n" || nok "cis-apply bash -n"
bash -n "$ROOT/overlay/usr/libexec/avalonos/avalonos-audit-refresh" && ok "audit-refresh bash -n" || nok "audit-refresh bash -n"
grep -q 'create-profile avalonos -b local' "$ap" && ok "cis-apply creates custom/avalonos from local" || nok "cis-apply creates custom/avalonos from local"
grep -q 'authselect select custom/avalonos with-faillock with-pwhistory' "$ap" && ok "cis-apply authselect custom/avalonos" || nok "cis-apply authselect custom/avalonos"
grep -q 'sed -i --follow-symlinks' "$ap" && ok "cis-apply nullok uses --follow-symlinks" || nok "cis-apply nullok uses --follow-symlinks"
grep -qE 's/\^\(\[\^#\]\*\\bumask\)' "$ap" || grep -q 's/^([^#]*\bumask)' "$ap" && ok "cis-apply umask uses SSG form" || nok "cis-apply umask uses SSG form"

grep -q 'gpgcheck=1' "$ap" && grep -q 'install_weak_deps=0' "$ap" && ok "cis-apply dnf.conf keys" || nok "cis-apply dnf.conf keys"
grep -q 'update-crypto-policies --set DEFAULT:NO-SSHCBC:NO-SSHWEAKCIPHERS:NO-SSHWEAKMACS:NO-WEAKMAC' "$ap" && ok "cis-apply crypto policy" || nok "cis-apply crypto policy"
grep -q 'groupadd -r cis' "$ap" && ok "cis-apply group cis" || nok "cis-apply group cis"
# Comments may mention the out-of-scope items; commands must not change them.
if grep -E '^[^#]*(systemctl[[:space:]].*bluetooth|grub2-setpassword|chpasswd[[:space:]].*root)' "$ap"; then
    nok "cis-apply must not change bluetooth, GRUB password, or root password"
else
    ok "cis-apply avoids T1/T2/T4"
fi
if grep -E '^[^#]*(enable[[:space:]].*sshd|dnf[[:space:]].*openssh-server|[[:space:]]openssh-server)' "$ap"; then
    nok "cis-apply must not enable or install ssh"
else
    ok "cis-apply does not enable ssh"
fi

# T3 extra conf is packaged next to the D1-D4 conf
if grep -q '%config(noreplace) %{_sysconfdir}/modprobe.d/avalonos-cis-extra.conf' "$ROOT/packaging/rpm/avalonos.spec"; then
    ok "spec packages T3 extra modules"
else
    nok "spec packages T3 extra modules"
fi
grep -q '%package cis' "$ROOT/packaging/rpm/avalonos.spec" && grep -q '^Version:[[:space:]]*0\.4\.6' "$ROOT/packaging/rpm/avalonos.spec" \
    && ok "avalonos-cis subpackage and product 0.4.6" || nok "avalonos-cis subpackage and product 0.4.6"

# preset cannot mask; aliases are in the overlay. Do not enable bluetooth.
if grep -E '^[[:space:]]*(enable|disable)[[:space:]].*bluetooth' "$ROOT/packaging/rpm/80-avalonos.preset"; then
    nok "preset must not enable or disable bluetooth"
else
    ok "preset does not enable or disable bluetooth"
fi
grep -q '/etc/systemd/system/' "$ROOT/packaging/rpm/80-avalonos.preset" \
    && ok "preset comments point at shipped Bluetooth mask aliases" || nok "preset comments point at shipped Bluetooth mask aliases"

# P-L21-011: audit-refresh runs before auditd and again after package changes.
# Exercise the actual fixed-path matcher against a complete rule line.
matcher=$(sed -n '/^already() {$/,/^}$/p' "$ROOT/overlay/usr/libexec/avalonos/avalonos-audit-refresh")
if ( FIXED="$rd/30-privileged-fixed.rules"; eval "$matcher"; already /usr/bin/chacl; ! already /usr/bin/chac ); then
    ok "audit-refresh recognizes complete fixed rule paths"
else
    nok "audit-refresh recognizes complete fixed rule paths"
fi
if grep -q '^DefaultDependencies=no$' "$ROOT/overlay/usr/lib/systemd/system/avalonos-audit-refresh.service"; then
    ok "audit-refresh avoids default ordering after basic.target"
else
    nok "audit-refresh avoids default ordering after basic.target"
fi
if grep -q 'Before=auditd.service' "$ROOT/overlay/usr/lib/systemd/system/avalonos-audit-refresh.service"; then
    ok "audit-refresh.service is Before=auditd.service"
else
    nok "audit-refresh.service is Before=auditd.service"
fi
if grep -q '%posttrans cis' "$ROOT/packaging/rpm/avalonos.spec" \
        && grep -q 'avalonos-audit-refresh' "$ROOT/packaging/rpm/avalonos.spec" \
        && grep -q '%transfiletriggerin cis -- /usr/bin' "$ROOT/packaging/rpm/avalonos.spec"; then
    ok "audit-refresh re-runs in %posttrans and a setuid-path file trigger"
else
    nok "audit-refresh re-runs in %posttrans and a setuid-path file trigger"
fi
if grep -q 'av_audit_local_roots' "$ROOT/overlay/usr/libexec/avalonos/avalonos-audit-refresh"; then
    ok "audit-refresh scans local mounts, not only a fixed path list"
else
    nok "audit-refresh scans local mounts, not only a fixed path list"
fi

# P-I36-011: cis-apply failures are logged, not swallowed silently; dnf keys in [main].
if grep -q 'cis-apply failed; see /var/log/avalonos-cis.log' "$ROOT/packaging/rpm/avalonos.spec" \
        && ! grep -q 'cis-apply || :' "$ROOT/packaging/rpm/avalonos.spec"; then
    ok "cis %post logs cis-apply failures (no silent || :)"
else
    nok "cis %post logs cis-apply failures (no silent || :)"
fi
if grep -q 'av_dnf_main_has' "$ROOT/overlay/usr/libexec/avalonos/cis-apply"; then
    ok "cis-apply dnf.conf checks are limited to [main]"
else
    nok "cis-apply dnf.conf checks are limited to [main]"
fi

echo "scap-cis-test: $ok ok, $fail failed"
exit $(( fail == 0 ? 0 : 1 ))
