#!/usr/bin/env bash
# Read-only runtime QA checks. This does not run or prove an oscap evaluation.
# T1 (root password), T2 (Bluetooth mask), T3 (ten extra modules), and T4
# (GRUB password) are included. If first boot has not finished, T1/T4 are SKIP.
# Run as root on the booted installed system so audit and account state are visible.
set -u
ok=0 failed=0 skipped=0
pass() { printf 'ok    %s\n' "$1"; ((ok+=1)); }
fail() { printf 'FAIL  %s\n' "$1"; ((failed+=1)); }
skip() { printf 'SKIP  %s\n' "$1"; ((skipped+=1)); }
check() { local label=$1; shift; if "$@" >/dev/null 2>&1; then pass "$label"; else fail "$label"; fi; }
setting() { local file=$1 key=$2 value=$3; awk -v k="$key" -v v="$value" 'BEGIN{IGNORECASE=1} /^[[:space:]]*[#;]/ {next} {line=$0; sub(/[[:space:]]*[#;].*$/, "", line); split(line,a,"="); gsub(/^[[:space:]]+|[[:space:]]+$/, "", a[1]); gsub(/^[[:space:]]+|[[:space:]]+$/, "", a[2]); if(tolower(a[1])==tolower(k)){found=1; actual=a[2]}} END{exit !(found && actual==v)}' "$file"; }
check 'running as root (required to inspect audit and account state)' test "$(id -u)" -eq 0
for unit in auditd.service crond.service postfix.service; do
  check "$unit enabled" systemctl is-enabled --quiet "$unit"
done
check 'auditd.service running' systemctl is-active --quiet auditd.service
for unit in systemd-journal-remote.socket systemd-journal-remote.service systemd-journal-upload.service; do
  # Only explicit disabled/masked states establish that the unit is disabled.
  state=$(systemctl is-enabled "$unit" 2>/dev/null || :)
  case "$state" in disabled|masked|masked-runtime) pass "$unit disabled" ;; *) fail "$unit disabled (state: ${state:-unknown})" ;; esac
done
check 'audit rules source directory contains rules' bash -c 'compgen -G "/etc/audit/rules.d/*.rules" >/dev/null'
check 'augenrules available' command -v augenrules
rules=$(auditctl -l 2>/dev/null) && [[ -n $rules && $rules != 'No rules' ]] && pass 'audit rules loaded' || fail 'audit rules loaded'
status=$(auditctl -s 2>/dev/null || :)
if [[ $status =~ (^|$'\n')enabled[[:space:]]+2($|$'\n') ]]; then pass 'audit rules immutable (enabled 2)'; else fail 'audit rules immutable (enabled 2)'; fi
for pair in 'max_log_file_action keep_logs' 'space_left_action email' 'disk_full_action single' 'admin_space_left_action single' 'disk_error_action syslog' 'action_mail_acct root'; do
  read -r key value <<< "$pair"; check "auditd.conf $key=$value" setting /etc/audit/auditd.conf "$key" "$value"
done
for pair in 'kernel.yama.ptrace_scope 1' 'kernel.kptr_restrict 1' 'kernel.dmesg_restrict 1' 'kernel.randomize_va_space 2' 'fs.suid_dumpable 0' 'net.ipv4.ip_forward 0' 'net.ipv4.conf.all.forwarding 0' 'net.ipv4.conf.default.forwarding 0' 'net.ipv4.conf.all.rp_filter 1' 'net.ipv4.conf.default.rp_filter 1' 'net.ipv4.conf.all.accept_source_route 0' 'net.ipv4.conf.default.accept_source_route 0' 'net.ipv4.conf.all.secure_redirects 0' 'net.ipv4.conf.default.secure_redirects 0' 'net.ipv4.conf.all.log_martians 1' 'net.ipv4.conf.default.log_martians 1' 'net.ipv4.tcp_syncookies 1' 'net.ipv6.conf.all.accept_ra 0' 'net.ipv6.conf.default.accept_ra 0' 'net.ipv6.conf.all.forwarding 0' 'net.ipv6.conf.default.forwarding 0'; do
  read -r key value <<< "$pair"; actual=$(sysctl -n "$key" 2>/dev/null || :); if [[ $actual == "$value" ]]; then pass "sysctl $key=$value"; else fail "sysctl $key=$value (actual: ${actual:-unavailable})"; fi
done
# Loadable modules must be blacklisted, install-blocked, not in /proc/modules,
# and absent from /sys/module. Fedora 44 builds can in (CONFIG_CAN=y), so
# /sys/module/can exists even though it cannot be unloaded; treat a builtin as
# blocked when the same modprobe directives are present and it is not loaded
# as a module.
is_builtin_module() {
  local normalized=$1 kver builtin
  kver=$(uname -r 2>/dev/null || :)
  for builtin in /lib/modules/$kver/modules.builtin /usr/lib/modules/$kver/modules.builtin; do
    [[ -f $builtin ]] || continue
    awk -v m="$normalized" '
      {
        n=$0
        sub(/^.*\//,"",n)
        sub(/\.ko(\.([^/])+)?$/,"",n)
        gsub(/-/, "_", n)
        if (n==m) { found=1 }
      }
      END { exit !found }
    ' "$builtin" && return 0
  done
  return 1
}
for module in usb-storage squashfs udf hfs hfsplus overlay atm can cramfs dccp firewire-core freevxfs jffs2 rds sctp tipc; do
  normalized=${module//-/_}
  config=$(modprobe -c 2>/dev/null || :)
  if awk -v m="$normalized" '$1=="blacklist" {gsub(/-/,"_",$2); if($2==m) found=1} END{exit !found}' <<< "$config" &&
     awk -v m="$normalized" '$1=="install" {gsub(/-/,"_",$2); if($2==m && ($3=="/bin/false" || $3=="/usr/bin/false") && NF==3) found=1} END{exit !found}' <<< "$config" &&
     ! awk -v m="$normalized" '$1==m {found=1} END{exit !found}' /proc/modules 2>/dev/null &&
     { [[ ! -d /sys/module/$normalized ]] || is_builtin_module "$normalized"; }; then
    pass "module $module blocked and not loaded"
  else
    fail "module $module blocked and not loaded"
  fi
done
cmdline=$(cat /proc/cmdline 2>/dev/null || :)
for arg in audit=1 audit_backlog_limit=8192; do
  if [[ " $cmdline " == *" $arg "* ]]; then pass "kernel cmdline $arg"; else fail "kernel cmdline $arg"; fi
done
for pkg in aide cronie postfix sequoia-sq; do check "package $pkg installed" rpm -q "$pkg"; done
check 'AIDE cron entry present' test -s /etc/cron.d/aide
check 'AIDE database present' test -s /var/lib/aide/aide.db.gz
check 'dnf gpgcheck=1' setting /etc/dnf/dnf.conf gpgcheck 1
check 'dnf install_weak_deps=0' setting /etc/dnf/dnf.conf install_weak_deps 0
# First-boot users: local, non-system accounts with a real home and login shell.
users=0
while IFS=: read -r name _ uid _ _ home shell; do
  [[ $uid =~ ^[0-9]+$ ]] || continue
  (( uid >= 1000 && uid < 60000 )) || continue
  case "$shell" in */nologin|*/false|'') continue ;; esac
  ((users+=1))
  min=$(chage -l "$name" 2>/dev/null | awk -F: '/Minimum number of days between password change/ {gsub(/^[[:space:]]+|[[:space:]]+$/, "", $2); print $2}')
  if [[ $min == 1 ]]; then pass "user $name minimum password age 1"; else fail "user $name minimum password age 1"; fi
  if [[ ! -d $home ]]; then fail "user $name home exists"; continue; fi
  bad=0
  while IFS= read -r -d '' path; do
    base=${path##*/}; [[ $base =~ ^\.[[:alnum:]_\ -]+$ ]] || continue
    mode=$(stat -c '%a' "$path" 2>/dev/null) || { bad=1; continue; }
    if [[ -d $path && ! -L $path ]]; then (( (8#$mode & 0777) == 0700 )) || bad=1
    elif [[ -f $path && ! -L $path ]]; then (( (8#$mode & 0037) == 0 )) || bad=1
    fi
  done < <(find "$home" -mindepth 1 -maxdepth 1 \( -type f -o -type d \) -print0 2>/dev/null)
  if (( bad == 0 )); then pass "user $name home init-file modes"; else fail "user $name home init-file modes"; fi
done < /etc/passwd
if (( users == 0 )); then skip 'first-boot user password age and home init-file modes (no non-root user yet)'; fi
# T2: mask must survive a bluez upgrade.
for unit in bluetooth.service bluetooth.target; do
  state=$(systemctl is-enabled "$unit" 2>/dev/null || :)
  if [[ $state == masked || $state == masked-runtime ]]; then pass "$unit masked"; else fail "$unit masked (state: ${state:-unknown})"; fi
  link=/etc/systemd/system/$unit
  if [[ -L $link && $(readlink "$link") == /dev/null ]]; then pass "$unit mask alias -> /dev/null"; else fail "$unit mask alias -> /dev/null"; fi
done
# T1 / T4: only required after first-boot completion (the user-ready marker).
flag=/var/lib/avalonos/user-ready
if [[ -e $flag ]]; then
  status=$(passwd -S root 2>/dev/null || :)
  if [[ $status == *' P '* || $status == $'root P'* || $status =~ ^root[[:space:]]+P ]]; then
    pass 'root password is configured (T1)'
  else
    fail "root password is configured (T1) (passwd -S: ${status:-unavailable})"
  fi
  # P-H2-011: Fedora unified GRUB reads /boot/grub2/user.cfg on BIOS and UEFI.
  # Do not require a copy on the vfat ESP (mode 0600 is not honored there).
  bios=/boot/grub2/user.cfg
  check_user_cfg() {
    local path=$1 label=$2
    if [[ ! -f $path ]]; then fail "$label exists mode 0600 with GRUB2_PASSWORD"; return; fi
    mode=$(stat -c '%a' "$path" 2>/dev/null || :)
    if [[ $mode == 600 ]] && grep -Eq '^GRUB2_PASSWORD=grub\.pbkdf2\.sha512\.' "$path"; then
      pass "$label exists mode 0600 with GRUB2_PASSWORD"
    else
      fail "$label exists mode 0600 with GRUB2_PASSWORD"
    fi
  }
  check_user_cfg "$bios" '/boot/grub2/user.cfg (T4)'
else
  skip 'T1 root password (first boot has not finished)'
  skip 'T4 GRUB password (first boot has not finished)'
fi
printf 'scap-runtime-check: %d ok, %d failed, %d skipped\n' "$ok" "$failed" "$skipped"
(( failed == 0 ))
