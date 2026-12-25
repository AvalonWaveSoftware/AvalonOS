#!/bin/bash
# Verify greetd, recovery, and integrity gating after moving user/timezone/GRUB setup
# from first-boot TTY1 units to Anaconda spokes + %post install-user-finalize.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DROPIN="$ROOT/overlay/usr/lib/systemd/system/greetd.service.d/10-avalonos.conf"
INTEGRITY="$ROOT/packaging/integrity/systemd"
RECOVERY="$INTEGRITY/avalonos-hardening-recovery.service"
ok=0 fail=0
pass() { echo "ok    $1"; ok=$((ok+1)); }
nok()  { echo "FAIL  $1"; fail=$((fail+1)); }

ini_has() {
    local file=$1 section=$2 key=$3 value=$4 mode=${5:-exact}
    [ -f "$file" ] && awk -v section="$section" -v key="$key" -v value="$value" -v mode="$mode" '
        /^[[:space:]]*[#;]/ { next }
        /^[[:space:]]*\[/ { line=$0; sub(/^[[:space:]]*\[/, "", line); sub(/\].*$/, "", line); active=(line == section); next }
        active && index($0, "=") { line=$0; name=line; sub(/=.*/, "", name); gsub(/^[[:space:]]+|[[:space:]]+$/, "", name)
            if (name != key) next
            sub(/^[^=]*=/, "", line); gsub(/^[[:space:]]+|[[:space:]]+$/, "", line)
            if (line == "") { found=0; next }
            if (mode == "exact" && line == value) found=1
            if (mode == "token") { n=split(line, parts, /[[:space:]]+/); for (i=1; i<=n; i++) if (parts[i] == value) found=1 }
        }
        END { exit !found }' "$file"
}

for removed in \
    "$ROOT/overlay/usr/lib/systemd/system/avalonos-firstboot-user.service" \
    "$ROOT/overlay/usr/lib/systemd/system/avalonos-firstboot-timezone.service" \
    "$ROOT/overlay/usr/libexec/avalonos/firstboot-timezone" \
    "$INTEGRITY/avalonos-firstboot-user.service.d/20-avalonos-gate.conf" \
    "$INTEGRITY/avalonos-firstboot-timezone.service.d/20-avalonos-gate.conf"; do
    if [ ! -e "$removed" ]; then
        pass "removed legacy firstboot artifact $(basename "$removed")"
    else
        nok "legacy firstboot artifact still present: $removed"
    fi
done

[ -x "$ROOT/overlay/usr/libexec/avalonos/install-user-finalize" ] \
    && pass 'install-user-finalize helper is present and executable' \
    || nok 'install-user-finalize helper missing or not executable'

ini_has "$DROPIN" Unit ConditionPathExists /var/lib/avalonos/user-ready \
    && pass 'greetd is gated on the user-ready completion marker' \
    || nok 'greetd is gated on the user-ready completion marker'

for service in greetd.service systemd-user-sessions.service; do
    gate="$INTEGRITY/$service.d/20-avalonos-gate.conf"
    if ini_has "$gate" Unit ConditionPathExists /run/avalonos/hardening.verified; then
        pass "$service gate has hardening condition"
    else
        nok "$service gate has hardening condition"
    fi
done

for service in avalonos-hardening-verify.service getty@tty1.service plymouth-quit-wait.service; do
    if ini_has "$RECOVERY" Unit After "$service" token; then
        pass "recovery After=$service"
    else
        nok "recovery After=$service"
    fi
done

for directive in Restart=on-failure RestartPreventExitStatus=78 \
    'ExecStartPre=-/usr/bin/plymouth quit --wait' TTYReset=yes TTYVHangup=yes TTYVTDisallocate=no; do
    if ini_has "$RECOVERY" Service "${directive%%=*}" "${directive#*=}"; then
        pass "recovery has $directive"
    else
        nok "recovery has $directive"
    fi
done

echo "firstboot-unit-test: $ok passed, $fail failed"
[ "$fail" -eq 0 ]
