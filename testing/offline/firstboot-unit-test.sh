#!/bin/bash
# P-M2-011: greetd cannot start with setup unfinished, even after failures.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
UNIT="$ROOT/overlay/usr/lib/systemd/system/avalonos-firstboot-user.service"
DROPIN="$ROOT/overlay/usr/lib/systemd/system/greetd.service.d/10-avalonos.conf"
ok=0 fail=0
pass() { echo "ok    $1"; ok=$((ok+1)); }
nok()  { echo "FAIL  $1"; fail=$((fail+1)); }

# Match exact values or whitespace-separated unit tokens in the named section.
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

grep -q 'Before=greetd.service' "$UNIT" && pass 'firstboot Before=greetd.service' || nok 'firstboot Before=greetd.service'
grep -q 'StartLimitIntervalSec=0' "$UNIT" && pass 'firstboot StartLimitIntervalSec=0 (setup never gives up tty1)' || nok 'firstboot StartLimitIntervalSec=0'
if grep -qE 'StartLimitBurst=' "$UNIT"; then
    nok 'firstboot has no StartLimitBurst that can stop setup'
else
    pass 'firstboot has no StartLimitBurst that can stop setup'
fi
grep -q 'Restart=on-failure' "$UNIT" && pass 'firstboot Restart=on-failure' || nok 'firstboot Restart=on-failure'
ini_has "$DROPIN" Unit ConditionPathExists /var/lib/avalonos/user-ready \
    && pass 'greetd is gated on the completion marker' \
    || nok 'greetd is gated on the completion marker'
ini_has "$DROPIN" Unit After avalonos-firstboot-user.service token \
    && pass 'greetd After=avalonos-firstboot-user.service' \
    || nok 'greetd After=avalonos-firstboot-user.service'
# A start-limit burst on greetd is fine; the condition is what blocks it.
if ini_has "$DROPIN" Unit ConditionPathExists /var/lib/avalonos/user-ready \
        && grep -q 'StartLimitIntervalSec=0' "$UNIT"; then
    pass 'setup stays on tty1 and greetd cannot start unfinished'
else
    nok 'setup stays on tty1 and greetd cannot start unfinished'
fi

# Check the packaged integrity drop-in and recovery conflict tokens.
INTEGRITY="$ROOT/packaging/integrity/systemd"
TZ_GATE="$INTEGRITY/avalonos-firstboot-timezone.service.d/20-avalonos-gate.conf"
RECOVERY="$INTEGRITY/avalonos-hardening-recovery.service"
for key in Requires After; do
    if ini_has "$TZ_GATE" Unit "$key" avalonos-hardening-verify.service token; then
        pass "timezone gate has $key=avalonos-hardening-verify.service"
    else
        nok "timezone gate has $key=avalonos-hardening-verify.service"
    fi
done
for service in avalonos-firstboot-timezone.service avalonos-firstboot-user.service systemd-user-sessions.service; do
    gate="$INTEGRITY/$service.d/20-avalonos-gate.conf"
    if ini_has "$gate" Unit ConditionPathExists /run/avalonos/hardening.verified; then
        pass "$service gate has hardening condition"
    else
        nok "$service gate has hardening condition"
    fi
done
for service in avalonos-firstboot-timezone.service avalonos-firstboot-user.service; do
    if ini_has "$RECOVERY" Unit Conflicts "$service" token; then
        pass "recovery conflicts with $service"
    else
        nok "recovery conflicts with $service"
    fi
done
for service in avalonos-hardening-verify.service getty@tty1.service plymouth-quit-wait.service \
    avalonos-firstboot-timezone.service avalonos-firstboot-user.service; do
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
integrity_files=$(awk '/^%files integrity([[:space:]]|$)/ {p=1; next} /^%files([[:space:]]|$)/ {p=0} p {print}' "$ROOT/packaging/rpm/avalonos.spec")
for entry in \
    '%dir %attr(0755,root,root) %{_unitdir}/avalonos-firstboot-timezone.service.d' \
    '%{_unitdir}/avalonos-firstboot-timezone.service.d/20-avalonos-gate.conf'; do
    if grep -Fxq "$entry" <<<"$integrity_files"; then
        pass "spec integrity files include $entry"
    else
        nok "spec integrity files include $entry"
    fi
done

echo "firstboot-unit-test: $ok passed, $fail failed"
[ "$fail" -eq 0 ]
