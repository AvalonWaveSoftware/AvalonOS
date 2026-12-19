#!/bin/bash
# P-M2-011: greetd cannot start with setup unfinished, even after failures.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
UNIT="$ROOT/overlay/usr/lib/systemd/system/avalonos-firstboot-user.service"
DROPIN="$ROOT/overlay/usr/lib/systemd/system/greetd.service.d/10-avalonos.conf"
ok=0 fail=0
pass() { echo "ok    $1"; ok=$((ok+1)); }
nok()  { echo "FAIL  $1"; fail=$((fail+1)); }

grep -q 'Before=greetd.service' "$UNIT" && pass 'firstboot Before=greetd.service' || nok 'firstboot Before=greetd.service'
grep -q 'StartLimitIntervalSec=0' "$UNIT" && pass 'firstboot StartLimitIntervalSec=0 (setup never gives up tty1)' || nok 'firstboot StartLimitIntervalSec=0'
if grep -qE 'StartLimitBurst=' "$UNIT"; then
    nok 'firstboot has no StartLimitBurst that can stop setup'
else
    pass 'firstboot has no StartLimitBurst that can stop setup'
fi
grep -q 'Restart=on-failure' "$UNIT" && pass 'firstboot Restart=on-failure' || nok 'firstboot Restart=on-failure'
grep -q 'ConditionPathExists=/var/lib/avalonos/user-ready' "$DROPIN" \
    && pass 'greetd is gated on the completion marker' \
    || nok 'greetd is gated on the completion marker'
grep -q 'After=avalonos-firstboot-user.service' "$DROPIN" \
    && pass 'greetd After=avalonos-firstboot-user.service' \
    || nok 'greetd After=avalonos-firstboot-user.service'
# A start-limit burst on greetd is fine; the condition is what blocks it.
if grep -q 'ConditionPathExists=/var/lib/avalonos/user-ready' "$DROPIN" \
        && grep -q 'StartLimitIntervalSec=0' "$UNIT"; then
    pass 'setup stays on tty1 and greetd cannot start unfinished'
else
    nok 'setup stays on tty1 and greetd cannot start unfinished'
fi

# Check the packaged integrity drop-in and recovery conflict tokens.
INTEGRITY="$ROOT/packaging/integrity/systemd"
TZ_GATE="$INTEGRITY/avalonos-firstboot-timezone.service.d/20-avalonos-gate.conf"
RECOVERY="$INTEGRITY/avalonos-hardening-recovery.service"
for directive in \
    'Requires=avalonos-hardening-verify.service' \
    'After=avalonos-hardening-verify.service' \
    'ConditionPathExists=/run/avalonos/hardening.verified'; do
    if [ -f "$TZ_GATE" ] && grep -Fxq "$directive" "$TZ_GATE"; then
        pass "timezone gate has $directive"
    else
        nok "timezone gate has $directive"
    fi
done
for service in avalonos-firstboot-timezone.service avalonos-firstboot-user.service; do
    if awk -v service="$service" '
        /^Conflicts=/ { sub(/^Conflicts=/, ""); for (i=1; i<=NF; i++) if ($i == service) found=1 }
        END { exit !found }' "$RECOVERY"; then
        pass "recovery conflicts with $service"
    else
        nok "recovery conflicts with $service"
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
