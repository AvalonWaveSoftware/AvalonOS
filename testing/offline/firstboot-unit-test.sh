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

echo "firstboot-unit-test: $ok passed, $fail failed"
[ "$fail" -eq 0 ]
