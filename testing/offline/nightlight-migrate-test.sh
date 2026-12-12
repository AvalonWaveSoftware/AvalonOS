#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
helper=${NIGHTLIGHT_MIGRATE_BIN:-$root/overlay/usr/libexec/avalonos/nightlight-migrate}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/systemd"
export PATH="$tmp/bin:$PATH" TEST_STATES="$tmp/states" TEST_LOG="$tmp/log" TEST_ALL_LOG="$tmp/all-log" TEST_USERS="$tmp/users"
export AVALONOS_NIGHTLIGHT_MIGRATE_SYSTEMD_DIR="$tmp/systemd"
export AVALONOS_NIGHTLIGHT_MIGRATE_LOGINCTL="$tmp/bin/loginctl"
export AVALONOS_NIGHTLIGHT_MIGRATE_SYSTEMCTL="$tmp/bin/systemctl"
real_timeout=
for candidate in /usr/bin/timeout /opt/homebrew/bin/gtimeout; do
    if [[ -x $candidate ]]; then real_timeout=$candidate; break; fi
done
export AVALONOS_NIGHTLIGHT_MIGRATE_TIMEOUT_BIN=${real_timeout:-$tmp/bin/timeout}
cat > "$tmp/bin/loginctl" <<'STUB'
#!/usr/bin/env bash
printf 'loginctl %s\n' "$*" >> "$TEST_LOG"
[[ ${TEST_LOGIN_HANG:-0} != 1 ]] || sleep 30
[[ ${TEST_LOGIN_FAIL:-0} != 1 ]] || exit 1
if [[ ${1:-} == show-user ]]; then
    [[ ${TEST_SHOW_FAIL:-0} != 1 ]] || exit 1
    state=$(awk -v u="$2" '$1==u{print $2; exit}' "${TEST_STATES:-/dev/null}")
    printf '%s\n' "${state:-active}"
    exit 0
fi
cat "$TEST_USERS"
STUB
cat > "$tmp/bin/systemctl" <<'STUB'
#!/usr/bin/env bash
printf 'systemctl %s\n' "$*" >> "$TEST_LOG"
printf 'systemctl %s\n' "$*" >> "$TEST_ALL_LOG"
if [[ $* == *"--machine=alice@.host"* && ${TEST_HANG:-0} == 1 ]]; then sleep 30; fi
if [[ $* == *"--machine=alice@.host"* && ${TEST_HANG:-0} == 2 ]]; then trap '' TERM; while :; do sleep 1; done; fi
if [[ ${TEST_SLOW:-0} == 1 ]]; then sleep 1; fi
[[ $* != *"--machine=${TEST_FAIL_USER:-no-such-user}@.host"* ]] || exit 1
if [[ $* == *' is-active '* ]]; then
    [[ $* != *'--machine=bob@.host'* ]]
fi
STUB
cat > "$tmp/bin/timeout" <<'STUB'
#!/usr/bin/env bash
[[ $1 == --kill-after=2 ]] || exit 1
shift 2
"$@"
STUB
chmod +x "$tmp/bin/"*
passed=0 failed=0
check() {
    if "$@"; then printf 'ok: %s\n' "$label"; ((passed+=1));
    else printf 'FAIL: %s\n' "$label"; ((failed+=1)); fi
}
run_helper() { "$helper" > "$tmp/out" 2> "$tmp/err"; }
: > "$TEST_LOG"
printf '1000 alice\n1001 bob\n' > "$TEST_USERS"
label='missing systemd directory does nothing'
check env AVALONOS_NIGHTLIGHT_MIGRATE_SYSTEMD_DIR="$tmp/missing" "$helper"
label='missing directory made no calls'
check test ! -s "$TEST_LOG"
label='active and inactive users'
check run_helper
printf '%s\n' 'loginctl list-users --no-legend' 'loginctl show-user 1000 -p State --value' 'systemctl --user --machine=alice@.host is-active --quiet avalonos-nightlight.service' 'systemctl --user --machine=alice@.host try-restart avalonos-nightlight.service' 'loginctl show-user 1001 -p State --value' 'systemctl --user --machine=bob@.host is-active --quiet avalonos-nightlight.service' > "$tmp/expected"
label='only active user restarted'
check cmp -s "$tmp/expected" "$TEST_LOG"
printf '%s\n' 'nightlight-migrate: restarted night light for alice' > "$tmp/expected-err"
label='one restart message'
check cmp -s "$tmp/expected-err" "$tmp/err"
cp "$TEST_LOG" "$tmp/first"
: > "$TEST_LOG"
label='second run succeeds'
check run_helper
label='second run has identical calls'
check cmp -s "$tmp/first" "$TEST_LOG"
: > "$TEST_LOG"
printf 'abc alice\n1002 bad;name\n1003 -x\n1004 carol\n' > "$TEST_USERS"
label='invalid identities skipped'
check run_helper
label='only valid identity reached systemctl'
check grep -q '^systemctl --user --machine=carol@.host try-restart ' "$TEST_LOG"
label='invalid identities never reached systemctl'
check bash -c '! grep -E "^systemctl .*--machine=(alice|bad;name|-x)@" "$1"' _ "$TEST_LOG"
: > "$TEST_LOG"
printf '1000 alice\n1004 carol\n' > "$TEST_USERS"
export TEST_FAIL_USER=alice
label='systemctl failure is harmless'
check run_helper
unset TEST_FAIL_USER
label='next user processed after failure'
check grep -q '^systemctl --user --machine=carol@.host try-restart ' "$TEST_LOG"
: > "$TEST_LOG"
export TEST_LOGIN_FAIL=1
label='loginctl failure is harmless'
check run_helper
unset TEST_LOGIN_FAIL
label='loginctl failure made no systemctl calls'
check bash -c '! grep -q "^systemctl " "$1"' _ "$TEST_LOG"
# QA-L5: lingering-only (no live login) users are never contacted.
: > "$TEST_LOG"
printf '1000 alice\n1001 dave\n1002 erin\n1003 carol\n' > "$TEST_USERS"
printf '1000 lingering\n1001 closing\n1002 online\n1003 active\n' > "$TEST_STATES"
label='lingering and closing users skipped'
check run_helper
label='lingering user never reached systemctl'
check bash -c '! grep -E "^systemctl .*--machine=(alice|dave)@" "$1"' _ "$TEST_LOG"
label='online and active users still restarted'
check bash -c 'grep -q "machine=erin@.host try-restart" "$1" && grep -q "machine=carol@.host try-restart" "$1"' _ "$TEST_LOG"
: > "$TEST_LOG"
label='show-user failure skips the user'
check env TEST_SHOW_FAIL=1 "$helper"
label='show-user failure made no systemctl calls'
check bash -c '! grep -q "^systemctl " "$1"' _ "$TEST_LOG"
: > "$TEST_STATES"
# Examine every scenario's systemctl calls.
label='no state-changing verbs'
check bash -c '! grep -E "^systemctl .* (enable|disable|start|stop|restart)( |$)" "$1"' _ "$TEST_ALL_LOG"
if [[ ${NIGHTLIGHT_MIGRATE_NEGATIVE_CONTROL:-0} != 1 ]]; then
    sed 's/try-restart/restart/g' "$helper" > "$tmp/broken"
    chmod +x "$tmp/broken"
    label='negative control detects restart'
    if NIGHTLIGHT_MIGRATE_NEGATIVE_CONTROL=1 NIGHTLIGHT_MIGRATE_BIN="$tmp/broken" "$0" > /dev/null 2>&1; then
        printf 'FAIL: %s\n' "$label"; ((failed+=1))
    else
        printf 'ok: %s\n' "$label"; ((passed+=1))
    fi
fi
    : > "$TEST_LOG"
    label='missing timeout skips all calls'
    check bash -c 'AVALONOS_NIGHTLIGHT_MIGRATE_TIMEOUT_BIN="$1" "$2" > "$3" 2> "$4"' _ "$tmp/missing-timeout" "$helper" "$tmp/out" "$tmp/err"
    label='missing timeout reports skip and makes no calls'
    check bash -c '[[ ! -s $TEST_LOG ]] && grep -Fxq "nightlight-migrate: timeout not available, skipping" "$1"' _ "$tmp/err"
    : > "$TEST_LOG"
    for ((i=0; i<40; i++)); do printf '%s user%s\n' "$((1000+i))" "$i"; done > "$TEST_USERS"
    label='at most 32 users queried'
    check bash -c '"$1" >/dev/null 2>&1 && [[ $(grep -c " is-active " "$TEST_LOG") == 32 ]]' _ "$helper"
# GNU timeout is required for the timing checks; logic checks use the wrapper above.
if [[ -n $real_timeout && ${NIGHTLIGHT_MIGRATE_NEGATIVE_CONTROL:-0} != 1 ]]; then
    export AVALONOS_NIGHTLIGHT_MIGRATE_TIMEOUT=1
    printf '1000 alice\n1001 carol\n' > "$TEST_USERS"
    : > "$TEST_LOG"
    start=$SECONDS
    label='timed out user does not block next user'
    check bash -c 'export TEST_HANG=1; "$1" >/dev/null 2>&1 && grep -q "machine=carol@.host.*try-restart" "$TEST_LOG"' _ "$helper"
    label='hanging user returns within 6 seconds'
    check test "$((SECONDS-start))" -lt 6
    start=$SECONDS
    label='TERM-resistant user is killed'
    check env TEST_HANG=2 "$helper"
    label='TERM-resistant user returns within 8 seconds'
    check test "$((SECONDS-start))" -lt 8
    : > "$TEST_LOG"
    start=$SECONDS
    label='hanging loginctl returns successfully'
    check env TEST_LOGIN_HANG=1 "$helper"
    label='hanging loginctl returns within 6 seconds without systemctl'
    check bash -c '(( $1 < 6 )) && ! grep -q "^systemctl " "$TEST_LOG"' _ "$((SECONDS-start))"
    : > "$TEST_LOG"
    head -n 10 "$TEST_USERS" > "$tmp/ten"
    cp "$tmp/ten" "$TEST_USERS"
    label='overall budget stops starting users'
    check bash -c 'export TEST_SLOW=1 AVALONOS_NIGHTLIGHT_MIGRATE_BUDGET=2 AVALONOS_NIGHTLIGHT_MIGRATE_TIMEOUT=10; "$1" >/dev/null 2>&1 && (( $(grep -c " is-active " "$TEST_LOG") < 10 ))' _ "$helper"
    sed 's/"$TIMEOUT" --kill-after=2 "$secs" "$@"/"$@"/' "$helper" > "$tmp/unbounded"
    chmod +x "$tmp/unbounded"
    printf '1000 alice\n1001 carol\n' > "$TEST_USERS"
    label='negative control detects unbounded hang'
    if env TEST_HANG=1 "$real_timeout" --kill-after=1 8 "$tmp/unbounded" >/dev/null 2>&1; then
        printf 'FAIL: %s\n' "$label"; ((failed+=1))
    else
        printf 'ok: %s\n' "$label"; ((passed+=1))
    fi
elif [[ -z $real_timeout ]]; then
    printf '%s\n' 'SKIP: hang cases need GNU timeout'
fi
printf 'nightlight-migrate-test: %s passed, %s failed\n' "$passed" "$failed"
(( failed == 0 ))
