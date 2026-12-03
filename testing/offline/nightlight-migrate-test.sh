#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
helper=${NIGHTLIGHT_MIGRATE_BIN:-$root/overlay/usr/libexec/avalonos/nightlight-migrate}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/systemd"
export PATH="$tmp/bin:$PATH" TEST_LOG="$tmp/log" TEST_ALL_LOG="$tmp/all-log" TEST_USERS="$tmp/users"
export AVALONOS_NIGHTLIGHT_MIGRATE_SYSTEMD_DIR="$tmp/systemd"
cat > "$tmp/bin/loginctl" <<'STUB'
#!/usr/bin/env bash
printf 'loginctl %s\n' "$*" >> "$TEST_LOG"
[[ ${TEST_LOGIN_FAIL:-0} != 1 ]] || exit 1
cat "$TEST_USERS"
STUB
cat > "$tmp/bin/systemctl" <<'STUB'
#!/usr/bin/env bash
printf 'systemctl %s\n' "$*" >> "$TEST_LOG"
printf 'systemctl %s\n' "$*" >> "$TEST_ALL_LOG"
[[ $* != *"--machine=${TEST_FAIL_USER:-no-such-user}@.host"* ]] || exit 1
if [[ $* == *' is-active '* ]]; then
    [[ $* != *'--machine=bob@.host'* ]]
fi
STUB
cat > "$tmp/bin/timeout" <<'STUB'
#!/usr/bin/env bash
[[ $1 == 10 ]] || exit 1
shift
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
printf '%s\n' 'loginctl list-users --no-legend' 'systemctl --user --machine=alice@.host is-active --quiet avalonos-nightlight.service' 'systemctl --user --machine=alice@.host try-restart avalonos-nightlight.service' 'systemctl --user --machine=bob@.host is-active --quiet avalonos-nightlight.service' > "$tmp/expected"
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
printf 'nightlight-migrate-test: %s passed, %s failed\n' "$passed" "$failed"
(( failed == 0 ))
