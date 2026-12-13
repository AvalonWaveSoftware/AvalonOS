#!/usr/bin/env bash
# Offline fixture and static tests for the libdnf5 automatic transaction guard.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
GUARD="$ROOT/packaging/integrity/autoupdate-guard"
ACTIONS="$ROOT/packaging/integrity/actions.d/00-avalonos-autoupdate-guard.actions"
BASELINE_ACTIONS="$ROOT/packaging/integrity/actions.d/avalonos-boot-baseline.actions"
SPEC="$ROOT/packaging/rpm/avalonos.spec"
BUILD_RPMS="$ROOT/scripts/build-rpms.sh"
RUNNER='/usr/libexec/avalonos/autoupdate-run'

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

pass() {
    echo "ok    $*"
}

# ---- Static checks ---------------------------------------------------------
[[ -f "$GUARD" && -x "$GUARD" ]] || fail "guard script missing or not executable: $GUARD"
[[ -f "$ACTIONS" ]] || fail "actions file missing: $ACTIONS"
[[ -f "$BASELINE_ACTIONS" ]] || fail "baseline actions file missing: $BASELINE_ACTIONS"

# Ordering: 00-avalonos-autoupdate-guard.actions must sort before avalonos-boot-baseline.actions.
first_action="$(printf '%s\n%s\n' "$(basename "$BASELINE_ACTIONS")" "$(basename "$ACTIONS")" | LC_ALL=C sort | head -n 1)"
[[ "$first_action" == "00-avalonos-autoupdate-guard.actions" ]] \
    || fail "actions file does not sort before avalonos-boot-baseline.actions (got $first_action)"
pass "actions filename sorts before avalonos-boot-baseline.actions"

# Exact action line and raise_error=1 check.
expected_action='pre_transaction:::raise_error=1:/usr/libexec/avalonos/autoupdate-guard ${conf.user_agent}'
actual_actions="$(grep -v -E '^[[:space:]]*(#|$)' "$ACTIONS" || true)"
[[ "$actual_actions" == "$expected_action" ]] \
    || fail "actions file content mismatch: got [$actual_actions], want [$expected_action]"
[[ "$actual_actions" == *raise_error=1* ]] \
    || fail "actions file missing raise_error=1"
pass "actions file line is exact and sets raise_error=1"

# Static checks on guard script hygiene.
head -n 1 "$GUARD" | grep -Eq '^#!/bin/bash( -p)?$' \
    || fail "guard script must use absolute /bin/bash shebang"
grep -q '^set -euo pipefail$' "$GUARD" || fail "guard script missing set -euo pipefail"
grep -q '^export PATH=/usr/sbin:/usr/bin$' "$GUARD" || fail "guard script missing sanitized PATH"
grep -q '^export LC_ALL=C$' "$GUARD" || fail "guard script missing LC_ALL=C"
if grep -Eq '(^|[[:space:];|&])eval([[:space:]]|$)' "$GUARD"; then
    fail "guard script must not use eval"
fi
pass "guard script static hygiene checks"

# Spec packaging checks (same subpackage as avalonos-boot-baseline.actions).
grep -Fq 'install -Dpm 0755 packaging/integrity/autoupdate-guard %{buildroot}%{_libexecdir}/avalonos/autoupdate-guard' "$SPEC" \
    || fail "avalonos.spec missing %install for autoupdate-guard"
grep -Fq 'install -Dpm 0644 packaging/integrity/actions.d/00-avalonos-autoupdate-guard.actions %{buildroot}%{_sysconfdir}/dnf/libdnf5-plugins/actions.d/00-avalonos-autoupdate-guard.actions' "$SPEC" \
    || fail "avalonos.spec missing %install for 00-avalonos-autoupdate-guard.actions"

integrity_files="$(awk '
    /^%files integrity$/ { in_sec=1; next }
    /^%(files|post|pre|preun|postun|posttrans|package|description|changelog|prep|build|install|check)([[:space:]]|$)/ { in_sec=0 }
    in_sec { print }
' "$SPEC")"
grep -Fxq '%config %{_sysconfdir}/dnf/libdnf5-plugins/actions.d/00-avalonos-autoupdate-guard.actions' <<<"$integrity_files" \
    || fail "avalonos.spec %files integrity missing %config (not noreplace) for actions file"
grep -Fxq '%{_libexecdir}/avalonos/autoupdate-guard' <<<"$integrity_files" \
    || fail "avalonos.spec %files integrity missing plain file entry for autoupdate-guard"
if grep -F '%{_libexecdir}/avalonos/autoupdate-guard' <<<"$integrity_files" | grep -F '%config' >/dev/null; then
    fail "autoupdate-guard must not be marked %config"
fi
grep -Fq 'packaging/integrity' "$BUILD_RPMS" \
    || fail "scripts/build-rpms.sh missing packaging/integrity in Source0"
pass "avalonos.spec and build-rpms.sh packaging checks"

# ---- Source guard in test-only mode ----------------------------------------
saved_path="$PATH"
AVALONOS_GUARD_SOURCE_ONLY=1
# shellcheck source=packaging/integrity/autoupdate-guard
. "$GUARD"
unset AVALONOS_GUARD_SOURCE_ONLY
export PATH="$saved_path"

# Capture log output instead of writing to the host syslog during unit tests.
LOG_MSGS=()
autoupdate_guard_log() {
    LOG_MSGS+=("$1")
}

tmp="$(mktemp -d)"
trap 'chmod -R u+rwX "$tmp" 2>/dev/null || true; rm -rf "$tmp"' EXIT

write_cmdline() {
    local file="$1"
    shift
    : > "$file"
    local arg
    for arg in "$@"; do
        printf '%s\0' "$arg" >> "$file"
    done
}

expect_allow() {
    local name="$1" cmdline="$2" gp_exe="$3" gp_uid="$4" dnf_uid="$5"
    LOG_MSGS=()
    if ! autoupdate_guard_decide "$cmdline" "$gp_exe" "$gp_uid" "$dnf_uid" "${6:-}" "${7:-/}"; then
        fail "$name: expected allow (rc=0), got deny"
    fi
    if (( ${#LOG_MSGS[@]} != 0 )); then
        fail "$name: expected no warning log on allow, got ${#LOG_MSGS[@]}"
    fi
    pass "$name (allow)"
}

expect_deny() {
    local name="$1" cmdline="$2" gp_exe="$3" gp_uid="$4" dnf_uid="$5"
    LOG_MSGS=()
    local rc=0
    autoupdate_guard_decide "$cmdline" "$gp_exe" "$gp_uid" "$dnf_uid" "${6:-}" "${7:-/}" || rc=$?
    if (( rc == 0 )); then
        fail "$name: expected deny (nonzero), got allow"
    fi
    if (( ${#LOG_MSGS[@]} != 1 )); then
        fail "$name: expected exactly 1 warning log on deny, got ${#LOG_MSGS[@]}"
    fi
    pass "$name (deny)"
}

# ---- Decision fixture tests ------------------------------------------------
write_cmdline "$tmp/manual-install" /usr/bin/dnf5 install htop
expect_allow "manual install" "$tmp/manual-install" /usr/bin/bash 0 0

write_cmdline "$tmp/manual-plugin-install" dnf5 install dnf5-plugin-automatic
expect_allow "manual install of dnf5-plugin-automatic" "$tmp/manual-plugin-install" /usr/bin/bash 0 0

write_cmdline "$tmp/sc-update-all" /usr/bin/dnf5 upgrade -y
expect_allow "software center upgrade" "$tmp/sc-update-all" /usr/libexec/avalonos/sc-update-all 0 0

write_cmdline "$tmp/dnf5-automatic" /usr/bin/dnf5 automatic --downloadupdates --installupdates
expect_deny "dnf5 automatic with gp bash" "$tmp/dnf5-automatic" /usr/bin/bash 0 0
expect_allow "dnf5 automatic with gp autoupdate-run uid 0" "$tmp/dnf5-automatic" "$RUNNER" 0 0
expect_deny "dnf5 automatic with gp uid 1000" "$tmp/dnf5-automatic" "$RUNNER" 1000 0
expect_deny "dnf5 automatic with dnf uid 1000" "$tmp/dnf5-automatic" "$RUNNER" 0 1000
expect_deny "dnf5 automatic with deleted runner exe" "$tmp/dnf5-automatic" "$RUNNER (deleted)" 0 0
expect_deny "dnf5 automatic with empty gp exe" "$tmp/dnf5-automatic" "" 0 0
expect_deny "dnf5 automatic with non-numeric gp uid" "$tmp/dnf5-automatic" "$RUNNER" "0a" 0
expect_deny "dnf5 automatic with leading-zero gp uid" "$tmp/dnf5-automatic" "$RUNNER" "00" 0

write_cmdline "$tmp/dnf5-opt-automatic" /usr/bin/dnf5 --setopt=install_weak_deps=False automatic --installupdates
expect_deny "dnf5 option before automatic with gp bash" "$tmp/dnf5-opt-automatic" /usr/bin/bash 0 0
expect_allow "dnf5 option before automatic with gp autoupdate-run" "$tmp/dnf5-opt-automatic" "$RUNNER" 0 0

write_cmdline "$tmp/dnf-automatic-argv0" /usr/bin/dnf-automatic --installupdates
expect_deny "argv0 dnf-automatic with gp bash" "$tmp/dnf-automatic-argv0" /usr/bin/bash 0 0
expect_allow "argv0 dnf-automatic with gp autoupdate-run" "$tmp/dnf-automatic-argv0" "$RUNNER" 0 0

write_cmdline "$tmp/dnf-automatic-bare" dnf-automatic
expect_deny "bare argv0 dnf-automatic with gp bash" "$tmp/dnf-automatic-bare" /usr/bin/bash 0 0

# Marker applies even when argv resembles a manual invocation.
expect_deny "marker with untrusted parent" "$tmp/manual-install" /usr/bin/bash 0 0 avalonos-automatic
expect_allow "marker with runner" "$tmp/manual-install" "$RUNNER" 0 0 avalonos-automatic
expect_deny "marker with non-root dnf" "$tmp/manual-install" "$RUNNER" 0 1000 avalonos-automatic
expect_allow "unsubstituted marker falls back" "$tmp/manual-install" /usr/bin/bash 0 0 '${conf.user_agent}'
expect_deny "unsubstituted marker retains argv detection" "$tmp/dnf5-automatic" /usr/bin/bash 0 0 '${conf.user_agent}'
mkdir -p "$tmp/aliases/etc/dnf/dnf5-aliases.d" "$tmp/aliases/usr/share/dnf5/aliases.d" "$tmp/aliases/root/.config/dnf5/aliases.d"
write_cmdline "$tmp/alias-cmd" /usr/bin/dnf5 --assumeyes scheduled --installupdates
for alias_dir in etc/dnf/dnf5-aliases.d usr/share/dnf5/aliases.d root/.config/dnf5/aliases.d; do
    printf "[scheduled]\nattached_command = 'automatic'\n" > "$tmp/aliases/$alias_dir/test.conf"
    expect_deny "automatic alias in $alias_dir" "$tmp/alias-cmd" /usr/bin/bash 0 0 "" "$tmp/aliases"
    expect_allow "automatic alias with runner in $alias_dir" "$tmp/alias-cmd" "$RUNNER" 0 0 "" "$tmp/aliases"
    rm "$tmp/aliases/$alias_dir/test.conf"
done
expect_allow "unmatched alias" "$tmp/alias-cmd" /usr/bin/bash 0 0 "" "$tmp/aliases"
printf '/usr/bin/dnf5\0install' > "$tmp/truncated-cmdline"
expect_deny "unterminated token" "$tmp/truncated-cmdline" "$RUNNER" 0 0
expect_deny "unterminated token with marker" "$tmp/truncated-cmdline" "$RUNNER" 0 0 avalonos-automatic
python3 -c 'import sys; open(sys.argv[1], "wb").write(b"x" * 1048576 + b"\0")' "$tmp/oversized-cmdline"
expect_deny "oversized cmdline" "$tmp/oversized-cmdline" "$RUNNER" 0 0

# Unreadable / missing / empty / directory cmdline must fail closed.
expect_deny "missing cmdline file" "$tmp/does-not-exist" "$RUNNER" 0 0
mkdir -p "$tmp/cmdline-dir"
expect_deny "directory cmdline path" "$tmp/cmdline-dir" "$RUNNER" 0 0
: > "$tmp/empty-cmdline"
expect_deny "empty cmdline file" "$tmp/empty-cmdline" "$RUNNER" 0 0
printf '\0' > "$tmp/nul-cmdline"
expect_deny "nul-only cmdline file" "$tmp/nul-cmdline" "$RUNNER" 0 0

if [[ "$(id -u)" != "0" ]]; then
    write_cmdline "$tmp/unreadable-cmdline" /usr/bin/dnf5 install htop
    chmod 000 "$tmp/unreadable-cmdline"
    expect_deny "unreadable chmod 000 cmdline" "$tmp/unreadable-cmdline" "$RUNNER" 0 0
    chmod 600 "$tmp/unreadable-cmdline"
fi

# STR02-C: untrusted argv strings must never be echoed into logs.
write_cmdline "$tmp/untrusted-argv" '/tmp/INJECTED_PAYLOAD_automatic' '--secret=UNTRUSTED_ARG_XYZ'
LOG_MSGS=()
rc=0
autoupdate_guard_decide "$tmp/untrusted-argv" /usr/bin/bash 0 0 || rc=$?
(( rc != 0 )) || fail "untrusted-argv: expected deny"
(( ${#LOG_MSGS[@]} == 1 )) || fail "untrusted-argv: expected 1 log message"
if [[ "${LOG_MSGS[0]}" == *INJECTED_PAYLOAD* || "${LOG_MSGS[0]}" == *UNTRUSTED_ARG_XYZ* ]]; then
    fail "untrusted-argv: untrusted argv leaked into log: ${LOG_MSGS[0]}"
fi
pass "untrusted argv not echoed into log"

# ---- /proc/<pid>/status parser fixture tests -------------------------------
cat > "$tmp/status-root" <<'EOF'
Name:	dnf5
State:	S (sleeping)
Tgid:	2222
Pid:	2222
PPid:	1111
Uid:	0	0	0	0
Gid:	0	0	0	0
EOF
OUT_GP_PID=""
OUT_DNF_STATUS_UID=""
autoupdate_guard_parse_status "$tmp/status-root" || fail "status-root parse failed"
[[ "$OUT_GP_PID" == "1111" && "$OUT_DNF_STATUS_UID" == "0" ]] \
    || fail "status-root mismatch: gp=$OUT_GP_PID uid=$OUT_DNF_STATUS_UID"
pass "status parser root fixture"

cat > "$tmp/status-nonroot" <<'EOF'
Name:	dnf5
PPid:	1111
Uid:	1000	1000	1000	1000
EOF
autoupdate_guard_parse_status "$tmp/status-nonroot" || fail "status-nonroot parse failed"
[[ "$OUT_GP_PID" == "1111" && "$OUT_DNF_STATUS_UID" == "invalid" ]] \
    || fail "status-nonroot mismatch: gp=$OUT_GP_PID uid=$OUT_DNF_STATUS_UID"
pass "status parser non-root fixture"

cat > "$tmp/status-mixed-uid" <<'EOF'
Name:	dnf5
PPid:	1111
Uid:	1000	0	0	0
EOF
autoupdate_guard_parse_status "$tmp/status-mixed-uid" || fail "status-mixed-uid parse failed"
[[ "$OUT_DNF_STATUS_UID" == "invalid" ]] \
    || fail "status-mixed-uid should reject non-zero ruid: uid=$OUT_DNF_STATUS_UID"
pass "status parser mixed-uid fixture rejected"

cat > "$tmp/status-bad-ppid" <<'EOF'
Name:	dnf5
PPid:	0
Uid:	0	0	0	0
EOF
if autoupdate_guard_parse_status "$tmp/status-bad-ppid"; then
    fail "status-bad-ppid should fail"
fi
pass "status parser invalid PPid rejected"

# ---- Direct execution: AVALONOS_GUARD_SOURCE_ONLY=1 must not bypass --------
direct_rc=0
( exec -a dnf-automatic /bin/bash -c 'AVALONOS_GUARD_SOURCE_ONLY=1 "$1"; rc=$?; exit "$rc"' _ "$GUARD" ) >/dev/null 2>&1 || direct_rc=$?
(( direct_rc != 0 )) || fail "AVALONOS_GUARD_SOURCE_ONLY=1 bypassed direct execution"
pass "AVALONOS_GUARD_SOURCE_ONLY=1 cannot bypass direct execution"

echo "PASS: autoupdate guard fixture and static tests"
