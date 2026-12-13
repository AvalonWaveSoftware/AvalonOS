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
DEFAULT_UA='libdnf (Fedora Linux 44; workstation; Linux.x86_64)'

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

mkdir -p "$tmp/empty-root"

write_nul_list() {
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
    local ua="${6-$DEFAULT_UA}" root="${7:-$tmp/empty-root}" envfile="${8:-}"
    LOG_MSGS=()
    if ! autoupdate_guard_decide "$cmdline" "$gp_exe" "$gp_uid" "$dnf_uid" "$ua" "$root" "$envfile"; then
        fail "$name: expected allow (rc=0), got deny"
    fi
    if (( ${#LOG_MSGS[@]} != 0 )); then
        fail "$name: expected no warning log on allow, got ${#LOG_MSGS[@]}"
    fi
    pass "$name (allow)"
}

expect_deny() {
    local name="$1" cmdline="$2" gp_exe="$3" gp_uid="$4" dnf_uid="$5"
    local ua="${6-$DEFAULT_UA}" root="${7:-$tmp/empty-root}" envfile="${8:-}"
    LOG_MSGS=()
    local rc=0
    autoupdate_guard_decide "$cmdline" "$gp_exe" "$gp_uid" "$dnf_uid" "$ua" "$root" "$envfile" || rc=$?
    if (( rc == 0 )); then
        fail "$name: expected deny (nonzero), got allow"
    fi
    if (( ${#LOG_MSGS[@]} != 1 )); then
        fail "$name: expected exactly 1 warning log on deny, got ${#LOG_MSGS[@]}"
    fi
    pass "$name (deny)"
}

# ---- Decision fixture tests: default UA + plain commands -------------------
write_nul_list "$tmp/manual-install" /usr/bin/dnf5 install htop
expect_allow "UA default prefix + plain install" "$tmp/manual-install" /usr/bin/bash 0 0 "$DEFAULT_UA"

write_nul_list "$tmp/manual-plugin-install" dnf5 install dnf5-plugin-automatic
expect_allow "manual install of dnf5-plugin-automatic" "$tmp/manual-plugin-install" /usr/bin/bash 0 0 "$DEFAULT_UA"

write_nul_list "$tmp/sc-update-all" /usr/bin/dnf5 upgrade -y
expect_allow "software center upgrade" "$tmp/sc-update-all" /usr/libexec/avalonos/sc-update-all 0 0 "$DEFAULT_UA"

# Accepted fail-closed Medium: exact argv token "automatic" is refused.
write_nul_list "$tmp/install-pkg-automatic" /usr/bin/dnf5 install automatic
expect_deny "manual install automatic refused (accepted fail-closed)" "$tmp/install-pkg-automatic" /usr/bin/bash 0 0 "$DEFAULT_UA"

# ---- Explicit automatic argv / argv0 tests ---------------------------------
write_nul_list "$tmp/dnf5-automatic" /usr/bin/dnf5 automatic --downloadupdates --installupdates
expect_deny "dnf5 automatic with gp bash" "$tmp/dnf5-automatic" /usr/bin/bash 0 0 "$DEFAULT_UA"
expect_allow "dnf5 automatic with gp autoupdate-run uid 0" "$tmp/dnf5-automatic" "$RUNNER" 0 0 avalonos-automatic
expect_deny "dnf5 automatic with gp uid 1000" "$tmp/dnf5-automatic" "$RUNNER" 1000 0 avalonos-automatic
expect_deny "dnf5 automatic with dnf uid 1000" "$tmp/dnf5-automatic" "$RUNNER" 0 1000 avalonos-automatic
expect_deny "dnf5 automatic with deleted runner exe" "$tmp/dnf5-automatic" "$RUNNER (deleted)" 0 0 avalonos-automatic
expect_deny "dnf5 automatic with empty gp exe" "$tmp/dnf5-automatic" "" 0 0 avalonos-automatic
expect_deny "dnf5 automatic with non-numeric gp uid" "$tmp/dnf5-automatic" "$RUNNER" "0a" 0 avalonos-automatic
expect_deny "dnf5 automatic with leading-zero gp uid" "$tmp/dnf5-automatic" "$RUNNER" "00" 0 avalonos-automatic

write_nul_list "$tmp/dnf5-opt-automatic" /usr/bin/dnf5 --setopt=install_weak_deps=False automatic --installupdates
expect_deny "dnf5 option before automatic with gp bash" "$tmp/dnf5-opt-automatic" /usr/bin/bash 0 0 "$DEFAULT_UA"
expect_allow "dnf5 option before automatic with gp autoupdate-run" "$tmp/dnf5-opt-automatic" "$RUNNER" 0 0 avalonos-automatic

write_nul_list "$tmp/dnf-automatic-argv0" /usr/bin/dnf-automatic --installupdates
expect_deny "argv0 dnf-automatic with gp bash" "$tmp/dnf-automatic-argv0" /usr/bin/bash 0 0 "$DEFAULT_UA"
expect_allow "argv0 dnf-automatic with gp autoupdate-run" "$tmp/dnf-automatic-argv0" "$RUNNER" 0 0 avalonos-automatic

write_nul_list "$tmp/dnf-automatic-bare" dnf-automatic
expect_deny "bare argv0 dnf-automatic with gp bash" "$tmp/dnf-automatic-bare" /usr/bin/bash 0 0 "$DEFAULT_UA"

# ---- User-Agent classification tests (H1) ----------------------------------
expect_deny "UA marker with untrusted parent" "$tmp/manual-install" /usr/bin/bash 0 0 avalonos-automatic
expect_allow "UA marker with runner" "$tmp/manual-install" "$RUNNER" 0 0 avalonos-automatic
expect_deny "UA marker with non-root dnf" "$tmp/manual-install" "$RUNNER" 0 1000 avalonos-automatic

# Empty, unsubstituted, or overridden UA must fail closed (treat as automatic).
expect_deny "UA empty fails closed for untrusted parent" "$tmp/manual-install" /usr/bin/bash 0 0 ""
expect_allow "UA empty allowed for runner" "$tmp/manual-install" "$RUNNER" 0 0 ""
expect_deny "UA unsubstituted literal fails closed for untrusted parent" "$tmp/manual-install" /usr/bin/bash 0 0 '${conf.user_agent}'
expect_allow "UA unsubstituted literal allowed for runner" "$tmp/manual-install" "$RUNNER" 0 0 '${conf.user_agent}'
expect_deny "UA overridden to manual string fails closed" "$tmp/manual-install" /usr/bin/bash 0 0 "manual"
expect_deny "UA overridden to custom string fails closed" "$tmp/manual-install" /usr/bin/bash 0 0 "custom-agent/1.0"
expect_deny "UA missing space after libdnf fails closed" "$tmp/manual-install" /usr/bin/bash 0 0 "libdnf(Fedora Linux 44)"
expect_deny "UA bare libdnf fails closed" "$tmp/manual-install" /usr/bin/bash 0 0 "libdnf"

# --setopt=user_agent=manual or empty with an alias must deny.
mkdir -p "$tmp/setopt-root/etc/dnf/dnf5-aliases.d"
cat > "$tmp/setopt-root/etc/dnf/dnf5-aliases.d/sched.conf" <<'EOF'
version = '1.0'

['scheduled']
type = 'command'
attached_command = 'automatic'
EOF
write_nul_list "$tmp/setopt-manual-alias" /usr/bin/dnf5 --setopt=user_agent=manual scheduled
expect_deny "--setopt=user_agent=manual with alias" "$tmp/setopt-manual-alias" /usr/bin/bash 0 0 "manual" "$tmp/setopt-root"
expect_allow "--setopt=user_agent=manual with alias and runner" "$tmp/setopt-manual-alias" "$RUNNER" 0 0 "manual" "$tmp/setopt-root"

write_nul_list "$tmp/setopt-empty-alias" /usr/bin/dnf5 --setopt=user_agent= scheduled
expect_deny "--setopt=user_agent= empty with alias" "$tmp/setopt-empty-alias" /usr/bin/bash 0 0 "" "$tmp/setopt-root"

# ---- Realistic shipped compatibility.conf and comments/substring checks ----
mkdir -p "$tmp/compat-root/usr/share/dnf5/aliases.d"
cat > "$tmp/compat-root/usr/share/dnf5/aliases.d/compatibility.conf" <<'EOF'
version = '1.0'

# Fedora 44 compatibility alias documented by the dnf5 5.4.9 recheck.
['group.ls']
type = 'command'
attached_command = 'group.list'

# Additional parser fixtures with arrays, inline tables, booleans, comments
['distrosync']
type = 'command'
attached_command = 'distro-sync'
descr = "Alias for 'distro-sync' # not a comment"

['list'.'installed']
type = 'command'
attached_command = 'list'
attached_named_args = [
    # comment inside multiline array
    { id_path = 'list.installed', value = 'true' },
]
complete = true

['scheduled']
type = 'command'
attached_command = 'upgrade' # automatic in comment must not trigger

['submatch']
type = 'command'
attached_command = 'automatic-helper'

['dotted-target']
type = 'command'
attached_command = 'group.automatic'

['spaced-target']
type = 'command'
attached_command = 'group automatic'
EOF
write_nul_list "$tmp/cmd-scheduled" /usr/bin/dnf5 --assumeyes scheduled --installupdates
write_nul_list "$tmp/cmd-submatch" /usr/bin/dnf5 submatch
expect_allow "realistic compatibility.conf allows plain install" "$tmp/manual-install" /usr/bin/bash 0 0 "$DEFAULT_UA" "$tmp/compat-root"
expect_allow "comment mentioning automatic does not trigger alias" "$tmp/cmd-scheduled" /usr/bin/bash 0 0 "$DEFAULT_UA" "$tmp/compat-root"
expect_allow "substring automatic-helper does not trigger exact match" "$tmp/cmd-submatch" /usr/bin/bash 0 0 "$DEFAULT_UA" "$tmp/compat-root"

# ---- Alias directory & TOML syntax fixtures (with default UA) --------------
mkdir -p "$tmp/aliases/etc/dnf/dnf5-aliases.d" "$tmp/aliases/usr/share/dnf5/aliases.d" "$tmp/aliases/root/.config/dnf5/aliases.d"
for alias_dir in etc/dnf/dnf5-aliases.d usr/share/dnf5/aliases.d root/.config/dnf5/aliases.d; do
    cat > "$tmp/aliases/$alias_dir/test.conf" <<'EOF'
version = '1.0'

['scheduled']
type = 'command'
attached_command = 'automatic' # trailing comment
EOF
    expect_deny "quoted alias ['scheduled'] in $alias_dir" "$tmp/cmd-scheduled" /usr/bin/bash 0 0 "$DEFAULT_UA" "$tmp/aliases"
    expect_allow "quoted alias ['scheduled'] with runner in $alias_dir" "$tmp/cmd-scheduled" "$RUNNER" 0 0 "$DEFAULT_UA" "$tmp/aliases"
    expect_deny "plain install refused by alias in $alias_dir" "$tmp/manual-install" /usr/bin/bash 0 0 "$DEFAULT_UA" "$tmp/aliases"
    rm "$tmp/aliases/$alias_dir/test.conf"
done
expect_allow "unmatched alias when dir empty" "$tmp/cmd-scheduled" /usr/bin/bash 0 0 "$DEFAULT_UA" "$tmp/aliases"

# Double-quoted table header ["scheduled"] and basic string.
cat > "$tmp/aliases/etc/dnf/dnf5-aliases.d/double-quoted.conf" <<'EOF'
version = "1.0"

["scheduled"]
type = "command"
attached_command = "automatic"
EOF
expect_deny 'double-quoted alias ["scheduled"]' "$tmp/cmd-scheduled" /usr/bin/bash 0 0 "$DEFAULT_UA" "$tmp/aliases"
rm "$tmp/aliases/etc/dnf/dnf5-aliases.d/double-quoted.conf"

# Quoted dotted IDs previously bypassed argv matching, even for unrelated commands.
for header in "['group.ls']" '["a.b"]' '[unquoted]'; do
    printf "%s\ntype = 'command'\nattached_command = 'automatic'\n" "$header" > "$tmp/aliases/etc/dnf/dnf5-aliases.d/dotted-id.conf"
    expect_deny "$header blocks plain install" "$tmp/manual-install" /usr/bin/bash 0 0 "$DEFAULT_UA" "$tmp/aliases"
    [[ "${LOG_MSGS[0]}" == 'refusing dnf transaction: an alias targets the automatic command (dotted-id.conf); remove it or run updates through AvalonOS' ]] || fail "alias refusal log"
    expect_allow "$header permits trusted runner" "$tmp/manual-install" "$RUNNER" 0 0 "$DEFAULT_UA" "$tmp/aliases"
done
rm "$tmp/aliases/etc/dnf/dnf5-aliases.d/dotted-id.conf"

# A hostile filename cannot inject control characters or paths into the log.
printf "['x']\nattached_command = 'automatic'\n" > "$tmp/aliases/etc/dnf/dnf5-aliases.d/"$'bad\nname.conf'
expect_deny "alias filename sanitized" "$tmp/manual-install" /usr/bin/bash 0 0 "$DEFAULT_UA" "$tmp/aliases"
[[ "${LOG_MSGS[0]}" == *'(bad_name.conf)'* ]] || fail "unsanitized alias filename"
rm "$tmp/aliases/etc/dnf/dnf5-aliases.d/"$'bad\nname.conf'

# Dotted alias [group.scheduled] and ['group'.'scheduled'].
write_nul_list "$tmp/cmd-group-scheduled" /usr/bin/dnf5 --assumeyes group --quiet scheduled --installupdates
write_nul_list "$tmp/cmd-group-list" /usr/bin/dnf5 group list
cat > "$tmp/aliases/etc/dnf/dnf5-aliases.d/dotted.conf" <<'EOF'
version = '1.0'

[group.scheduled]
type = 'command'
attached_command = 'automatic'
EOF
expect_deny "dotted alias [group.scheduled] matched" "$tmp/cmd-group-scheduled" /usr/bin/bash 0 0 "$DEFAULT_UA" "$tmp/aliases"
expect_allow "dotted alias [group.scheduled] with runner" "$tmp/cmd-group-scheduled" "$RUNNER" 0 0 "$DEFAULT_UA" "$tmp/aliases"
expect_deny "dotted alias also blocks group list" "$tmp/cmd-group-list" /usr/bin/bash 0 0 "$DEFAULT_UA" "$tmp/aliases"
expect_deny "dotted alias also blocks bare scheduled" "$tmp/cmd-scheduled" /usr/bin/bash 0 0 "$DEFAULT_UA" "$tmp/aliases"
rm "$tmp/aliases/etc/dnf/dnf5-aliases.d/dotted.conf"

cat > "$tmp/aliases/etc/dnf/dnf5-aliases.d/dotted-quoted.conf" <<'EOF'
version = '1.0'

['group'.'scheduled']
type = 'command'
attached_command = 'automatic'
EOF
expect_deny "quoted dotted alias ['group'.'scheduled']" "$tmp/cmd-group-scheduled" /usr/bin/bash 0 0 "$DEFAULT_UA" "$tmp/aliases"
rm "$tmp/aliases/etc/dnf/dnf5-aliases.d/dotted-quoted.conf"

# Unicode escapes \uXXXX and \UXXXXXXXX in attached_command and table key.
cat > "$tmp/aliases/etc/dnf/dnf5-aliases.d/unicode-u4.conf" <<'EOF'
version = '1.0'

['scheduled']
type = 'command'
attached_command = "\u0061utomatic"
EOF
expect_deny 'unicode \uXXXX escaped attached_command' "$tmp/cmd-scheduled" /usr/bin/bash 0 0 "$DEFAULT_UA" "$tmp/aliases"
rm "$tmp/aliases/etc/dnf/dnf5-aliases.d/unicode-u4.conf"

cat > "$tmp/aliases/etc/dnf/dnf5-aliases.d/unicode-u8.conf" <<'EOF'
version = '1.0'

["\u0073cheduled"]
type = 'command'
attached_command = "\U00000061utomatic"
EOF
expect_deny 'unicode \UXXXXXXXX escaped attached_command and key' "$tmp/cmd-scheduled" /usr/bin/bash 0 0 "$DEFAULT_UA" "$tmp/aliases"
rm "$tmp/aliases/etc/dnf/dnf5-aliases.d/unicode-u8.conf"

# Multiline strings and inline tables / dotted keys.
cat > "$tmp/aliases/etc/dnf/dnf5-aliases.d/multiline.conf" <<'EOF'
version = '1.0'

['scheduled']
attached_command = """
\u0061utomatic"""
EOF
expect_deny "multiline basic string attached_command" "$tmp/cmd-scheduled" /usr/bin/bash 0 0 "$DEFAULT_UA" "$tmp/aliases"
rm "$tmp/aliases/etc/dnf/dnf5-aliases.d/multiline.conf"

cat > "$tmp/aliases/etc/dnf/dnf5-aliases.d/inline-table.conf" <<'EOF'
version = '1.0'
'scheduled' = { type = 'command', attached_command = 'automatic' }
EOF
expect_deny "inline table alias" "$tmp/cmd-scheduled" /usr/bin/bash 0 0 "$DEFAULT_UA" "$tmp/aliases"
rm "$tmp/aliases/etc/dnf/dnf5-aliases.d/inline-table.conf"

cat > "$tmp/aliases/etc/dnf/dnf5-aliases.d/dotted-key.conf" <<'EOF'
version = '1.0'
group.scheduled.attached_command = 'automatic'
EOF
expect_deny "dotted key assignment alias" "$tmp/cmd-group-scheduled" /usr/bin/bash 0 0 "$DEFAULT_UA" "$tmp/aliases"
rm "$tmp/aliases/etc/dnf/dnf5-aliases.d/dotted-key.conf"

# ---- XDG_CONFIG_HOME and HOME via /proc/<dnfpid>/environ fixtures ----------
mkdir -p "$tmp/xdg-custom/dnf5/aliases.d"
cat > "$tmp/xdg-custom/dnf5/aliases.d/user.conf" <<'EOF'
version = '1.0'

['scheduled']
type = 'command'
attached_command = 'automatic'
EOF
write_nul_list "$tmp/env-xdg" "PATH=/usr/bin" "HOME=$tmp/other-home" "XDG_CONFIG_HOME=$tmp/xdg-custom"
expect_deny "XDG alias dir via environ fixture" "$tmp/cmd-scheduled" /usr/bin/bash 0 0 "$DEFAULT_UA" "$tmp/empty-root" "$tmp/env-xdg"
expect_allow "XDG alias dir via environ fixture with runner" "$tmp/cmd-scheduled" "$RUNNER" 0 0 "$DEFAULT_UA" "$tmp/empty-root" "$tmp/env-xdg"
expect_deny "XDG alias dir blocks unrelated install" "$tmp/manual-install" /usr/bin/bash 0 0 "$DEFAULT_UA" "$tmp/empty-root" "$tmp/env-xdg"

mkdir -p "$tmp/home-custom/.config/dnf5/aliases.d"
cat > "$tmp/home-custom/.config/dnf5/aliases.d/home.conf" <<'EOF'
version = '1.0'

['scheduled']
type = 'command'
attached_command = 'automatic'
EOF
write_nul_list "$tmp/env-home" "XDG_CONFIG_HOME=" "HOME=$tmp/home-custom"
expect_deny "HOME fallback alias dir via environ fixture" "$tmp/cmd-scheduled" /usr/bin/bash 0 0 "$DEFAULT_UA" "$tmp/empty-root" "$tmp/env-home"

: > "$tmp/env-empty"
expect_allow "empty environ allows plain install" "$tmp/manual-install" /usr/bin/bash 0 0 "$DEFAULT_UA" "$tmp/empty-root" "$tmp/env-empty"

write_nul_list "$tmp/env-rel-xdg" "XDG_CONFIG_HOME=relative/xdg"
expect_deny "relative XDG_CONFIG_HOME fails closed" "$tmp/manual-install" /usr/bin/bash 0 0 "$DEFAULT_UA" "$tmp/empty-root" "$tmp/env-rel-xdg"

printf 'HOME=/root' > "$tmp/env-unterm"
expect_deny "unterminated environ fails closed" "$tmp/manual-install" /usr/bin/bash 0 0 "$DEFAULT_UA" "$tmp/empty-root" "$tmp/env-unterm"
expect_deny "missing environ file fails closed" "$tmp/manual-install" /usr/bin/bash 0 0 "$DEFAULT_UA" "$tmp/empty-root" "$tmp/env-does-not-exist"

# ---- Fail-closed alias file errors (unreadable, >1 MiB, parse errors) ------
if [[ "$(id -u)" != "0" ]]; then
    mkdir -p "$tmp/unreadable-root/etc/dnf/dnf5-aliases.d"
    printf "version = '1.0'\n" > "$tmp/unreadable-root/etc/dnf/dnf5-aliases.d/secret.conf"
    chmod 000 "$tmp/unreadable-root/etc/dnf/dnf5-aliases.d/secret.conf"
    expect_deny "unreadable alias file fails closed" "$tmp/manual-install" /usr/bin/bash 0 0 "$DEFAULT_UA" "$tmp/unreadable-root"
    expect_allow "unreadable alias file still allows runner" "$tmp/manual-install" "$RUNNER" 0 0 "$DEFAULT_UA" "$tmp/unreadable-root"
    chmod 600 "$tmp/unreadable-root/etc/dnf/dnf5-aliases.d/secret.conf"
fi

mkdir -p "$tmp/oversized-root/etc/dnf/dnf5-aliases.d"
python3 -c 'import sys; open(sys.argv[1], "wb").write(b"#" * 1048577)' "$tmp/oversized-root/etc/dnf/dnf5-aliases.d/big.conf"
expect_deny "oversized (>1 MiB) alias file fails closed" "$tmp/manual-install" /usr/bin/bash 0 0 "$DEFAULT_UA" "$tmp/oversized-root"
expect_allow "oversized (>1 MiB) alias file still allows runner" "$tmp/manual-install" "$RUNNER" 0 0 "$DEFAULT_UA" "$tmp/oversized-root"

mkdir -p "$tmp/badtoml-root/etc/dnf/dnf5-aliases.d"
printf "['broken\nattached_command = 'upgrade'\n" > "$tmp/badtoml-root/etc/dnf/dnf5-aliases.d/bad.conf"
expect_deny "TOML syntax error (unclosed header) fails closed" "$tmp/manual-install" /usr/bin/bash 0 0 "$DEFAULT_UA" "$tmp/badtoml-root"
expect_allow "TOML syntax error still allows runner" "$tmp/manual-install" "$RUNNER" 0 0 "$DEFAULT_UA" "$tmp/badtoml-root"

printf "['ok']\nattached_command = \"\\uZZZZ\"\n" > "$tmp/badtoml-root/etc/dnf/dnf5-aliases.d/bad.conf"
expect_deny "TOML invalid unicode escape fails closed" "$tmp/manual-install" /usr/bin/bash 0 0 "$DEFAULT_UA" "$tmp/badtoml-root"

printf "['ok']\nattached_command = ['automatic']\n" > "$tmp/badtoml-root/etc/dnf/dnf5-aliases.d/bad.conf"
expect_deny "TOML non-string attached_command fails closed" "$tmp/manual-install" /usr/bin/bash 0 0 "$DEFAULT_UA" "$tmp/badtoml-root"

printf "['ok']\nattached_command = 'upgrade'\0" > "$tmp/badtoml-root/etc/dnf/dnf5-aliases.d/bad.conf"
expect_deny "alias file with NUL byte fails closed" "$tmp/manual-install" /usr/bin/bash 0 0 "$DEFAULT_UA" "$tmp/badtoml-root"

# ---- Unreadable / missing / empty / malformed cmdline fails closed ---------
printf '/usr/bin/dnf5\0install' > "$tmp/truncated-cmdline"
expect_deny "unterminated token" "$tmp/truncated-cmdline" "$RUNNER" 0 0 "$DEFAULT_UA"
expect_deny "unterminated token with marker" "$tmp/truncated-cmdline" "$RUNNER" 0 0 avalonos-automatic
python3 -c 'import sys; open(sys.argv[1], "wb").write(b"x" * 1048576 + b"\0")' "$tmp/oversized-cmdline"
expect_deny "oversized cmdline" "$tmp/oversized-cmdline" "$RUNNER" 0 0 "$DEFAULT_UA"

expect_deny "missing cmdline file" "$tmp/does-not-exist" "$RUNNER" 0 0 "$DEFAULT_UA"
mkdir -p "$tmp/cmdline-dir"
expect_deny "directory cmdline path" "$tmp/cmdline-dir" "$RUNNER" 0 0 "$DEFAULT_UA"
: > "$tmp/empty-cmdline"
expect_deny "empty cmdline file" "$tmp/empty-cmdline" "$RUNNER" 0 0 "$DEFAULT_UA"
printf '\0' > "$tmp/nul-cmdline"
expect_deny "nul-only cmdline file" "$tmp/nul-cmdline" "$RUNNER" 0 0 "$DEFAULT_UA"

if [[ "$(id -u)" != "0" ]]; then
    write_nul_list "$tmp/unreadable-cmdline" /usr/bin/dnf5 install htop
    chmod 000 "$tmp/unreadable-cmdline"
    expect_deny "unreadable chmod 000 cmdline" "$tmp/unreadable-cmdline" "$RUNNER" 0 0 "$DEFAULT_UA"
    chmod 600 "$tmp/unreadable-cmdline"
fi

# STR02-C: untrusted argv and UA strings must never be echoed into logs.
write_nul_list "$tmp/untrusted-argv" '/tmp/INJECTED_PAYLOAD_automatic' '--secret=UNTRUSTED_ARG_XYZ'
LOG_MSGS=()
rc=0
autoupdate_guard_decide "$tmp/untrusted-argv" /usr/bin/bash 0 0 'UNTRUSTED_UA_PAYLOAD' "$tmp/empty-root" || rc=$?
(( rc != 0 )) || fail "untrusted-argv: expected deny"
(( ${#LOG_MSGS[@]} == 1 )) || fail "untrusted-argv: expected 1 log message"
if [[ "${LOG_MSGS[0]}" == *INJECTED_PAYLOAD* || "${LOG_MSGS[0]}" == *UNTRUSTED_ARG_XYZ* || "${LOG_MSGS[0]}" == *UNTRUSTED_UA_PAYLOAD* ]]; then
    fail "untrusted-argv: untrusted input leaked into log: ${LOG_MSGS[0]}"
fi
pass "untrusted argv and UA not echoed into log"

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
