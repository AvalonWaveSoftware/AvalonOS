#!/usr/bin/env bash
# Fedora 44 auditd configuration gate; run next to rpm-install-gate / rpmlint.
# Run as root in a disposable Fedora 44 VM with audit installed and no auditd
# already running. A working audit socket and mount namespaces are required.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
fail() { echo "auditd-conf-gate: FAIL: $*" >&2; exit 1; }

if [[ ${1:-} == --run-case ]]; then
    # Private mount namespace: never replace the VM's actual configuration.
    mount --make-rprivate /
    mount --bind "$2" /etc/audit/auditd.conf
    exec auditd -f
fi
allow_parse_only=0
if [[ ${1:-} == --allow-parse-only ]]; then
    allow_parse_only=1
    shift
fi
(( $# <= 1 )) || fail "usage: $0 [--allow-parse-only] [template]"
template=${1:-$ROOT/overlay/usr/share/avalonos/cis/auditd.conf}
[[ -r $template ]] || fail "cannot read template: $template"
[[ $(id -u) == 0 ]] || fail "run as root in a disposable Fedora 44 VM"
[[ -r /etc/os-release ]] || fail "cannot identify Fedora 44"
# shellcheck disable=SC1091
. /etc/os-release
[[ ${ID:-} == fedora && ${VERSION_ID:-} == 44 ]] || fail "Fedora 44 is required"
for cmd in auditd unshare mount timeout pgrep; do
    command -v "$cmd" >/dev/null || fail "$cmd is required"
done
[[ -f /etc/audit/auditd.conf ]] || fail "install the audit package first"
if pgrep -x auditd >/dev/null; then fail "stop the existing auditd first"; fi

T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
cp "$template" "$T/new.conf"
[[ $(grep -Ec '^[[:space:]]*action_mail_acct[[:space:]]*=' "$T/new.conf") == 1 ]] \
    || fail "expected exactly one action_mail_acct"
grep -Eq '^[[:space:]]*action_mail_acct[[:space:]]*=[[:space:]]*root[[:space:]]*$' "$T/new.conf" \
    || fail "shipped recipient is not root"
sed -E 's/^([[:space:]]*action_mail_acct[[:space:]]*=[[:space:]]*)root[[:space:]]*$/\1root@localhost/' \
    "$T/new.conf" > "$T/old.conf"
chmod 600 "$T/"*.conf

# auditd -f parses the actual configuration before opening the audit socket.
# The old value must fail specifically at recipient validation with status 6.
set +e
timeout 10s unshare --mount "$0" --run-case "$T/old.conf" >"$T/old.log" 2>&1
status=$?
set -e
[[ $status == 6 ]] && grep -Fq 'should have . after @' "$T/old.log" || {
    cat "$T/old.log" >&2
    fail "old recipient did not produce the expected status 6 and validation error (status $status)"
}
# The shipped conf must get past recipient validation. A full daemon
# start needs CAP_SYS_NICE (priority_boost) and an audit socket; those
# are not always available in a container. If auditd stays running until
# timeout, that is a strong pass. If it exits after a complete parse for
# an environment reason (priority, capabilities, missing sendmail), the
# configuration itself is still accepted.
set +e
timeout --signal=TERM --kill-after=5s 10s unshare --mount "$0" --run-case "$T/new.conf" >"$T/new.log" 2>&1
status=$?
set -e
if grep -Fq 'should have . after @' "$T/new.log"; then
    cat "$T/new.log" >&2
    fail "new configuration produced the old validation error"
fi
if ! grep -Fq 'action_mail_acct_parser called with: root' "$T/new.log"; then
    cat "$T/new.log" >&2
    fail "new configuration did not parse action_mail_acct=root (status $status)"
fi
if [[ $status == 124 ]]; then
    echo 'auditd-conf-gate: PASS (old rejected; shipped configuration started)'
    exit 0
fi
# Environment-only failures after a complete parse.
if grep -Eq 'Cannot change priority|You must be root or have capabilities|sendmail' "$T/new.log" &&
   grep -Fq 'priority_boost_parser called with:' "$T/new.log"; then
    if (( allow_parse_only )); then
        echo 'auditd-conf-gate: PASS (parse-only, not a full daemon start)'
        exit 0
    fi
    echo "auditd-conf-gate: PARSE-ONLY (shipped configuration parsed; daemon could not start in this environment: status $status)"
    exit 3
fi
cat "$T/new.log" >&2
fail "new configuration did not start or complete a successful parse (status $status)"
