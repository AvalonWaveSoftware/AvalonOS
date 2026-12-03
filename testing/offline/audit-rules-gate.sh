#!/usr/bin/env bash
# Audit rule load gate (0.3.0 item 9: "error in line 43 of /etc/audit/audit.rules").
#
# 1. Runs the real Fedora augenrules over the shipped rules.d (plus the
#    generated privileged rules when avalonos-audit-refresh is given a root)
#    inside a private mount namespace, so the host /etc/audit is untouched.
# 2. Every -a/-A syscall rule must name only syscalls that exist for its
#    -F arch (b64 = x86_64, b32 = i386), checked with `ausyscall --exact`.
# 3. The generated file must not contain `task,never` (Fedora's stock
#    10-no-audit.rules), must have -c before any rule and end with -e 2.
# 4. Only with --live (a disposable VM, as root, before -e 2 is active) it
#    loads the rules into the running kernel with `auditctl -R` and requires
#    rc 0. Without --live it never touches the kernel and reports PARSE-ONLY.
# Negative controls (always run): a planted b64 stime rule and a planted
# stock no-audit file must each fail. Needs root and the `audit` package.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
if [[ ${1:-} != --inner ]]; then
    (( EUID == 0 )) || { echo 'Run as root (Fedora 44 gate container).' >&2; exit 1; }
    command -v augenrules >/dev/null && command -v ausyscall >/dev/null || { echo 'FAIL: audit package (augenrules, ausyscall) missing' >&2; exit 1; }
    if ! unshare --mount --propagation private -- true 2>/dev/null; then
        echo 'SKIP: audit-rules gate requires a permitted mount namespace (unshare)'
        exit 77
    fi
    exec unshare --mount --propagation private -- "$0" --inner "$@"
fi
shift
live=0
case ${1:-} in --live) live=1 ;; '') ;; *) echo "usage: $0 [--live]" >&2; exit 2 ;; esac
work=$(mktemp -d /tmp/audit-rules-gate.XXXXXX)
trap 'umount /etc/audit 2>/dev/null || :; rm -rf -- "$work"' EXIT
ok=0 fail=0
pass() { echo "ok    $*"; ok=$((ok+1)); }
nok() { echo "FAIL  $*"; fail=$((fail+1)); }

# check_file FILE -> 0 when every syscall rule is valid and no task,never.
check_file() {
    local f=$1 n=0 line arch rc=0 name
    local -a calls
    while IFS= read -r line; do
        n=$((n+1))
        if [[ $line =~ ^[[:space:]]*-[aA][[:space:]]+([a-z]+,[a-z]+|[a-z]+) ]] && [[ $line == *task* && $line == *never* ]]; then
            echo "  line $n: task,never suppresses syscall auditing: $line"; rc=1; continue
        fi
        [[ $line =~ ^[[:space:]]*-[aA][[:space:]] ]] || continue
        [[ $line =~ [[:space:]]-S[[:space:]] ]] || continue
        if [[ $line =~ arch=b64 ]]; then arch=x86_64
        elif [[ $line =~ arch=b32 ]]; then arch=i386
        else echo "  line $n: syscall rule without -F arch: $line"; rc=1; continue
        fi
        calls=()
        while [[ $line =~ [[:space:]]-S[[:space:]]+([^[:space:]]+)(.*)$ ]]; do
            IFS=, read -r -a more <<< "${BASH_REMATCH[1]}"
            calls+=("${more[@]}")
            line=${BASH_REMATCH[2]}
        done
        for name in "${calls[@]}"; do
            ausyscall "$arch" "$name" --exact >/dev/null 2>&1 || { echo "  line $n: unknown $arch syscall '$name'"; rc=1; }
        done
    done < "$f"
    return "$rc"
}

# generate SRC_RULES_DIR OUT -> run augenrules on a private /etc/audit.
generate() {
    local src=$1 out=$2 etc=$work/etc-$RANDOM
    mkdir -p "$etc/rules.d"
    cp -p -- "$src"/*.rules "$etc/rules.d/" 2>/dev/null || :
    # Keep the real auditd.conf etc. visible to augenrules (it only reads rules.d).
    mount --bind "$etc" /etc/audit
    augenrules >/dev/null 2>"$work/augenrules.err" || :
    cp -- /etc/audit/audit.rules "$out"
    umount /etc/audit
}

mkdir -p "$work/shipped"
cp -p -- "$root"/overlay/etc/audit/rules.d/*.rules "$work/shipped/"
generate "$work/shipped" "$work/shipped.out"
cp -- "$work/shipped.out" "${AVALONOS_AUDIT_GATE_KEEP:-/dev/null}" 2>/dev/null || :
echo "generated $(wc -l < "$work/shipped.out") lines from $(find "$work/shipped" -name '*.rules' | wc -l) shipped rules.d files"
sed -n '43p' "$work/shipped.out" | sed 's/^/  line 43 now: /'
if check_file "$work/shipped.out"; then pass "every syscall exists for its arch (ausyscall --exact); no task,never"; else nok "shipped rules have invalid syscalls or task,never"; fi
first_rule=$(grep -m1 -n -E '^-[aAw] ' "$work/shipped.out" | cut -d: -f1)
cline=$(grep -m1 -n -E '^-c[[:space:]]*$' "$work/shipped.out" | cut -d: -f1)
[[ -n $cline && -n $first_rule && $cline -lt $first_rule ]] && pass "-c precedes every rule" || nok "-c missing or after a rule"
[[ $(grep -v '^[[:space:]]*$' "$work/shipped.out" | tail -1) == '-e 2' ]] && pass "last directive is -e 2" || nok "last directive is not -e 2"
grep -qxF -- '-a always,exit -F arch=b64 -S adjtimex,settimeofday -F key=audit_time_rules' "$work/shipped.out" \
    && pass "b64 adjtimex,settimeofday rule present" || nok "b64 adjtimex,settimeofday rule missing"
grep -qxF -- '-a always,exit -F arch=b32 -S adjtimex,settimeofday,stime -F key=audit_time_rules' "$work/shipped.out" \
    && pass "b32 adjtimex,settimeofday,stime rule present" || nok "b32 time rule missing"

# Live load only on request (never in a shared container or on a build host).
if (( live )); then
    if auditctl -s 2>/dev/null | grep -q '^enabled 2'; then
        nok "--live: audit rules are immutable (enabled 2); reboot first"
    elif auditctl -R "$work/shipped.out" >"$work/load.log" 2>&1; then
        pass "auditctl -R loaded every rule (rc 0)"
    else
        nok "auditctl -R failed: $(grep -m3 -i error "$work/load.log" | tr '\n' ' ')"
    fi
    echo 'MODE: LIVE (auditctl -R)'
else
    echo 'PARSE-ONLY: augenrules + ausyscall checks; kernel not touched (pass --live on a disposable VM to load)'
fi

# Negative control 1: the 0.2.0-4 b64 stime rule must be caught.
mkdir -p "$work/neg1"; cp -p -- "$work/shipped"/*.rules "$work/neg1/"
printf '%s\n' '-a always,exit -F arch=b64 -S adjtimex,settimeofday,stime -F key=audit_time_rules' >> "$work/neg1/10-time.rules"
generate "$work/neg1" "$work/neg1.out"
if check_file "$work/neg1.out" >"$work/neg1.log"; then nok "negative control: planted b64 stime was NOT caught"; else pass "negative control: planted b64 stime caught ($(grep -c unknown "$work/neg1.log") unknown)"; fi
# Negative control 2: Fedora's stock no-audit file left in rules.d must be caught.
mkdir -p "$work/neg2"; cp -p -- "$work/shipped"/*.rules "$work/neg2/"
if [[ -f /usr/share/audit-rules/10-no-audit.rules ]]; then
    cp -- /usr/share/audit-rules/10-no-audit.rules "$work/neg2/audit.rules"
else
    printf '%s\n' '-D' '-a task,never' > "$work/neg2/audit.rules"
fi
generate "$work/neg2" "$work/neg2.out"
if check_file "$work/neg2.out" >"$work/neg2.log"; then nok "negative control: stock task,never was NOT caught"; else pass "negative control: stock task,never caught"; fi
echo "audit-rules-gate: $ok ok, $fail failed"
(( fail == 0 ))
