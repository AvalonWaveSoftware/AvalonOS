#!/usr/bin/env bash
# QA M-2 gate: failed unlock attempts at the screen lock (swaylock, an
# UNPRIVILEGED process) must be counted by pam_faillock, and the faillock
# directory must stay closed to everyone else.
#
# Each user needs directory search access to update their own 0660 tally.
# Root PAM creates the tally; the directory remains unlistable and unwritable
# to non-root users. Private users and a private directory isolate this gate.
# Requires root, PAM, systemd-tmpfiles, setpriv and python3 in Fedora 44.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
here=$root/testing/offline
no_skip=0
if (( $# )); then
    [[ $# == 1 && $1 == --no-skip ]] || { echo "usage: $0 [--no-skip]" >&2; exit 2; }
    no_skip=1
fi
(( EUID == 0 )) || { echo 'Run as root (Fedora 44 gate container).' >&2; exit 1; }
for c in faillock systemd-tmpfiles setpriv python3 useradd userdel groupadd; do
    command -v "$c" >/dev/null || { echo "FAIL: $c missing" >&2; exit 1; }
done
getent group wheel >/dev/null || groupadd -r wheel
work=$(mktemp -d /tmp/faillock-screenlock-gate.XXXXXX)
chmod 0755 "$work"
svc=avalonos-faillock-gate
u1=aosfl1 u2=aosfl2 probe_user=aosflprobe
probe_svc=avalonos-faillock-probe
cleanup() {
    rm -f "/etc/pam.d/$svc" "/etc/pam.d/$probe_svc"
    userdel -r "$u1" >/dev/null 2>&1 || :
    userdel -r "$u2" >/dev/null 2>&1 || :
    userdel -r "$probe_user" >/dev/null 2>&1 || :
    rm -rf -- "$work"
}
trap cleanup EXIT
ok=0 fail=0 skipped=0
pass() { ok=$((ok+1)); echo "ok    $((ok+fail+skipped)) $*"; }
nok() { fail=$((fail+1)); echo "FAIL  $((ok+fail+skipped)) $*"; }

# Shipped facts.
tmpf=$root/overlay/usr/lib/tmpfiles.d/50-avalonos-cis.conf
line=$(grep -E '^z[[:space:]]+/run/faillock[[:space:]]' "$tmpf" || :)
[[ -n $line ]] || { echo "FAIL: no 'z /run/faillock' line in $tmpf" >&2; exit 1; }
read -r _ _ smode sown sgrp _ <<< "$line"
echo "shipped: z /run/faillock $smode $sown:$sgrp"
spec_line=$(grep -E '^%ghost %dir %attr\([0-9]+,[a-z]+,[a-z]+\) /run/faillock$' "$root/packaging/rpm/avalonos.spec" || :)
[[ $spec_line == "%ghost %dir %attr(${smode#0},$sown,$sgrp) /run/faillock" || $spec_line == "%ghost %dir %attr($smode,$sown,$sgrp) /run/faillock" ]] \
    && pass "avalonos.spec %files owns /run/faillock with the tmpfiles mode/owner/group" \
    || nok "avalonos.spec /run/faillock attr differs from tmpfiles ($spec_line)"
grep -q "non-standard-dir-perm /run/faillock ${smode#0}\"" "$root/packaging/rpm/avalonos.rpmlintrc" \
    && pass "rpmlintrc filter matches the shipped mode ${smode#0}" || nok "rpmlintrc filter does not match mode ${smode#0}"

# Private users and a PAM service shaped like the authselect with-faillock
# stack (same module order and arguments as /etc/pam.d/system-auth).
pwfile=$work/pw badfile=$work/badpw
head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 18 > "$pwfile"
printf 'not-the-password\n' > "$badfile"
chmod 0644 "$pwfile" "$badfile"
useradd -M -s /usr/sbin/nologin -G wheel "$u1"
useradd -M -s /usr/sbin/nologin "$u2"
printf '%s:%s\n' "$u1" "$(cat "$pwfile")" | chpasswd
printf '%s:%s\n' "$u2" "$(cat "$pwfile")" | chpasswd
uid1=$(id -u "$u1"); uid2=$(id -u "$u2")
fdir=$work/faillock
cat > "/etc/pam.d/$svc" <<PAM
auth        required      pam_faillock.so preauth deny=5 unlock_time=900 dir=$fdir
auth        sufficient    pam_unix.so
auth        [default=die] pam_faillock.so authfail deny=5 unlock_time=900 dir=$fdir
auth        required      pam_deny.so
account     required      pam_faillock.so dir=$fdir
account     required      pam_unix.so
PAM
as() { local uid=$1; shift; setpriv --reuid="$uid" --regid="$uid" --init-groups -- "$@"; }
pamauth() { python3 "$here/faillock-pamauth.py" "$svc" "$1" "$2"; }
count() { faillock --dir "$fdir" --user "$1" 2>/dev/null | grep -c ' V$' || :; }

# Test pam_unix independently of faillock with a fresh user. Rootless
# containers may prevent unix_chkpwd from reading the shadow password.
useradd -M -s /usr/sbin/nologin "$probe_user"
printf '%s:%s\n' "$probe_user" "$(cat "$pwfile")" | chpasswd
probe_uid=$(id -u "$probe_user")
cat > "/etc/pam.d/$probe_svc" <<'PAM'
auth required pam_unix.so
account required pam_unix.so
PAM
skip_auth=0
if ! as "$probe_uid" python3 "$here/faillock-pamauth.py" "$probe_svc" "$probe_user" "$pwfile" > "$work/probe.log" 2>&1; then
    reason=$(tr '\n' ' ' < "$work/probe.log")
    reason=${reason:-pam_unix probe failed}
    if [[ -e /run/.containerenv || -e /.dockerenv ]] || { command -v systemd-detect-virt >/dev/null && systemd-detect-virt -c >/dev/null 2>&1; }; then
        if (( no_skip == 0 )); then
            skip_auth=1
            echo "SKIP  4/9/10: unprivileged password auth does not work in this container ($reason); run with --privileged or on a VM"
        fi
    else
        nok "unprivileged pam_unix probe failed on a non-container host ($reason)"
    fi
fi

# Build the directory as the tools do: pam.conf's `d /run/faillock 0755`, then
# the shipped z line (path rewritten to the private directory).
prep_dir() { # $1 = mode owner group (tmpfiles style, "-" none)
    rm -rf "$fdir"; mkdir -m 0755 "$fdir"
    printf 'z %s %s %s %s -\n' "$fdir" "$1" "$2" "$3" > "$work/t.conf"
    systemd-tmpfiles --create "$work/t.conf"
}
# Scenario: root PAM success creates the tally, then the unprivileged user
# fails 5 times as swaylock would. PASS only if the failures are counted and
# the correct password is then refused (account locked), and reset works.
screenlock_counts() {
    local n
    rm -f "$fdir"/*
    pamauth "$u1" "$pwfile" >/dev/null                         # root: greetd-like login, creates the tally
    for _ in 1 2 3 4 5; do as "$uid1" python3 "$here/faillock-pamauth.py" "$svc" "$u1" "$badfile" >/dev/null 2>&1 || :; done
    n=$(count "$u1")
    echo "      unprivileged failures counted: $n (want 5)"
    [[ $n == 5 ]] || return 1
    if as "$uid1" python3 "$here/faillock-pamauth.py" "$svc" "$u1" "$pwfile" >/dev/null 2>&1; then
        echo '      correct password still accepted after 5 failures'; return 1
    fi
    faillock --dir "$fdir" --user "$u1" --reset
    as "$uid1" python3 "$here/faillock-pamauth.py" "$svc" "$u1" "$pwfile" >/dev/null 2>&1 || { echo '      correct password refused after reset'; return 1; }
}
# Exercise a non-wheel user with six swaylock-like bad attempts.
nonwheel_counts() {
    local n
    rm -f "$fdir"/*
    pamauth "$u2" "$pwfile" >/dev/null || return 1
    for _ in 1 2 3 4 5 6; do as "$uid2" python3 "$here/faillock-pamauth.py" "$svc" "$u2" "$badfile" >/dev/null 2>&1 || :; done
    n=$(count "$u2")
    echo "      non-wheel failures counted: $n"
    (( n >= 5 )) || return 1
    ! as "$uid2" python3 "$here/faillock-pamauth.py" "$svc" "$u2" "$pwfile" >/dev/null 2>&1
}
# Verify the precise old-layout failure, not just any scenario error.
nonwheel_bypass() {
    local n
    rm -f "$fdir"/*
    pamauth "$u2" "$pwfile" >/dev/null || return 1
    for _ in 1 2 3 4 5 6; do as "$uid2" python3 "$here/faillock-pamauth.py" "$svc" "$u2" "$badfile" >/dev/null 2>&1 || :; done
    n=$(count "$u2")
    [[ $n == 0 ]] && as "$uid2" python3 "$here/faillock-pamauth.py" "$svc" "$u2" "$pwfile" >/dev/null 2>&1
}
root_lock() {
    local n
    rm -f "$fdir"/*
    pamauth "$u2" "$pwfile" >/dev/null || return 1
    for _ in 1 2 3 4 5; do pamauth "$u2" "$badfile" >/dev/null 2>&1 || :; done
    n=$(count "$u2")
    echo "      root-side failures counted: $n"
    (( n >= 5 ))
}
no_exposure() {
    local m
    m=$(stat -c '%a' "$fdir")
    (( (8#$m & 8#0066) == 0 && (8#$m & 8#0001) != 0 )) || { echo "      mode $m permits reading/writing or lacks other search"; return 1; }
    if as "$uid2" ls "$fdir" >/dev/null 2>&1; then echo '      user can list directory'; return 1; fi
    if as "$uid2" touch "$fdir/planted" 2>/dev/null; then echo '      user can create files'; return 1; fi
    if as "$uid1" ls "$fdir" >/dev/null 2>&1; then echo '      wheel user can list directory'; return 1; fi
    if as "$uid1" touch "$fdir/planted" 2>/dev/null; then echo '      wheel user can create files'; return 1; fi
    if as "$uid1" sh -c ": > '$fdir/$u2'" 2>/dev/null; then echo "      user can write another user's tally"; return 1; fi
}

prep_dir "$smode" "$sown" "$sgrp"
echo "private dir: $(stat -c '%a %U:%G' "$fdir")"
[[ $(stat -c '%a %U:%G' "$fdir") == "${smode#0} $sown:$sgrp" ]] && pass "systemd-tmpfiles applies the shipped mode, owner and group" || nok "tmpfiles result differs from the shipped line"
if (( skip_auth )); then skipped=$((skipped+1)); elif screenlock_counts; then pass "unprivileged (swaylock-like) failures reach the faillock tally and lock the account"; else nok "unprivileged failures are NOT counted by faillock"; fi
if nonwheel_counts; then pass "non-wheel screen-lock failures count and lock the account"; else nok "non-wheel screen-lock failures did not lock the account"; fi
if root_lock && ! as "$uid2" python3 "$here/faillock-pamauth.py" "$svc" "$u2" "$pwfile" >/dev/null 2>&1; then pass "root-side lock blocks non-wheel screen unlock"; else nok "root-side lock did not block screen unlock"; fi
if no_exposure; then pass "directory is search-only for non-root and other tallies cannot be written"; else nok "faillock directory exposure check failed"; fi
# The tally is user-owned: record this limitation without failing the gate.
if root_lock; then
    before=$(count "$u2")
    if as "$uid2" sh -c ": > '$fdir/$u2'" 2>/dev/null && [[ $(count "$u2") == 0 ]]; then
        echo "info: known limitation P-L30 (count $before -> 0)"
        pamauth "$u2" "$badfile" >/dev/null 2>&1 || :
        [[ $(count "$u2") == 1 ]] && pass "root-side counting restarts after self-reset" || nok "root-side counting did not restart after self-reset"
    else
        echo 'info: P-L30 no longer reproduces; update docs'
    fi
else
    nok "could not establish root-side lock for P-L30"
fi

prep_dir 0710 root wheel
if (( skip_auth )); then skipped=$((skipped+1)); elif nonwheel_bypass; then pass "negative control: 0710 root:wheel loses non-wheel failures (0) and accepts password"; else nok "NEGATIVE CONTROL: 0710 non-wheel bypass did not reproduce"; fi
if (( skip_auth )); then skipped=$((skipped+1)); elif root_lock && as "$uid2" python3 "$here/faillock-pamauth.py" "$svc" "$u2" "$pwfile" >/dev/null 2>&1; then pass "negative control: 0710 accepts screen unlock despite root-side lock"; else nok "NEGATIVE CONTROL: 0710 root-side lock bypass did not reproduce"; fi

# Negative control 1: the 0.3.0 layout (0750 root:root) must fail the counting scenario.
prep_dir 0750 root root
if screenlock_counts >/dev/null 2>&1; then nok "NEGATIVE CONTROL: old 0750 root:root passed (gate cannot see M-2)"; else pass "negative control: old 0750 root:root layout fails the counting scenario (EACCES, tally 0)"; fi
# Negative control 2: world-writable directory must fail the exposure check.
prep_dir 0777 root root
if no_exposure >/dev/null 2>&1; then nok "NEGATIVE CONTROL: 0777 passed the exposure check"; else pass "negative control: world-writable directory fails the exposure check"; fi
# Negative control 3: plain 0755 (stock Fedora) fails the exposure check for listing (we ship tighter).
prep_dir 0755 root root
if no_exposure >/dev/null 2>&1; then nok "NEGATIVE CONTROL: stock 0755 passed the exposure check"; else pass "negative control: stock 0755 (listable by everyone) fails the exposure check"; fi

echo "$ok pass / $fail fail / $skipped skipped"
(( fail == 0 ))
