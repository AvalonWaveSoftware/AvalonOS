#!/usr/bin/env bash
# P-L66: outside-repo, mode 0700, realpath, and whitespace/% checks run before rpmsign.
# Temp directories only. The marker script must never run.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin
export LC_ALL=C
root=$(cd -- "$(dirname -- "$0")/../.." && pwd)
sign=$root/scripts/sign-rpms.sh
tmp=$(mktemp -d "${TMPDIR:-/tmp}/sign-rpms-path.XXXXXX")
cleanup() {
    local status=$?
    rm -rf -- "$tmp" || status=1
    exit "$status"
}
trap cleanup EXIT
marker=$tmp/signed
cat > "$tmp/rpmsign" <<EOF
#!/bin/sh
printf '%s\n' invoked > '$marker'
exit 0
EOF
chmod 0755 "$tmp/rpmsign"
mkdir -m 0700 -- "$tmp/gnupg"
: > "$tmp/pass"
chmod 0600 -- "$tmp/pass"
mkdir -m 0700 -- "$tmp/rpms"
: > "$tmp/rpms/x.rpm"

run() {
    local want=$1
    local pat=$2
    shift 2
    local rc=0
    "$@" >"$tmp/out" 2>&1 || rc=$?
    if [[ -e "$marker" ]]; then
        printf '%s\n' 'sign-rpms-path: rpmsign ran' >&2
        exit 1
    fi
    if [[ $rc -ne $want ]]; then
        printf 'sign-rpms-path: rc %s want %s\n' "$rc" "$want" >&2
        cat "$tmp/out" >&2
        exit 1
    fi
    if ! grep -F -q -- "$pat" "$tmp/out"; then
        printf 'sign-rpms-path: missing %s\n' "$pat" >&2
        cat "$tmp/out" >&2
        exit 1
    fi
}

base=(env -u AVALONOS_TEST_BUILD -u AVALONOS_TEST_KEY_FILE -u AVALONOS_TEST_GNUPGHOME -u AVALONOS_TEST_PASSFILE -u AVALONOS_GPG_FPR -u AVALONOS_SIGNING_HOME -u AVALONOS_GNUPGHOME -u AVALONOS_PASSFILE)
common=(AVALONOS_RPMSIGN="$tmp/rpmsign" AVALONOS_PASSFILE="$tmp/pass")

run 2 'whitespace or %' "${base[@]}" AVALONOS_GNUPGHOME="$tmp/bad home" "${common[@]}" "$sign" --rpms "$tmp/rpms"
run 2 'whitespace or %' "${base[@]}" AVALONOS_GNUPGHOME="$tmp/bad%home" "${common[@]}" "$sign" --rpms "$tmp/rpms"

mkdir -m 0755 -- "$tmp/loose"
run 2 'mode 0700' "${base[@]}" AVALONOS_GNUPGHOME="$tmp/loose" "${common[@]}" "$sign" --rpms "$tmp/rpms"

mkdir -p -- "$tmp/repo/scripts"
cp -- "$root/scripts/sign-rpms.sh" "$root/scripts/avalonos-keys.sh" "$tmp/repo/scripts/"
chmod 0755 -- "$tmp/repo/scripts/sign-rpms.sh"
inside=$(mktemp -d "$tmp/repo/sign-rpms-path.XXXXXX")
run 2 'outside the repo' "${base[@]}" AVALONOS_GNUPGHOME="$inside" "${common[@]}" "$tmp/repo/scripts/sign-rpms.sh" --rpms "$tmp/rpms"
rm -rf -- "$inside"

mkdir -m 0700 -- "$tmp/with space"
mkdir -m 0700 -- "$tmp/with space/gnupg"
ln -s -- "$tmp/with space" "$tmp/linkdir"
run 2 'whitespace or %' "${base[@]}" AVALONOS_GNUPGHOME="$tmp/linkdir/gnupg" "${common[@]}" "$sign" --rpms "$tmp/rpms"

run 1 'secret key' "${base[@]}" AVALONOS_GNUPGHOME="$tmp/gnupg" "${common[@]}" "$sign" --rpms "$tmp/rpms"
run 1 'is not the key' "${base[@]}" AVALONOS_TEST_BUILD=1 AVALONOS_GPG_FPR=F0AA82E5FEB779364658A18D96508B1357FDAB48 AVALONOS_GNUPGHOME="$tmp/gnupg" "${common[@]}" "$sign" --rpms "$tmp/rpms"

printf '%s\n' 'sign-rpms-path: PASS'
