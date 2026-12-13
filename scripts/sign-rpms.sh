#!/usr/bin/env bash
# Sign AvalonOS RPMs and the repo metadata with the AvalonOS RPM signing key.
# Runs ONLY on the build machine, where the private key lives:
#   key home   ~/avalonos-signing/gnupg      (GNUPGHOME, mode 0700)
#   passphrase ~/avalonos-signing/passphrase (mode 0600; never printed, never copied)
# Usage:
#   sign-rpms.sh --rpms   DIR   rpmsign --addsign every *.rpm in DIR (in place)
#   sign-rpms.sh --repomd DIR   detached armored DIR/repodata/repomd.xml.asc
#   sign-rpms.sh DIR            both, with createrepo_c in between
# AVALONOS_TEST_BUILD=1 (QA test builds, P-L11) signs with the separate TEST
# key instead, from its own folder, GNUPGHOME and passphrase file:
#   ~/avalonos-test-signing/{gnupg,passphrase}   F2BC6934FB6501B6114177A7E221DD18AE8EAAE9
# The production key is never used for test builds and vice versa.
# Afterwards (anywhere): [AVALONOS_TEST_BUILD=1] scripts/check-signatures.sh DIR
set -euo pipefail
export PATH=/usr/sbin:/usr/bin
export LC_ALL=C
case "${AVALONOS_TEST_BUILD:-0}" in
    0) DEF_FPR=F0AA82E5FEB779364658A18D96508B1357FDAB48; DEF_HOME="$HOME/avalonos-signing" ;;
    1) DEF_FPR=F2BC6934FB6501B6114177A7E221DD18AE8EAAE9; DEF_HOME="$HOME/avalonos-test-signing" ;;
    *) echo "sign-rpms: AVALONOS_TEST_BUILD must be 0 or 1" >&2; exit 2 ;;
esac
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=scripts/avalonos-keys.sh
. "$ROOT/scripts/avalonos-keys.sh"
if [[ ${AVALONOS_TEST_GNUPGHOME+x} || ${AVALONOS_TEST_PASSFILE+x} ]]; then
    [[ ${AVALONOS_TEST_BUILD:-0} == 1 && ${AVALONOS_TEST_KEY_FILE+x} ]] || { echo "sign-rpms: test signing overrides require a test key and test build" >&2; exit 2; }
fi
if [[ ${AVALONOS_TEST_KEY_FILE+x} ]]; then
    DEF_FPR=${AV_KEY_PIN^^}
fi
FPR="${AVALONOS_GPG_FPR:-$DEF_FPR}"
S="${AVALONOS_SIGNING_HOME:-$DEF_HOME}"
GNUPGHOME="${AVALONOS_GNUPGHOME:-$S/gnupg}"
PASSFILE="${AVALONOS_PASSFILE:-$S/passphrase}"
if [[ ${AVALONOS_TEST_KEY_FILE+x} ]]; then
    GNUPGHOME=${AVALONOS_TEST_GNUPGHOME:-$GNUPGHOME}
    PASSFILE=${AVALONOS_TEST_PASSFILE:-$PASSFILE}
fi
# P-L60: refuse symlinks before realpath, and reject whitespace or % in PASSFILE
# before it reaches rpmsign --define macro expansion.
av_gp="$GNUPGHOME"
while [[ $av_gp == */ && $av_gp != / ]]; do av_gp=${av_gp%/}; done
av_pf="$PASSFILE"
while [[ $av_pf == */ && $av_pf != / ]]; do av_pf=${av_pf%/}; done
GNUPGHOME="$av_gp"
PASSFILE="$av_pf"
[[ ! -L $GNUPGHOME ]] || { echo "sign-rpms: key home must not be a symlink" >&2; exit 2; }
[[ ! -L $PASSFILE ]] || { echo "sign-rpms: passfile must not be a symlink" >&2; exit 2; }
[[ $PASSFILE != *[[:space:]%]* ]] || { echo "sign-rpms: passfile path must not contain whitespace or %" >&2; exit 2; }
[[ $GNUPGHOME != *[[:space:]%]* ]] || { echo "sign-rpms: key home path must not contain whitespace or %" >&2; exit 2; }
# P-L66: outside-repo, mode 0700, and realpath run on every signing run, before --define.
av_root=$(realpath -e -- "$ROOT") || { echo "sign-rpms: invalid repo root" >&2; exit 2; }
GNUPGHOME=$(realpath -e -- "$GNUPGHOME") || { echo "sign-rpms: invalid key home" >&2; exit 2; }
PASSFILE=$(realpath -e -- "$PASSFILE") || { echo "sign-rpms: invalid passfile" >&2; exit 2; }
[[ $PASSFILE != *[[:space:]%]* ]] || { echo "sign-rpms: resolved passfile path must not contain whitespace or %" >&2; exit 2; }
[[ $GNUPGHOME != *[[:space:]%]* ]] || { echo "sign-rpms: resolved key home path must not contain whitespace or %" >&2; exit 2; }
for av_path in "$GNUPGHOME" "$PASSFILE"; do
    case "$av_path" in "$av_root"|"$av_root"/*) echo "sign-rpms: signing paths must be outside the repo" >&2; exit 2;; esac
done
[[ -d $GNUPGHOME && $(stat -c %a -- "$GNUPGHOME") == 700 ]] || { echo "sign-rpms: key home must be mode 0700" >&2; exit 2; }
export GNUPGHOME
RPMSIGN="${AVALONOS_RPMSIGN:-$(command -v rpmsign || echo "$HOME/avalonos-signing/tools/usr/bin/rpmsign")}"
[ "${FPR^^}" = "$DEF_FPR" ] \
    || { echo "sign-rpms: $FPR is not the key for AVALONOS_TEST_BUILD=${AVALONOS_TEST_BUILD:-0}" >&2; exit 1; }
mode=all
case "${1:-}" in --rpms|--repomd) mode="${1#--}"; shift;; esac
[ $# -eq 1 ] && [ -d "$1" ] || { echo "usage: $0 [--rpms|--repomd] DIR" >&2; exit 2; }
DIR="$1"
invoking_uid=$(id -u)
[[ -d $GNUPGHOME && ! -L $GNUPGHOME ]] || { echo "sign-rpms: no key home $GNUPGHOME (not the build machine?)" >&2; exit 1; }
[[ $(stat -c %u -- "$GNUPGHOME") == "$invoking_uid" ]] || { echo "sign-rpms: key home $GNUPGHOME is not owned by uid $invoking_uid" >&2; exit 1; }
[[ -f $PASSFILE && ! -L $PASSFILE && $(stat -c %a -- "$PASSFILE") == 600 ]] \
    || { echo "sign-rpms: $PASSFILE missing or not mode 0600" >&2; exit 1; }
[[ $(stat -c %u -- "$PASSFILE") == "$invoking_uid" ]] \
    || { echo "sign-rpms: $PASSFILE is not owned by uid $invoking_uid" >&2; exit 1; }
gpg --batch --list-secret-keys "$FPR" >/dev/null 2>&1 \
    || { echo "sign-rpms: secret key $FPR not in $GNUPGHOME" >&2; exit 1; }

if [[ ${AVALONOS_TEST_KEY_FILE+x} ]]; then
    secret_fpr=$(gpg --batch --with-colons --list-secret-keys "$FPR" 2>/dev/null | awk -F: '$1=="sec" {primary=1; next} $1=="ssb" {primary=0} $1=="fpr" && primary {print toupper($10); primary=0}') || { echo "sign-rpms: cannot inspect secret key" >&2; exit 1; }
    [[ $secret_fpr == "$DEF_FPR" ]] || { echo "sign-rpms: secret primary key does not match test key" >&2; exit 1; }
fi

sign_rpms() {
    shopt -s nullglob; local rpms=("$DIR"/*.rpm); shopt -u nullglob
    [ ${#rpms[@]} -gt 0 ] || { echo "sign-rpms: no RPMs in $DIR" >&2; exit 1; }
    "$RPMSIGN" --addsign \
        --define "_gpg_path $GNUPGHOME" \
        --define "_gpg_name $FPR" \
        --define "_gpg_sign_cmd_extra_args --batch --pinentry-mode loopback --passphrase-file $PASSFILE" \
        "${rpms[@]}" >/dev/null
    echo "sign-rpms: signed ${#rpms[@]} RPMs with $FPR"
}
sign_repomd() {
    local md="$DIR/repodata/repomd.xml"
    [ -f "$md" ] || { echo "sign-rpms: $md missing (run createrepo_c first)" >&2; exit 1; }
    rm -f "$md.asc"
    gpg --batch --yes --pinentry-mode loopback --passphrase-file "$PASSFILE" \
        --local-user "$FPR" --armor --detach-sign --output "$md.asc" "$md"
    echo "sign-rpms: signed $md"
}
case "$mode" in
    rpms) sign_rpms ;;
    repomd) sign_repomd ;;
    all)
        sign_rpms
        createrepo_c --quiet --update ${SOURCE_DATE_EPOCH:+--revision "$SOURCE_DATE_EPOCH" --set-timestamp-to-revision} "$DIR"
        sign_repomd ;;
esac
