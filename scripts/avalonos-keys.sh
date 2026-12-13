# shellcheck shell=bash
# shellcheck disable=SC2034  # variables are used by the scripts that source this file
# AvalonOS RPM signing keys, one per build kind (Code Security P-L11; Master
# Chief 2026-11-14 16:15 CT: "Yes, use a separate signing key for test builds.").
#   release (AVALONOS_TEST_BUILD=0): production key; trusts ONLY that key
#   QA test (AVALONOS_TEST_BUILD=1):  TEST key;      trusts ONLY that key
# A release must never contain or trust the test key (and vice versa).
# Sourced by build-rpms.sh, render-kickstart.sh, build-iso.sh, verify-iso.sh
# and check-signatures.sh after they set ROOT.
AV_PROD_NAME=RPM-GPG-KEY-avalonos
AV_PROD_PIN=f0aa82e5feb779364658a18d96508b1357fdab48
AV_TEST_NAME=RPM-GPG-KEY-avalonos-test
AV_TEST_PIN=f2bc6934fb6501b6114177a7e221dd18ae8eaae9
# Key-file names as whole words (the test name extends the production one).
AV_PROD_NAME_RE='RPM-GPG-KEY-avalonos([^-A-Za-z0-9]|$)'
AV_TEST_NAME_RE='RPM-GPG-KEY-avalonos-test'
case "${AVALONOS_TEST_BUILD:-0}" in
    0) AV_KEY_NAME=$AV_PROD_NAME AV_KEY_PIN=$AV_PROD_PIN
       AV_OTHER_NAME_RE=$AV_TEST_NAME_RE AV_OTHER_PIN=$AV_TEST_PIN ;;
    1) AV_KEY_NAME=$AV_TEST_NAME AV_KEY_PIN=$AV_TEST_PIN
       AV_OTHER_NAME_RE=$AV_PROD_NAME_RE AV_OTHER_PIN=$AV_PROD_PIN ;;
    *) echo "AVALONOS_TEST_BUILD must be 0 or 1" >&2; exit 2 ;;
esac
AV_KEY_FILE="$ROOT/keys/$AV_KEY_NAME"
if [[ ${AVALONOS_TEST_KEY_FILE+x} ]]; then
    [[ ${AVALONOS_TEST_BUILD:-0} == 1 ]] || { echo "avalonos-keys: test key requires AVALONOS_TEST_BUILD=1" >&2; exit 2; }
    av_root=$(realpath -e -- "$ROOT") || { echo "avalonos-keys: invalid repo root" >&2; exit 2; }
    AV_KEY_FILE=$(realpath -e -- "$AVALONOS_TEST_KEY_FILE") || { echo "avalonos-keys: invalid test key path" >&2; exit 2; }
    case "$AV_KEY_FILE" in "$av_root"|"$av_root"/*) echo "avalonos-keys: test key must be outside the repo" >&2; exit 2;; esac
    [[ -f $AV_KEY_FILE ]] || { echo "avalonos-keys: test key must be a regular file" >&2; exit 2; }
    av_cr=$'\r'
    grep -Eq "^-----BEGIN PGP PUBLIC KEY BLOCK-----${av_cr}?$" "$AV_KEY_FILE" \
        || { echo "avalonos-keys: expected an armored public key" >&2; exit 2; }
    av_priv_rc=0
    grep -Eq "^-----BEGIN PGP PRIVATE KEY BLOCK-----${av_cr}?$" "$AV_KEY_FILE" || av_priv_rc=$?
    [[ $av_priv_rc == 1 ]] || { echo "avalonos-keys: expected an armored public key" >&2; exit 2; }
    av_key_info=$(
        av_gpg_home=$(mktemp -d) || exit 3
        trap 'rm -rf -- "$av_gpg_home"' EXIT
        trap 'exit 1' HUP INT TERM
        chmod -- 700 "$av_gpg_home" || exit 3
        gpg --batch --homedir "$av_gpg_home" --show-keys --with-colons "$AV_KEY_FILE" 2>/dev/null
    ) || {
        av_rc=$?
        if [[ $av_rc == 3 ]]; then
            echo "avalonos-keys: cannot create temporary key home" >&2
        else
            echo "avalonos-keys: cannot read test key" >&2
        fi
        exit 2
    }
    av_record_rc=0
    printf '%s\n' "$av_key_info" | awk -F: '$1=="sec" || $1=="ssb" {found=1} END {exit !found}' || av_record_rc=$?
    case $av_record_rc in
        0) echo "avalonos-keys: test key must be public-only" >&2; exit 2 ;;
        1) ;;
        *) echo "avalonos-keys: cannot inspect test key records" >&2; exit 2 ;;
    esac
    av_fpr=$(printf '%s\n' "$av_key_info" | awk -F: '$1=="pub" {n++; primary=1; next} $1=="sub" {primary=0} $1=="fpr" && primary {print tolower($10); primary=0} END {if (n != 1) exit 1}') || { echo "avalonos-keys: expected exactly one primary key" >&2; exit 2; }
    [[ $av_fpr =~ ^[0-9a-f]{40}$|^[0-9a-f]{64}$ && $av_fpr != "$AV_PROD_PIN" ]] || { echo "avalonos-keys: invalid or production fingerprint" >&2; exit 2; }
    printf '%s\n' "$av_key_info" | awk -F: '$1=="uid" && index($10,"TEST-ONLY") {found=1} END {exit !found}' || { echo "avalonos-keys: test key needs a TEST-ONLY uid" >&2; exit 2; }
    AV_KEY_PIN=$av_fpr AV_TEST_PIN=$av_fpr
fi
# Short key IDs as rpm prints them in signature headers ("Key ID ...").
AV_KEY_ID="${AV_KEY_PIN: -16}"
AV_OTHER_ID="${AV_OTHER_PIN: -16}"
