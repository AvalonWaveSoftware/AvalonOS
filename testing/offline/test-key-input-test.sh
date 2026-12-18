#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
t=$(mktemp -d)
trap 'rm -rf -- "$t"' EXIT
mkdir -m 700 "$t/gpg"
gpg --batch --homedir "$t/gpg" --pinentry-mode loopback --passphrase '' --quick-gen-key 'VM TEST-ONLY <vm@example.invalid>' ed25519 sign 0 >/dev/null 2>&1
gpg --batch --homedir "$t/gpg" --armor --export > "$t/good.asc"
gpg --batch --homedir "$t/gpg" --armor --export-secret-keys > "$t/secret.asc"
sed 's/PRIVATE KEY BLOCK/PUBLIC KEY BLOCK/g' "$t/secret.asc" > "$t/disguised.asc"
fpr=$(gpg --batch --homedir "$t/gpg" --with-colons --list-keys | awk -F: '$1=="fpr" {print tolower($10); exit}')
mkdir -m 700 "$t/other"
gpg --batch --homedir "$t/other" --pinentry-mode loopback --passphrase '' --quick-gen-key 'Ordinary <ordinary@example.invalid>' ed25519 sign 0 >/dev/null 2>&1
gpg --batch --homedir "$t/other" --armor --export > "$t/bad.asc"
check() { env -u AVALONOS_TEST_KEY_FILE -u AVALONOS_TEST_BUILD ROOT="$ROOT" "$@"; }
pin_home=$(mktemp -d "$t/pin-gpg.XXXXXXXX")
prod_fpr=$(GNUPGHOME="$pin_home" gpg --batch --show-keys --with-colons "$ROOT/keys/RPM-GPG-KEY-avalonos" | awk -F: '$1=="fpr" {print tolower($10); exit}')
test_fpr=$(GNUPGHOME="$pin_home" gpg --batch --show-keys --with-colons "$ROOT/keys/RPM-GPG-KEY-avalonos-test" | awk -F: '$1=="fpr" {print tolower($10); exit}')
[[ -n $prod_fpr && -n $test_fpr ]]
check env EXPECTED="$prod_fpr" bash -c '. "$ROOT/scripts/avalonos-keys.sh"; [[ $AV_KEY_PIN == "$AV_PROD_PIN" && $AV_PROD_PIN == "$EXPECTED" ]]'
check env AVALONOS_TEST_BUILD=1 EXPECTED="$test_fpr" bash -c '. "$ROOT/scripts/avalonos-keys.sh"; [[ $AV_KEY_PIN == "$AV_TEST_PIN" && $AV_KEY_PIN == "$EXPECTED" ]]'
reject() {
    local rc=0
    check env AVALONOS_TEST_BUILD="$1" AVALONOS_TEST_KEY_FILE="$2" bash -c '. "$ROOT/scripts/avalonos-keys.sh"' >/dev/null 2>&1 || rc=$?
    [[ $rc == 2 ]] || { echo "expected exit 2, got $rc" >&2; exit 1; }
}
reject 0 "$t/good.asc"
reject 1 "$ROOT/keys/RPM-GPG-KEY-avalonos-test"
reject 1 "$t/bad.asc"
rc=0
msg=$(check env AVALONOS_TEST_BUILD=1 AVALONOS_TEST_KEY_FILE="$t/disguised.asc" bash -c '. "$ROOT/scripts/avalonos-keys.sh"' 2>&1) || rc=$?
[[ $rc == 2 ]]
printf '%s\n' "$msg" | grep -F -q 'test key must be public-only'
check env AVALONOS_TEST_BUILD=1 AVALONOS_TEST_KEY_FILE="$t/good.asc" EXPECTED="$fpr" bash -c '. "$ROOT/scripts/avalonos-keys.sh"; [[ $AV_KEY_PIN == "$EXPECTED" && $AV_TEST_PIN == "$EXPECTED" && $AV_KEY_FILE == "$AVALONOS_TEST_KEY_FILE" && $AV_KEY_ID == "${EXPECTED: -16}" ]]'
echo 'test-key-input: PASS'
