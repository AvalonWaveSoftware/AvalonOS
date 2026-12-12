#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
t=$(mktemp -d)
trap 'rm -rf -- "$t"' EXIT
mkdir -m 700 "$t/gpg"
gpg --batch --homedir "$t/gpg" --pinentry-mode loopback --passphrase '' --quick-gen-key 'VM TEST-ONLY <vm@example.invalid>' ed25519 sign 0 >/dev/null 2>&1
gpg --batch --homedir "$t/gpg" --armor --export > "$t/good.asc"
fpr=$(gpg --batch --homedir "$t/gpg" --with-colons --list-keys | awk -F: '$1=="fpr" {print tolower($10); exit}')
mkdir -m 700 "$t/other"
gpg --batch --homedir "$t/other" --pinentry-mode loopback --passphrase '' --quick-gen-key 'Ordinary <ordinary@example.invalid>' ed25519 sign 0 >/dev/null 2>&1
gpg --batch --homedir "$t/other" --armor --export > "$t/bad.asc"
check() { env -u AVALONOS_TEST_KEY_FILE -u AVALONOS_TEST_BUILD ROOT="$ROOT" "$@"; }
check bash -c '. "$ROOT/scripts/avalonos-keys.sh"; [[ $AV_PROD_PIN == f0aa82e5feb779364658a18d96508b1357fdab48 && $AV_TEST_PIN == f2bc6934fb6501b6114177a7e221dd18ae8eaae9 && $AV_KEY_PIN == "$AV_PROD_PIN" ]]'
check env AVALONOS_TEST_BUILD=1 bash -c '. "$ROOT/scripts/avalonos-keys.sh"; [[ $AV_KEY_PIN == f2bc6934fb6501b6114177a7e221dd18ae8eaae9 ]]'
reject() {
    local rc=0
    check env AVALONOS_TEST_BUILD="$1" AVALONOS_TEST_KEY_FILE="$2" bash -c '. "$ROOT/scripts/avalonos-keys.sh"' >/dev/null 2>&1 || rc=$?
    [[ $rc == 2 ]] || { echo "expected exit 2, got $rc" >&2; exit 1; }
}
reject 0 "$t/good.asc"
reject 1 "$ROOT/keys/RPM-GPG-KEY-avalonos-test"
reject 1 "$t/bad.asc"
check env AVALONOS_TEST_BUILD=1 AVALONOS_TEST_KEY_FILE="$t/good.asc" EXPECTED="$fpr" bash -c '. "$ROOT/scripts/avalonos-keys.sh"; [[ $AV_KEY_PIN == "$EXPECTED" && $AV_TEST_PIN == "$EXPECTED" && $AV_KEY_FILE == "$AVALONOS_TEST_KEY_FILE" && $AV_KEY_ID == "${EXPECTED: -16}" ]]'
echo 'test-key-input: PASS'
