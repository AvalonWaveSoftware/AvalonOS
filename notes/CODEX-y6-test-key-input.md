# y6-test-key-input

Added a test-build-only external armored public key input, validating its canonical location, primary fingerprint and TEST-ONLY UID while preserving the release pin and default key selection. RPM source staging uses the selected public key under the existing test key name. Test signing can select an external key home and passphrase file and checks the home permissions and secret primary fingerprint. Documented the VM-proof workflow and registered a generated-key offline gate.

CERT self-check: ENV02-C/ENV03-C: canonicalize and validate supplied paths and reject repository-contained inputs; STR02-C: validate the fingerprint, key count and UID; ERR33-C: fail on failed path, key parsing and signing checks; FIO15-C: require mode 0700 for the external test key home and retain the passfile mode check; MSC41-C: do not print passphrases or store private keys in the repository. The release trust anchor remains unchanged.

Gaps: shell syntax and git diff whitespace checks passed. The generated-key test could not run on this machine because gpg is unavailable (exit 127). Full RPM/ISO build and signing verification require the build environment and were not run.
