# g1-test-pins-gitleaks

Replaced the hard-coded pin assertions with comparisons to the sourced pins and fingerprints read from the production and test key files. Fingerprints use the first GnuPG fingerprint record, lower-cased, with a temporary GNUPGHOME under the existing cleaned-up temporary directory.

CERT self-check: command failures propagate through `set -euo pipefail` (ERR33-C); key paths and fingerprint values are quoted, and empty fingerprints fail the test (STR02-C); `mktemp -d` creates the isolated GnuPG home and the existing EXIT trap removes it (FIO21-C); no secret material is added to logs, arguments, or environment (MSC41-C).

Verification: `bash -n` passed; `grep -nE '[0-9a-f]{40}'` returned no matches. The full test could not run because `gpg` is unavailable on PATH (exit 127).
