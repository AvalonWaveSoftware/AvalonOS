# w1-scan-dump-format

Updated the effective configuration parser to accept one optional leading dnf5 main configuration header and bare option keys as empty values. Duplicate and invalid keys remain errors. Added the captured F44 main, repository, and inventory dumps as fixtures, plus tests for those dumps, malformed headers and keys, duplicate bare keys, and required unset values.

CERT self-check: STR02-C/STR34-C key validation and existing limits are retained; ERR33-C adds no unchecked runtime result or unwrap; INT30-C retains line and count limits; MSC41-C errors remain static and do not include configuration values. Reviewed policy checks: empty values continue to fail required booleans, signing keys, and required release or managed values, while fields explicitly allowing empty remain allowed.

Verification: `git diff --check` passed. An independent Python model of the parsing rules accepted the captured main and repository dumps and loaded the inventory JSON. Gap: cargo and rustc are unavailable on this machine, so Rust compilation and unit tests could not be run.
