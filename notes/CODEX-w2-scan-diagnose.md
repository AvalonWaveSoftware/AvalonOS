# w2-scan-diagnose

Added a single-pass diagnostic scan interface and `--diagnose` output, with fixed
step and error-class labels, unchanged normal reports and exit codes, and tests
for runner failure, invalid main configuration, unstable dumps, and redaction.
Documented the flag in packaging/integrity/README.md; no dedicated scanner doc
exists in the docs vault.

CERT self-check: ERR33-C/ERR34-C: errors are checked and scan failures remain
closed; STR02-C: diagnostic labels are selected from fixed strings; MSC41-C:
external errors and values are never included in diagnostics; ENV33-C: runner
and its fixed executable, cleared environment and arguments are unchanged.

Gap: Cargo is unavailable on this machine, so Rust tests could not be executed.
