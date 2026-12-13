# w3b-sch-source work notes

Implemented the protected RPM source `core-on` and `core-off` helper entry point. It authorizes first, bounds and strictly parses requests, locks, checks the protected ID and exact `TURN OFF` confirmation, preserves recognized enabled-only overrides, atomically writes and scans the override, and appends successful changes to history. Added unit tests for confirmation, override parsing and off/on behavior with a fake runner and temporary root.

## CERT self-check

The entry point uses the shared runner (fixed executable paths and cleared environment), lock, scan rollback, atomic configuration writer, and history writer. Override reads use `O_NOFOLLOW`, a size limit, and file ownership/link/mode checks. Inputs and accepted override keys are bounded and validated. Runtime paths do not use `unwrap` or `expect`. No keys, passwords, or tokens are logged. Existing shared primitives and parent directory traversal have not been independently audited here.

## Gaps

This job is incomplete. `sc-source` is unchanged: third-party repository add, edit, enable, disable, remove and undo, key handling and required source tests remain to be implemented. The requested source history retention, undo validation and audit behavior are therefore also absent. The protected-source history currently records successful changes only; if history append fails after a successful scan, the source change may already have taken effect even though the helper reports failure. Journal auditing and failure history are not implemented. The helper's exit/error behavior and integration with its caller require review. No Rust toolchain is available on this machine, so the changes and unit tests have not been compiled or run. Do not ship this as a completed security boundary without completing and validating the remaining work.
