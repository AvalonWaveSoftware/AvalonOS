# n6 failed transaction history

- Record a `failed` result for a nonzero transaction exit and `unknown` for a runner error, for both RPM and Flatpak. Preserve the original error even if the clock, encoding, or history append fails. Successful transaction history retains its existing error behavior.
- Reject undo for any explicitly non-`ok` result. Missing results on legacy entries deserialize as `ok`; an explicitly empty result is rejected. Validation and pre-transaction checks still return without writing history.
- Added Fake-runner tests for both failure modes and package kinds, failure details and entry fields, refused undo, legacy undo, validation refusals without history, and failed appends. Existing tests cover successful undo and success-path append failure.

## CERT self-check

- MEM: Owned values and bounded existing inputs; no unsafe code or new manual memory management.
- ERR33-C: Results are handled; failure-history errors are intentionally ignored to preserve the original transaction error. No new runtime unwrap, expect, or panic.
- STR02-C: Existing package/reference validation precedes transactions and history writes; recorded versions retain existing validation.
- INT30-C / INT32-C: No new runtime arithmetic; existing bounds remain unchanged.
- ENV33-C / ENV03-C: No shell or environment changes; existing runner and fixed program paths remain in use.
- POS / CON: Existing filesystem and concurrency behavior is unchanged; no new synchronization or process execution mechanism.
- FIO: All appends continue through `core::history_append`; history reads retain existing descriptor checks. Failure to append is deliberately best-effort on the failure path.
- MSC41-C: Only existing history fields and a result are recorded; no command output, environment, or secrets are added.

## Gaps and verification

- `git diff --check` passed. Cargo and rustc are unavailable on this machine, so the new and existing tests could not be compiled or run; they require a Rust toolchain in the target build environment.
- Recording is best-effort if history storage or the system clock fails; this preserves the requested original error but may leave no failure record. Existing history size and ID collision limitations remain outside this change.
- SP 800-193 Protect/Detect/Recover is not called out for this job; this change concerns transaction audit history rather than platform firmware integrity.
