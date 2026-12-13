# n2 environment validation

Addressed P-L46 in `helper_client.rs`: D-Bus session addresses must use the `unix:path=` or `unix:abstract=` form, reside below the validated `XDG_RUNTIME_DIR` (or `/run/user/<uid>` if it is absent or invalid), and contain only allowed path characters and no dot components. Session IDs are limited to 1–16 ASCII alphanumeric bytes. Invalid values continue to be dropped by the existing caller. Other environment validation is unchanged.

Added focused unit tests immediately after `valid_env`, including configured and fallback runtime directories in child test processes, accepted address forms, rejected schemes, path boundaries and traversal, separators, escapes, controls, non-UTF-8 and session ID limits. The child processes avoid modifying the test runner's shared environment.

## CERT self-check

- MEM: Safe Rust; borrowed string slices and bounded inputs, no unsafe code or manual memory handling.
- ERR33-C: Invalid or non-UTF-8 values fail closed; no unwrap, expect, or panic was added to production code. Test-only process setup uses unwrap.
- STR02-C: Address path and session ID use explicit ASCII allowlists; D-Bus syntax and runtime-directory boundary are checked.
- INT30-C/INT32-C: Existing 256-byte limit remains; session IDs have a 16-byte maximum. No unchecked arithmetic was added.
- ENV33-C/ENV03-C: Invalid inputs are dropped; the existing caller clears the environment and sets fixed PATH and LC_ALL before forwarding validated values. No shell was added.
- POS/CON: Runtime directory comes from the process environment after the existing validation or from the current real UID. Tests isolate environment changes in subprocesses; no global environment mutation was added.
- FIO: No filesystem operations or writes were added by the production change; filesystem atomicity and descriptor rules are not applicable.

## Verification and gaps

Cargo and rustc are unavailable on this machine, so the Rust tests could not be compiled or run. The pre-existing `tests::validates_agent_environment` expects `session-1` to be valid for both D-Bus and session ID; it will now fail and must be updated by the owner of the existing tests module. The brief explicitly restricts edits to `valid_env` and the new test module immediately after it, so that existing test was left unchanged. Run the crate tests on a Rust 1.100 build host after coordinating that correction. SP 800-193 Protect/Detect/Recover is not applicable to this environment validation change; no firmware or platform integrity mechanism was changed.
