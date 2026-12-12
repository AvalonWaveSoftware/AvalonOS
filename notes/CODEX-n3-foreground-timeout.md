# n3 foreground timeout

- Removed the private process group from the actual spawn path (`run_args`, called by `run`), so pkexec inherits the caller's group. Cleanup sends a kill only to the direct child and waits for it; it never signals the caller's process group. Pipe threads are still detached on early returns when descendants hold pipes open.
- Changed the timeout display to say the helper may still be running and to check History. Added `describe` with timeout and cancellation wording, control-character removal from the action, and a 240-character limit. The brief restricts edits to this file; wiring callers to `describe` is outside this change.
- Added tests for all error descriptions, sanitization and length, inherited process group through the actual runner, and direct-child cleanup. Retained the deadline tests for a descendant holding stdout and a blocked writer, and updated the existing timeout assertion.

## CERT self-check

- MEM: Existing request and response size limits remain unchanged; the new description is limited to 240 Unicode scalar values.
- ERR33-C: No runtime unwrap, expect, or panic was added. Cleanup remains best effort: kill and wait errors are intentionally discarded so the original timeout/protocol error is preserved; failure to kill or reap cannot be reported separately and a failed kill could make wait block. This existing limitation needs a broader cleanup/error-handling design to eliminate.
- STR02-C: Action control characters are stripped and the displayed string is bounded. Error display uses fixed messages rather than embedded I/O error details.
- INT30-C/INT32-C: Description sizing uses saturating subtraction; existing deadline uses elapsed time and saturating subtraction. Existing bounded parsing arithmetic is unchanged.
- ENV33-C/ENV03-C: Production still uses the fixed pkexec path, no shell, cleared environment, fixed PATH and locale, and the existing validated agent environment exceptions. The fixed shell script is test-only. The existing weaker validation of DBUS_SESSION_BUS_ADDRESS and XDG_SESSION_ID is tracked separately as P-L46.
- POS/CON: Inheriting the caller's group avoids creating a background group, assuming the caller itself is foreground. No process-group signal is sent. Early-return handles detach so open descendant pipes do not delay the return; normal completion joins both threads. Detached threads may persist until their pipe closes.
- FIO: No filesystem operations or writes were added to runtime code; existing pipe I/O is bounded. Atomic file replacement and descriptor-based file checks are not applicable to this change.

## Verification and gaps

- `git diff --check` passed. Cargo, rustc, and rustfmt are unavailable, so the Rust tests and compilation could not be run here. The sandbox denied executing `/bin/ps` in a standalone probe; run the new process-group test and the existing deadline tests in the intended Linux build environment.
- Killing pkexec cannot guarantee that an already privileged helper stops. The new wording communicates this uncertainty; History may not record failed or partially applied transactions (P-L50), so History alone is not a complete record.
- SP 800-193: no firmware or platform integrity mechanism is changed, so Protect/Detect/Recover are not applicable to this narrowly scoped client change.
