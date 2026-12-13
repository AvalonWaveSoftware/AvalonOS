# n11: polkit helper deadline

P-L55: The helper receives a single 30-second deadline starting before spawn, shared by the protocol exchange and process completion. A worker runs the existing bounded parser with nonblocking pipes, checking the deadline and cancellation for reads and writes; the caller waits on a timed channel and joins the worker. Timeout, cancellation, protocol errors, thread errors, and unsuccessful or late exit fail authentication. The helper is killed on failure and reaped, with no child mutex held over the blocking reap or worker wait. The worker's password copy is Zeroizing and the original request buffer retains its existing Zeroizing lifetime. The prompt's separate behavior is unchanged.

Added tests for a stalled child (including an ECHILD reaping check), successful exchange, late response, success followed by a stalled exit, and cancellation. The tests use /bin/sleep and /usr/bin/python3 as fake helpers. `git diff --check` passes. Cargo and rustc are not installed here, so compilation and test execution remain unverified and must be run in a Rust-enabled environment.

CERT self-check:
- MEM: existing MAX_FRAME and 256-message limits remain; worker pipes and password are dropped on exit.
- ERR33-C: errors fail closed; production code does not unwrap or expect. Kill errors are followed by reap attempts; OS failures are propagated where possible.
- STR02-C: existing validation and helper parser remain in force; no new external protocol strings are accepted.
- INT30-C/INT32-C: deadline construction is checked, remaining durations use saturating subtraction, and retry sleeps are bounded.
- ENV33-C/ENV03-C: production helper remains a fixed absolute executable with cleared, fixed environment and no shell; test helpers are fixed paths.
- POS/CON: cancellation kills the child; timed completion kills and reaps it, and the worker uses nonblocking pipes so inherited pipe descriptors cannot strand it. No mutex is held across the worker/channel wait or blocking reap.
- FIO: no new filesystem access or file writes in production; existing pipe handling is bounded and errors fail closed.
- MSC41-C: no password logging, argv, or environment; the additional worker-owned copy is Zeroizing.

SP 800-193 is not specifically assigned to this finding in the brief; no firmware protection, detection, or recovery mechanism is changed.

Gaps: tests depend on the stated helper paths and have not been executed on this machine. As with ordinary process control, a kernel-stuck child or OS-level kill/wait failure is outside a userspace deadline's ability to guarantee immediate reaping.
