# Timeout caller changes

Updated installation, documentation, sources, removal, settings and update-all helper transport errors to use the shared descriptions. Settings now reports errors from both reading and changing the preference. Update-all reports plan, source lookup and apply transport errors; its timeout result closes to the main screen without offering a retry. Plan drift and helper-level refusal wording remain unchanged. Added fake-call tests for timeout, cancellation and other errors in each view, plus update-all source lookup and plan drift coverage.

CERT self-check: ERR33-C: each affected helper transport error is displayed; no runtime unwrap, expect or panic was added. STR02-C and MEM: descriptions are bounded by the helper client and existing view sanitizers are retained; only fixed action labels and the helper client's safe error displays are used. Existing result-level paths were left intact.

Verification: `git diff --check` passed. Cargo and rustc are unavailable on this machine, so compilation and unit tests could not be run. The new tests and call signatures were reviewed against the existing code; they should be run in a Rust-enabled environment.
