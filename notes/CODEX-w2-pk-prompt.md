# w2-pk-prompt handoff

- Added the Ratatui prompt binary and its module. It reads one bounded framed JSON request with `message`, `action_id`, and a nonempty array of username strings in `identities`. Display text has terminal control and bidi-control characters removed; identities containing them are rejected so the displayed and returned names agree. The UI draws to `/dev/tty`, masks the password, supports identity selection and cancellation, and emits a framed JSON response on stdout. The password and serialized response buffers are zeroized; input is limited to 1024 characters.
- Corrected the user agent executable path and hardening, and configured the last-resort unit to use the registrar's `--can-fallback` condition. Reviewed the niri rule: its anchored `org.avalonos.polkit` app-id and floating setting already match the intended window, so it was left unchanged.
- Added TestBackend coverage for the hint, fingerprint line and masked password, framed JSON submission/cancellation tests, and identity validation coverage.

## CERT self-check

Runtime errors are propagated or fail closed; terminal cleanup is attempted on exit. Request frame size is bounded by the shared reader; identity count and length and password length are bounded. Untrusted display text is filtered and names are validated. No shell or subprocess is invoked, and no password is put in arguments, environment, or logs. The password and response serialization buffers use zeroizing storage, including replacing rather than truncating the password on backspace. Palette reads are bounded; no persistent files are written by the prompt. Cleanup failures in `Drop` are necessarily best effort.

## Gaps and integration checks

- Cargo is unavailable here; tests and compilation were not run. The separate dependency job must add ratatui, crossterm, serde, serde_json, and zeroize to this crate before building, then run `cargo test -p polkit-agent` from `rust/`.
- The registrar must send identities as username strings and implement `--can-fallback` (exit 0 when its lock is free, 1 otherwise). A lock-free check alone does not hold the lock through lxpolkit registration; integration must ensure the registrar and fallback cannot race during startup/handoff, as required by the polkit design.
- Verify in a graphical session that the launcher assigns `org.avalonos.polkit`, the rule floats the window, `/dev/tty` input and terminal restoration work, and OnFailure/fallback and subsequent registrar recovery behave as designed. The look-alike prompt risk is an accepted design risk.
