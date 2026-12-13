# cx40 polkit agent, round 2

## Summary

Incomplete; **do not install or enable these units**. This round adds bounded parsing of the polkit helper's line protocol, tests, and draft systemd and niri integration files. The crate still does not implement an authentication agent and no executable is provided. The existing lxpolkit startup remains in place so the current desktop authentication path is not intentionally broken. The existing workspace membership was already present.

## Files

- `rust/polkit-agent/src/lib.rs`: bounded helper-line reader, GLib-style escape decoder and message parser, plus tests. The existing request-state and socket-frame tests remain.
- `packaging/polkit-agent/avalonos-polkit-agent.service`: draft graphical-session user unit with restart and OnFailure settings.
- `packaging/polkit-agent/avalonos-polkit-lxpolkit.service`: draft fallback, gated on failed state and an exclusive flock.
- `packaging/polkit-agent/niri-window-rule.kdl`: draft floating-window rule for the fixed app ID.
- `notes/CODEX-cx40-polkit-agent-r2.md`: these notes.

## Gaps and open questions

- The registrar, D-Bus registration and methods, session subject lookup, cancellation/concurrency, helper spawning and conversation, prompt, identity chooser, password transport and zeroization, lock implementation and stopping a running fallback on registrar startup are **not implemented**. Consequently there is no end-to-end authentication or per-request fallback behavior. The unit drafts cannot provide it on their own.
- Before enabling either unit, implement and audit a shared, securely opened runtime lock and coordinated stop-then-register handoff. The fallback's `flock` pathname handling is not a substitute for that audit. Verify the failed-state check and restart/OnFailure interactions under systemd.
- The parser intentionally rejects control characters in helper messages; test this policy against Fedora's real PAM messages, including localized output. It is not yet wired to a helper. Validate escaped-message behavior against Fedora's exact polkit build.
- Integrate packaging and remove the existing niri `spawn-sh-at-startup "lxpolkit"` only when the replacement is operational. Confirm that Fedora 44's graphical session activates `graphical-session.target` and validate the window rule and fixed Alacritty app ID on the target.
- Neither cargo, rustc, nor systemd-analyze is available in this environment. No Rust compilation, unit tests, systemd validation, or live polkit tests were run. `git diff --check` passed for tracked changes. Run `cargo test -p polkit-agent` and target integration tests after completing the implementation.

## CERT self-check

- New parsing bounds line size, checks truncation and escape sequences, rejects invalid UTF-8 and terminal control characters, and fails closed on unknown messages. Tests use fake values only.
- New library code launches no processes, writes no files, and handles no passwords. Existing frame tests use fake, non-secret messages. The required secure child environments, credential handling, zeroization, and lock safety have not been implemented or assessed.
- The fallback draft uses absolute executable paths, but secure lock opening and the race-free coordination required by the brief remain unresolved. Do not deploy it as-is.
