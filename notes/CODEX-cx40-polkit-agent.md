# cx40 polkit agent work notes

## Summary

Incomplete. Added a small, standalone foundation for a request lifecycle and bounded non-secret framing over an already connected stream. It is not a functioning authentication agent and must not be installed or enabled. The registrar, prompt, helper conversation, authentication-agent D-Bus interface, cancellation handling, lock and fallback units, window rule, and secret handoff remain to be implemented. No production authentication flow uses the new code.

## Files

- `rust/Cargo.toml`: add the new crate to the workspace.
- `rust/polkit-agent/Cargo.toml`: crate manifest.
- `rust/polkit-agent/src/lib.rs`: request lifecycle and bounded framing, with unit tests.
- `notes/CODEX-cx40-polkit-agent.md`: these notes.

## Open questions and verification

- Confirm Fedora 44's packaged niri service activates `graphical-session.target`, as required by the design.
- Confirm Fedora 44's exact polkit helper protocol and zbus/zbus_polkit APIs on the target, including cancellation and registration, before implementing the integration. Upstream reference: https://github.com/polkit-org/polkit/blob/main/src/polkitagent/polkitagentsession.c.
- The allowed dependency list omits the `zeroize` crate, although the brief requires password zeroization. Resolve an approved, compiler-resistant zeroization mechanism compatible with `unsafe_code = forbid` before handling passwords.
- Cargo and rustc are unavailable here; neither compilation nor the unit tests were run. Run `cargo test -p polkit-agent` and the full workspace checks on Fedora 44 after completing the implementation. `git diff --check` passed for tracked changes.

## CERT self-check

- The framing functions bound payload lengths and reject oversized and truncated input. They are explicitly for non-secret data only; there is no password implementation.
- The state machine rejects out-of-order and post-completion events. It is a foundation, not a concurrency or cancellation implementation.
- The new library launches no children, writes no files, and logs no data. Consequently the child environment, secure lock creation, and secret handling requirements are not yet implemented or verified.
- Runtime code propagates I/O errors and uses no `unwrap`; tests use only fake data. The security of the eventual agent has not been assessed.
