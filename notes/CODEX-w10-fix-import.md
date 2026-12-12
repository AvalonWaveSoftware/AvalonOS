# w10-fix-import

- Exposed the UI from the library and retained the binary's local UI so its existing test-only worker harness remains available. The binary imports the library's backend modules at its root; all UI crate-root references now resolve to the same library modules in both targets.
- Reviewed all files under `src/ui/`, including the modules included by `#[path]`. Standardized existing `software_center::` references to `crate::`; fixed the history view's undeclared direct `libc` reference using the existing `nix::libc` re-export. Replaced the unreachable error branch for the infallible TestBackend terminal constructor.
- The small, targeted import fix does not warrant the brief's approximate 150–300 line size; existing UI and binary tests exercise these modules when built.

## CERT self-check

The change adds no commands, external input, arithmetic, filesystem writes, secret handling, or runtime unwrap/expect calls. The history open flags retain no-follow and close-on-exec behavior. Existing code outside this change was not audited comprehensively for CERT compliance.

## Verification and gaps

- Reviewed UI crate-root paths against both target roots and ran `git diff --check`.
- Cargo and rustc are not installed in this environment; build and tests could not be run. Run `cargo build -p software-center` and `cargo test -p software-center` from `rust/` on a suitable Rust toolchain.
