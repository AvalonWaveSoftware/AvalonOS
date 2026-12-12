# w5-fix-help

- Replaced the More menu's indexed array of non-Copy `Action` values with a match that constructs the selected action. An invalid selection returns `Action::None` without panicking.
- Added unit tests for all menu selections, navigation at both boundaries, and help/menu shortcuts.
- Reviewed `help.rs`, `tabs.rs`, `hints.rs`, and `helper_client.rs` for similar borrow/move errors. `Tab` is Copy; the inspected `matches!` expressions do not bind or move their payloads. No further comparable issue was found by inspection.

## CERT self-check

The change adds no runtime unwraps, external input, process execution, file operations, secret handling, or unchecked arithmetic. The menu retains saturating navigation and handles an unexpected index without indexing or panicking. This is a scoped review, not a certification of the existing helper client.

## Verification and gaps

`git diff --check` passed. Rust compilation and unit tests could not be run: neither cargo nor rustc is available on this machine. Run the software-center tests with the specified Rust toolchain when available.
