# w3a scan wiring

- Connected static provenance inventory to `scan_with`, between the initial and final effective configuration dumps on each attempt. Stable attempts merge all inventory fields and severity into the report; inventory errors fail the scan closed. Changed attempts discard their inventory and retry.
- The existing binary already scanned `/`, printed JSON findings and the final result, handled output failures, and returned 0/1/2, so it required no changes.
- Replaced inventory's unavailable direct `nix` dependency with standard-library descriptor metadata and existing `libc` open flags. Enabled its existing unit tests and added scan-level tests for findings and inventory failure.
- Audited all source files in both crates for runtime `unwrap()` and `expect()`; all occurrences found are inside test modules, so no runtime replacements were needed.

## CERT self-check

- ERR33-C: inventory errors propagate to a generic FAIL; runtime paths contain no `unwrap()` or `expect()`. The binary treats write/flush errors as failure.
- ENV33-C/ENV03-C: existing fixed dnf command, cleared environment and bounded streams remain unchanged.
- STR02-C/INT30-C: existing ID checks and inventory count/size limits remain in force. Inventory values are not echoed; error details are not emitted in the report.
- FIO: inventory retains no-follow/nonblocking opens and descriptor-based type, ownership, mode and size checks. No new persistent writes were added.
- MSC41-C: scanner errors remain generic and no configuration values or key contents are logged by the new integration.

## Verification and gaps

- `git diff --check` passes. Cargo and rustc are unavailable here, so compilation and tests could not be run; validate on the Fedora Rust toolchain.
- The brief restricts edits to named source files while the scanner manifest lacks a `tempfile` dev-dependency. The newly enabled inventory tests therefore use exclusively created, cleaned-up standard-library temporary directories; the new scan-level test follows the crate's existing directory-fixture pattern. Adding `tempfile` to the manifest and migrating these fixtures remains necessary to meet that test-fixture rule exactly.
- Existing inventory path traversal uses pathname canonicalization followed by a no-follow final open, rather than anchoring every directory component to descriptors; directory replacement races are not addressed by this wiring task.
