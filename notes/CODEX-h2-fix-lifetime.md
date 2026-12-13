# h2 fix lifetime

- Process catalog sources sequentially through a helper, preserving order, limits, sanitization and failure reporting without coercing independently borrowed trait objects into one array.
- End the documentation selection borrow before assigning an invalid-selection status; keep the same limit and refusal behavior. Added a regression test that rejects an oversized NEVRA before calling the helper.
- Read the named modules and their call sites. Fixed test render helpers in docs_dialog and tab_installed to obtain the frame area before passing the frame mutably. The binary's separately compiled UI references helper_client, sanitize, backend, fake, dnf5daemon, flatpak, restart and palette, all already imported in main.rs; catalog and inventory are not referenced by that UI tree. Their library imports point to the tabs submodules. No additional binary import is needed in the current tree.

CERT self-check: no new unchecked runtime Result, unsafe code, command execution, external input handling, arithmetic, filesystem operation, or secret handling. Existing bounds, sanitization, and helper refusal remain in place. The added panic is confined to a test double that must never be called.

Verification and gaps: `git diff --check` passed. Cargo and rustc are unavailable on this host, as stated in the brief, so the library, binary, and tests could not be compiled or run; host `cargo test --offline -p software-center` remains required. The existing worker warning in the brief was outside this compile-error fix and was not changed.
