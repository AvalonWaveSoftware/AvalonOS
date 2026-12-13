# cx40 Software Center work notes

## Summary

Renamed the Rust update-center crate to software-center, its library to software_center, and its main binary to avalonos-software-center. Updated the workspace, lockfile and Rust imports, including existing tests. Extended terminal text filtering to remove bidi controls and used that filter in the UI, with a unit test.

This is **not a complete implementation of the brief**. The current UI and backend still implement the old Updates application, including its legacy privileged transaction paths. Do not ship it as the v6-c Software Center. Browse, Search, Installed, Categories, Sources, documentation, new review/confirmation screens, History/undo, Help/More, the new helper protocol, and their required tests remain to be implemented. Existing review screens still need Cancel as the default. Existing process execution and other paths need a full security review against the brief.

## Files

- `rust/update-center/` moved to `rust/software-center/`; Cargo manifest, Rust imports and binary test references updated.
- `rust/Cargo.toml` and `rust/Cargo.lock`: renamed workspace package.
- `rust/software-center/src/sanitize.rs` and `src/ui/mod.rs`: remove bidi controls from rendered data; add a filter test.
- `notes/CODEX-cx40-sc-tui.md`: this record.

## Verification and open questions

Cargo is unavailable on this machine, so no Rust build or tests were run. Packaging, launchers and other repository references to the old binary have not been migrated; coordinate those changes with the packaging work. Helper request/response schemas and plan discovery must be reconciled with the companion helper implementation before wiring actions.

## CERT self-check

Partial only: text filtering now removes terminal control and bidi characters. The pre-existing code has not been brought into compliance with all required rules: child processes, bounded reads/counts, validation, privilege boundaries and runtime error handling require further work. No new privileged actions or file-writing mechanisms were added. No secrets were used.
