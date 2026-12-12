# Software Center helper work

## Summary

This is an incomplete, fail-closed scaffold, not a functional Software Center helper. Five separate executables have restricted verb lists, a bounded stdin reader, a strict empty request schema, caller UID/wheel checks, a JSON result, and no enabled privileged operations. The policy and wheel rule implement the requested five polkit boundaries. Package and source-name validation prototypes and unit tests are included but are not connected to transactions. Do not package or deploy this as a completed helper.

## Files

- `rust/Cargo.toml`: register the workspace member.
- `rust/sc-helper/Cargo.toml`, `rust/sc-helper/src/lib.rs`, `rust/sc-helper/src/bin/*.rs`: fail-closed scaffold and tests.
- `packaging/sc-helper/org.avalonos.softwarecenter.policy`, `packaging/sc-helper/50-avalonos-softwarecenter.rules`: polkit policy and rule.
- `notes/CODEX-cx40-sc-helper.md`: this record.

## Outstanding work and questions

- All actual operations, request schemas, TUI contract integration, locking, history and undo are missing. The empty schema is a placeholder; valid real requests are rejected. Verb spellings must be reconciled with the TUI contract.
- Implement exact package resolution, replace checking, docs, plan re-resolution and drift handling, RPM and Flatpak source operations, secure DNS-pinned fetch and redirects, key and metadata verification, atomic file operations, scanner rollback, and all specified read-back. Implement per-operation tests with a trait-based fake runner. The current name checks are prototypes, not a complete Unicode Cf or confusable implementation, and must not be used as a security boundary without completing them.
- `Cargo.lock` is not updated. Cargo is unavailable here; no compilation, tests, or Fedora/polkit runtime verification was possible. Confirm packaged dependency versions and update the lockfile in a Fedora build environment.
- Verify the `id`/`getent` UID and supplementary-group lookup behavior on Fedora and avoid relying on this scaffold until tested. The full implementation should centralize executable paths and use the required runner abstraction.

## CERT self-check

The scaffold uses no shell, clears the child environment, fixes child program paths, bounds request and child output reads, checks caller UID syntax, and refuses all operations. It does not yet implement the file, transaction, network, logging, locking or rollback requirements, so no claim of CERT compliance is made for the intended helper. stdout errors are not currently propagated. No passwords or keys are accepted or logged.
