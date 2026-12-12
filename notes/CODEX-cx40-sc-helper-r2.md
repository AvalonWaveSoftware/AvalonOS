# Software Center helper, round 2

## Summary

This work is incomplete and must not be deployed as a complete Software Center helper. The existing five wrappers and policy remain in place. `repo-list`, `remote-list`, and `docs-state` now accept a strict empty JSON object and return bounded read-only results. The first two return the command's UTF-8 output in `detail.output`; `docs-state` returns `detail.enabled` only when the drop-in is absent or exactly matches the owned template. Unknown or modified docs configuration fails closed. Read operations and unavailable operations acquire the same `/run/avalonos/sc.lock`, whose directory and file must be root-owned and not group/world writable. Missing `/run/avalonos` is created. Successful responses fail the process if stdout cannot be written. A runner abstraction provides fake command and docs-file results for unit tests.

The rest of the requested implementation is not done. In particular all package transactions, update-all plan/apply, source mutations, docs mutations, undo, and repair remain unavailable. These were not enabled without the replace checks, exact transaction resolution, rollback and other mandatory trust guarantees. Consequently the requested end-to-end task is not complete.

## Files changed

- `rust/sc-helper/src/readonly.rs`: read-only implementations, runner abstraction, and unit tests.
- `rust/sc-helper/src/lib.rs`: dispatch read-only requests and acquire a common lock; detect failure writing a successful result.
- `rust/sc-helper/Cargo.toml`: add the existing workspace libc dependency for `O_NOFOLLOW` and `O_CLOEXEC`.
- `notes/CODEX-cx40-sc-helper-r2.md`: this record.

The workspace registration, five binaries, policy and wheel rule were present before this round; they were retained.

## Open work and questions

- Implement the full strict request schemas and agree them with the TUI; the present TUI tree has no helper protocol integration. Read-only result shapes above are provisional.
- Implement exact package resolution, replace checking, docs restore/undo/default and repair, effective-config scan and rollback, and transaction history with safe undo. `sc-core-source` needs mandatory `TURN OFF` confirmation when disabling.
- Implement update-all planning, exact re-resolution and drift exit 75, RPM/Flatpak execution and per-ecosystem reporting.
- Implement source-name validation to the complete required Unicode coverage, secure pinned deprivileged HTTPS fetching, redirects and address checks, preview key matching, metadata signature probing, managed repo/key writes, overrides, Flatpak read-back and cleanup, tombstone, history and undo.
- Move all executable paths into one shared paths module and ensure each executable contains only its own operation implementations; the existing library dispatch does not yet satisfy the binary-level isolation requirement.
- Add complete transaction and filesystem tests with fake runners, verify Fedora CLI behavior and polkit in a VM, update the lockfile as needed, and integrate packaging. Neither cargo nor rustc is installed here, so no Rust code or unit tests could be compiled or run.
- The lock's directory identity is checked by path rather than held by a directory descriptor; this should be strengthened before privileged mutation support is enabled. Read-only commands rely on the normal root-owned `/run` hierarchy.

## Verification and CERT self-check

`git diff --check` passed. Python XML parsing confirmed five policy actions, exec paths and the three requested authorization defaults. The Rust unit tests were written but could not be run because cargo and rustc are unavailable.

The implemented commands use fixed absolute program paths and fixed argv, clear the environment, do not invoke a shell, bound input and command output, reject unknown request fields, and do not accept or log key material or passwords. Docs state opens its fixed file with `O_NOFOLLOW` and bounds reads. Locking is checked and fails closed. The existing authorization path and result handling still need a complete security review. The atomic-write, scanner, history, transaction, network and rollback CERT requirements are not implemented, so this is not a claim of compliance for the complete helper.
