# k3 helper apps notes

## Gaps and verification

Cargo is unavailable on this host, as the brief anticipated. Compilation and the existing and new Rust tests have not been run. `git diff --check` passes. The UI integration, synchronous helper calls, output truncation and partial-source gaps described in `evid/CODEX-e1-wire-app.md` and `evid/CODEX-f4-docs-hook.md` remain outside this job. The new fake-runner tests cover the docs options, remote removal and history failure after an install, repo edit and remote removal; they do not exercise every verb or every history failure path. Remote-add's underlying add operation still uses the production root, so its successful path is not covered with a temporary root here.

## Changes and history audit

RPM install and its replacement-check preview explicitly pass `tsflags=nodocs` when the docs choice is false or omitted, and `tsflags=` when true. Undo of removal uses the default false choice. Flatpak does not use the dnf option. The library comment now distinguishes its read-only dispatch from the independently authorized mutating binaries.

Audit of all helper binaries and their dispatched modules before this change:

| Wrapper / verbs | Previous history behavior |
| --- | --- |
| sc-apps: install, remove, update, undo | One append on success, but lacked uid and result. |
| sc-update-all: update-all | One append for success or partial outcome, with uid but using action and outcome as result; update-all-plan is read-only. |
| sc-docs: docs-default, repair-dnf-config, docs-restore, docs-undo | One success append; partial reinstall failure also records failure. docs-state is read-only. History errors were generic. |
| sc-core-source: core-on, core-off | One success append; history errors were generic. |
| sc-source: repo-add | One success append with action and no uid/result. |
| sc-source: repo-edit, repo-enable, repo-disable, repo-remove, repo-undo | One success append, but a failed append rolled back the completed change and was reported generically. |
| sc-source: remote-add, flathub-readd | One success append with action and no uid/result. |
| sc-source: remote-remove | No history append. repo-list and remote-list are read-only. |

Success entries now include verb, caller uid and result=ok. Update-all retains its partial outcome in a separate field and marks partial results accordingly. App history deserialization accepts older records without uid/result. Source management no longer rolls back on a history failure; relevant wrappers report `history-failed`. Existing app/source-add behavior already preserves completed operations on append failure. Docs and core-source now report history errors distinctly. History records do not include key material.

## CERT self-check

- MEM: no unsafe or recursion added. Existing helper runner caps child streams; existing parsers do not uniformly cap individual lines or entry counts and do not always show a truncation marker. UI inventory bounds remain incomplete per the evidence.
- ERR33-C/ERR: new results are handled; no runtime unwrap/expect/panic added. Existing partial source acquisition and `failed_sources` production remain incomplete as noted above; this job does not change UI acquisition.
- STR: new history fields are validated inputs or fixed strings, and commands use argument vectors. This job adds no view text from external tools. Existing view sanitization and integration gaps are described in the evidence.
- INT30/INT32: no new arithmetic on sizes or counts. Existing SHA-256 uses deliberate wrapping arithmetic; other pre-existing bounds were not comprehensively audited.
- CON: no shared mutable state or threads added. Existing UI helper calls remain synchronous, as the evidence records. The helper runner uses worker threads/channels for child I/O.
- FIO45/FIO06, POS, ENV33-C/ENV03-C: no new processes or temporary files; existing helper runner uses fixed absolute executable paths, cleared environment, bounded output and timeouts. It sets PATH and LC_ALL rather than LANG. Existing library read-only authorization command helper lacks a timeout; UI helper-client limitations remain in the evidence. History uses the existing secured append routine.
- MSC41-C: no secrets added to arguments, environment or history.
