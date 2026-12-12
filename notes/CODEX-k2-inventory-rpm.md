# k2 inventory RPM notes

Remaining limitation: removal plans remain unavailable. The helper has no read-only removal-plan verb that provides the dependency effects and personal-file exceptions required by the view, so `removal_plan` still returns `Removal plan unavailable`. RPM documentation restore metadata remains ineligible because the inventory does not resolve trusted NEVRAs, source, and sizes.

RPM inventory enumerates bounded desktop files, filters Type and NoDisplay, queries owners in batches of 100, deduplicates package names, and applies built-in and administrator protection patterns mirrored from `rust/sc-helper/src/apps.rs`. A failed protection check marks RPM incomplete and protects the returned entries. Documentation is Installed when the package doc directory exists, Skipped when absent and the configured tsflags include nodocs, otherwise Unknown. Sources are read from bounded repo files and system Flatpak remotes without invoking the interactive helper. Source failures remain independent. Tests cover fixtures, mappings, partial failures, protection, and batching.

CERT self-check:
- MEM: no unsafe added; directory entries, file sizes, command output (existing runner), fields and returned items are bounded; truncation or rejected input is reported as incomplete, with visible markers on truncated fields. No recursion.
- ERR33-C/ERR: runtime errors are handled and surfaced as source failures or conservative unknown/protected states; RPM and Flatpak failures are independent. No runtime unwrap/expect/panic added.
- STR: displayed external fields are sanitized; command arguments are separate arguments, not shell strings. Package keys are validated before use.
- INT30/INT32: bounded limits and saturating size arithmetic; no unchecked external count arithmetic.
- CON: inventory remains a blocking worker operation, with no shared mutable state introduced. Existing process runner owns its reader threads; its timeout path detaches them after child termination.
- FIO45/FIO06/POS/ENV: fixed absolute child paths, existing bounded timeout runner clears environment, sets PATH and LC_ALL=C.UTF-8, nulls stdin, and uses no shell or temporary files. Read-only files use O_NOFOLLOW and size limits.
- MSC41-C: no secrets or credential logging added.

Verification: `git diff --check` passed. Cargo and rustc are unavailable on this machine; tests and compilation could not be run. Fixture tests use unique private temporary directories with cleanup using the standard library because this task permits edits only to inventory.rs and the notes file, and the crate does not declare tempfile. The wider tab integration/status context is recorded in `evid/CODEX-e1-wire-app.md`; this job does not change those interfaces.
