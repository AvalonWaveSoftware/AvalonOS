# n7 history rotation

P-L51: rotate the descriptor-checked live history at 4 MiB before an append would exceed that size, retain one previous generation, and create the new live file exclusively with no symlink following. The backup target is inspected without following symlinks. File and directory synchronization is checked. The existing helper lock serializes the normal writer paths. Undo and the history view continue to read only the live file; rotated entries are no longer available to undo.

`apps.rs` was inspected, not edited: `load_history` accepts at most 8 MiB. The 4 MiB threshold is below that limit, and the existing 64 KiB line cap is below the threshold. A pre-existing oversized live file is rotated on the next append. Tests cover no rotation, the exact boundary, two rotations and replacement, backup symlink refusal, contents, modes and live size.

## CERT self-check

- MEM: rotation uses metadata and never reads the history file into memory. Tests read fixtures only.
- ERR33-C: runtime results are checked and errors propagated; no runtime unwrap/expect/panic added. Best-effort restoration sync errors cannot be recovered and are noted below.
- STR02-C: filenames are fixed constants; JSON encoding and the existing line cap apply to input.
- INT30-C/INT32-C: line length and file size arithmetic use checked addition and a checked conversion.
- ENV33-C/ENV03-C: no commands or environment use added.
- POS/CON: normal helper entry points use the existing exclusive helper lock; protection assumes the secured directory is not concurrently modified by another privileged process outside that lock.
- FIO21-C/FIO45-C/FIO06-C: live descriptor is checked for type, owner and link count; rotation also requires exact 0600 mode. The existing directory checks, no-follow opens, exclusive fresh create, file sync, atomic same-directory rename, and directory sync protect the rotation. The backup is checked with symlink_metadata before replacement.

## Gaps and verification

The brief's unconditional promise that every failure leaves the original live pathname intact cannot be guaranteed with the required rename-then-create sequence: directory sync, creation, writes, or restoration can fail after rename. On directory-sync or fresh-create failure, restoration is attempted where possible; if that fails the original data remains at `history.1.jsonl`. After creation, a write or sync failure can leave a partial new live file while the original remains in the backup. Crash recovery is not transactional across these operations, and an earlier backup is replaced at rename. No automatic recovery or reader changes were requested.

Cargo and rustc are unavailable on this machine, so unit tests could not be compiled or run. `git diff --check` was run. No evidence files were edited or committed.
