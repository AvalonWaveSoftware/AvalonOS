# w14 source management rebase

Attempted `git apply --3way ../w11-src-manage.patch`; Git lacked the necessary base blob and the dispatch hunk could not apply. Applied the two non-conflicting new files directly and merged the dispatch hunk manually. `repo-add` still reaches `source_add::add`; edit, enable, disable, remove and undo reach `source_manage::dispatch` after authorization, bounded request reading and locking. Remote removal and fallback dispatch remain in place.

Checked the combined module imports, request and runner types, caller UID, error variants and return paths against the existing definitions. The two directly applied files match the patch, and structural checks confirmed the routes. `git diff --check` passed. Cargo and rustc are unavailable, so compilation and Rust unit tests could not be run.

CERT self-check: the merged dispatch uses the existing privileged entry, bounded request, lock and checked error paths; it introduces no shell, subprocess, secrets or unchecked runtime unwrap. The imported module uses bounded reads, ID checks, no-follow file opens and the existing scan/atomic-write primitives. Its limitations are documented in `CODEX-w11-src-manage.md`; this rebase does not repair them.

Gaps: in particular, edit does not probe or verify repository metadata signatures, removal scans before unlinking and rollback is best effort, and parent traversal relies on trusted directories. Undo selects management history entries by `verb` and does not account for the `action`-formatted repo-add history entry, so intervening adds do not establish an undo boundary. Validate compilation and tests on a Rust-equipped system and address these limitations before deployment.
