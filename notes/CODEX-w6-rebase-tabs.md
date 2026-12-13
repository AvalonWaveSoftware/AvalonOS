# w6 rebase tabs

Applied the Installed/Categories/Docs and Update all/History/Settings patches, retaining their original notes. Both `git apply --3way` attempts failed because the common tabs.rs blob is absent; applied the non-conflicting files and merged all module declarations into the current registry manually. The six navigation variants and existing actions are preserved. Added a compile-time trait coverage test for all views. Reviewed imports, action variants and helper response shapes against the existing code.

The policy reference was stale: the RPM spec now calls the subpackage `software-center`, while the existing rule and drop-in still match the asserted policy. Updated the package/file section boundaries and asserted both shipped rules and the drop-in are listed. No policy file was changed. Replaced the palette regex's runtime `expect` with a propagated error.

## CERT self-check

The palette now propagates regex construction failure. The imported views use the existing fixed-path helper client, sanitize displayed external text, use checked or saturating arithmetic where applicable, and contain no runtime unwrap/expect. History reads are bounded and use O_NOFOLLOW and descriptor metadata checks, but parent-directory ownership and descriptor-based traversal are not checked. No new file writes, shell execution, or secret handling were added.

## Verification and gaps

`git diff --check` passed. A Python check of the updated policy assertions against the actual spec, rule and drop-in passed. Cargo and rustc are unavailable, so Rust compilation and tests were not run; the static review is not a substitute for a build.

The patches supply standalone views and module declarations, not a working application shell: main.rs still runs the legacy update UI and does not dispatch tab views or the More/History/Settings/Update all actions. Installed/category inventories and a trusted removal-plan resolver are also absent. The brief restricts edits to named files, so the shell and backend integration remain outside this change; these views are not reachable in the running app. The original patch notes detail further limitations, including history recording, safe undo, scrolling and transaction-plan completeness. Full integration and end-to-end verification remain necessary.
