# w5 tab updates, history, settings

Implemented standalone `TabView` components for reviewing and applying the exact update-all helper plan, reporting per-ecosystem outcomes and drift, displaying bounded user-state history, and changing the documentation default through the helper. The components are declared in `tabs.rs` on one line.

## Gaps

This job is incomplete. The current repository has no tab constructor list or shell dispatching `OpenMore`, `OpenSettings`, or `OpenHistory`: `main.rs` runs the legacy update UI directly. The allowed edits do not include that shell, its event loop, or the helper client; therefore these new components are not reachable, `U` still invokes the legacy full-system update, and helper successes are not recorded to user history. The history component deliberately does not offer an undo without a verified inverse. The helper implements app undo but no safe update-all inverse or preview; its plan also exposes source IDs only, not names, and does not identify user-installed Flatpaks, missing sources, or download sizes. The review uses `s` for all changes, and there is no scrolling of long plans. One render and key-handling test was added; the full test coverage requested by the brief was not completed. These gaps require coordinated changes outside the permitted file set.

## CERT self-check

New code uses the fixed helper client rather than spawning commands or handling credentials. Rendered external text has terminal controls removed. History reads are bounded and use `O_NOFOLLOW`, with file type and link count checks; parent directory ownership and descriptor-based path traversal are not checked, so this is not a complete secure history implementation. No history writes are implemented. `git diff --check` passed. No build or tests were run: cargo is unavailable in this environment. Integration and compilation must be verified before use.
