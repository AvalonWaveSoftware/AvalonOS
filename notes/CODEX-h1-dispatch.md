# h1-dispatch notes

## Gaps

- The binary independently compiles `ui` via `mod ui` in `main.rs`, but does not import `catalog` or `inventory` at its crate root. The new loader and tab shell use those crate-root modules, so the binary needs corresponding imports and a shared set of UI types (or a change to use the library's `ui` module). The brief forbids editing `main.rs`; this integration and the resulting binary compilation issue remain unresolved. The binary still runs its original Updates application and does not call the new shell or poll it.
- Cargo and rustc are unavailable here. Tests and compilation could not be run. The brief also identifies an existing catalog compilation error owned by another job.
- Existing view actions perform some helper and network operations synchronously; this job does not change those APIs or their process handling. Removal planning, category-to-details navigation, and the other outstanding items in the e1 evidence remain outside these files.

## Changes

Added detached, channel-based demo/real loaders with per-kind request coalescing, panic/spawn failure handling, disconnected-channel failure replies, and nonblocking polling. Tab entry requests data; replies populate catalog, search, categories, installed, and sources views, clear stale errors, clamp selections, and preserve partial failure messages. Data tabs refresh on re-entry: `r` already means remove in Installed and Sources, and the other views have no refresh action. Empty views display a loading line while a request is pending. Added tab-bar hit testing based on the same layout as rendering, scroll routing, and the Updates effect target and mouse-active accessors. Added demo tests for loading, coalescing, disconnection, navigation, mouse, and clamping.

## CERT self-check

- MEM: no unsafe or recursion added. Loader passes through the existing catalog/inventory bounds and sanitization; it does not independently cap those backend results. The existing backend guarantees and their limitations remain their owners' responsibility.
- ERR33-C / ERR: worker panics and thread spawn failures become fixed sanitized failure messages; channel disconnect is handled; partial backend failure lists are retained. No runtime unwrap/expect/panic was added. Channel send failure on shutdown is safely discarded.
- STR: loader-generated error text is sanitized; external strings are sanitized by the existing catalog/inventory adapters. No commands are constructed here.
- INT30 / INT32: tab offsets and selection clamps use saturating arithmetic; fixed tab titles fit u16.
- CON: workers own data and communicate over channels; no I/O or joins on the UI thread. Dropping handles detaches workers.
- FIO45 / FIO06 / POS / ENV33-C / ENV03-C: no child processes, IPC helpers, environment changes, or temporary files were added. Existing backend process safeguards were not changed or independently audited.
- MSC41-C: no secrets are added or logged.

`git diff --check` passed. Changes remain uncommitted; evidence files were not edited.
