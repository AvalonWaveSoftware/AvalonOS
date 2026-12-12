# h3-main notes

## Outstanding gaps

Cargo is unavailable on this host, so compilation and tests were not run. Existing view implementations still perform synchronous helper calls and history file reads on the UI thread; helper IPC has no timeout and passes validated display/session environment variables in addition to PATH and LC_ALL. These inherited behaviors do not satisfy the brief's CON and child-process requirements. RPM installed inventory and trusted removal-plan acquisition are also incomplete (inventory reports RPM as a failed source, and the shell clears the removal plan); history is read but not appended. Fixing those requires changes beyond the permitted main.rs scope. Demo mode supplies offline tab data and fake Updates workers, but existing privileged actions in views still use the real helper; demo does not simulate those actions.

## Changes and validation

The binary imports the catalog and inventory modules, constructs `TabApp` with the demo flag, applies worker replies to its Updates app, polls the loader, renders the tab shell, and dispatches Updates effects. The Updates viewport keeps the legacy `ui::draw` header, footer and dialogs. Mouse row zero goes to the tab shell; lower Updates coordinates are translated by one row and the height reduced by one. The removed `map_key` test was replaced by tab-level routing coverage. Tests exercise the six demo views, key cycling, Ctrl-C, q and fake-worker refresh. `git diff --check` passed; no cargo or PTY tests could be run.

## Reachability

All paths begin `main` (src/main.rs:175) → `run` (src/main.rs:158) → `session` (src/main.rs:130). The event loop calls `TabApp::handle_key` (src/main.rs:146, src/ui/app_tabs.rs:133), which switches via `enter_tab` (src/ui/app_tabs.rs:48); mouse tab clicks pass through `route_mouse` (src/main.rs:110) → `TabApp::handle_mouse` (src/ui/app_tabs.rs:99). `session` polls and draws at src/main.rs:141-142.

| View | Call chain after session |
| --- | --- |
| Browse | `TabApp::render` (src/ui/app_tabs.rs:163) → `view` (src/ui/app_tabs.rs:113) → `BrowseView::render` (src/ui/tab_browse.rs:51). |
| Search | `TabApp::render` → `view` → `SearchView::render` (src/ui/tab_search.rs:16). |
| Installed | `TabApp::render` → `view` → `InstalledView::render` (src/ui/tab_installed.rs:23). |
| Categories | `TabApp::render` → `view` → `CategoriesView::render` (src/ui/tab_categories.rs:14). |
| Updates | `TabApp::render` → `view` → `UpdatesView::render` (src/ui/tabs.rs:39) → `ui::draw` (src/ui/mod.rs:130). `UpdatesView::handle_key` (src/ui/tabs.rs:53) returns effects via `route_action` (src/main.rs:122) → `dispatch` (src/main.rs:76). |
| Sources | `TabApp::render` → `view` → `SourcesView::render` (src/ui/tab_sources.rs:132). |
| Help | `handle_key` → view's `OpenHelp` → overlay selection (src/ui/app_tabs.rs:156) → `TabApp::render` (src/ui/app_tabs.rs:173) → `help::render_help` (src/ui/help.rs:6). |
| More | `handle_key` → view's `OpenMore` → overlay selection (src/ui/app_tabs.rs:157) → `TabApp::render` (src/ui/app_tabs.rs:174) → `More::render` (src/ui/help.rs:16). |
| Settings | More → `More::handle_key` (src/ui/help.rs:22) → `OpenSettings` (src/ui/app_tabs.rs:158) → `TabApp::render` (src/ui/app_tabs.rs:175) → `Settings::render` (src/ui/settings.rs:28). |
| History | More → `More::handle_key` (src/ui/help.rs:22) → `OpenHistory` (src/ui/app_tabs.rs:159) → `TabApp::render` (src/ui/app_tabs.rs:176) → `History::render` (src/ui/history.rs:40). |
| Update all | On Updates, `TabApp::handle_key` handles uppercase U (src/ui/app_tabs.rs:149) → `TabApp::render` (src/ui/app_tabs.rs:177) → `UpdateAll::render` (src/ui/update_all.rs:86). |
| Docs dialog | Installed → `InstalledView::handle_key` on d (src/ui/tab_installed.rs:49,57) → `DocsDialog::new` (src/ui/docs_dialog.rs:25); `TabApp::render` → `view` → `InstalledView::render` (src/ui/tab_installed.rs:23) → `DocsDialog::render` (src/ui/docs_dialog.rs:32). |

## CERT self-check

- MEM: no unsafe or recursion added; loader catalog/inventory apply entry and field caps with failure indicators. A complete audit of all inherited external data paths was not performed.
- ERR33-C/ERR: new runtime paths handle results and use no unwrap/expect/panic. Partial catalog and inventory failures are passed through `failed_sources`; tests alone use unwrap. Existing terminal cleanup intentionally ignores cleanup errors.
- STR: no commands or external strings are constructed by this integration; inherited paths include sanitization, but universal `sanitize_text` coverage is not established (e.g. history uses `strip_controls`).
- INT30/INT32: mouse viewport subtraction is saturating; no unchecked external-size arithmetic added.
- CON: loader uses detached threads and channels; Updates uses its existing worker. Existing helper calls and history reads block the UI, as noted above. Worker closes after session.
- FIO45/FIO06/POS/ENV33/ENV03: existing catalog/inventory process runner uses absolute executables, a cleared environment, null stdin, capped output and a timeout. Existing helper IPC uses absolute pkexec, bounded protocol output and required piped stdin, but has no timeout and passes validated display variables; this falls short of the stated strict environment rule. No shell or temporary files added.
- MSC41-C: no secrets added or logged.
