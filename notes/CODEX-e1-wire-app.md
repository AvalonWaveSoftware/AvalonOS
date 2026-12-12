# e1-wire-app work notes

Status: **incomplete**. The binary still runs the existing Updates application. The new `ui::app_tabs::TabApp` is compiled as a module but is not constructed by `main`; it is groundwork, not a finished integration. It owns the six views, renders the tab strip, routes view keys and overlay actions, and preserves button navigation inside views. Its tests cover view registration, navigation, help dismissal and quit actions. It does not yet dispatch `Action::Update` or receive worker replies.

| Tab | View | Current runtime wiring / remaining work |
| --- | --- | --- |
| Browse | `BrowseView` | Not reachable from the binary. Needs worker catalog acquisition and conversion to `AppEntry`; its existing review calls `Apps/install` directly. |
| Search | `SearchView` | Not reachable. Needs the same catalog or a search backend; review calls `Apps/install` directly. |
| Installed | `InstalledView` | Not reachable. Needs installed inventory, documentation metadata and a trusted removal plan. Existing dialogs call `Apps/remove` and `Docs/docs-restore` directly. |
| Categories | `CategoriesView` | Not reachable. Needs category and app metadata plus navigation to app details. |
| Updates | `UpdatesView` | Binary still uses the underlying `App` and existing worker Load/Info/Preview/Commit/Cancel/Flatpak commands directly. The shell's `UpdateAll` overlay calls `UpdateAll/update-all-plan` and `update-all` directly and is not reachable. |
| Sources | `SourcesView` | Not reachable. Needs repo and remote inventory and refresh. Existing view calls Source repo/remote and CoreSource verbs directly; undo and Flathub re-add also require routing. |

Settings and history overlays are represented in the shell but are not reachable in the binary. Settings calls `Docs/docs-state` and `docs-default` directly. History only reads its file; no history append is wired. Help and More are represented in the shell but are also not reachable. The shell does not yet route mouse input. The existing view APIs perform privileged calls synchronously on the UI thread; moving these calls to the worker requires changing their action/reply interfaces, as well as providing non-privileged inventory APIs. Demo fake catalog/source data and a compatibility strategy for its existing Tab key remain necessary. The requested fake-worker routing and demo integration tests have not been added.

CERT self-check: the new shell adds no process execution, filesystem access, external strings, unchecked arithmetic, or runtime unwrap/expect/panic. Existing view helper calls and their security properties have not been audited or changed. Terminal guard and signal handling remain unchanged. No evidence files were edited. `git diff --check` passed; cargo and the PTY gates could not be run on this host, so compilation and behavior are unverified.
