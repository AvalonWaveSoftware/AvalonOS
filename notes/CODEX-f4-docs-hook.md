# f4 documentation hook notes

## Outstanding work

- **Not complete:** install review, restore, and Settings still call the helper synchronously on the UI thread. `helper_client::call` changes terminal mode for pkexec; moving it blindly to a background thread would race the UI. A safe action/worker implementation needs shell dispatch, terminal authorization coordination, and reply routing. `app_tabs.rs` is explicitly outside this job, and its Settings open path discards `Settings::load`'s result; its settings field is private. No action or fake completion has been added that would make the controls appear wired while silently dropping requests. The existing tab shell is not constructed by the binary (see `evid/CODEX-e1-wire-app.md`).
- **Unchecked install policy:** `sc-helper/src/apps.rs` applies `--setopt=tsflags=` for `with_docs: true` but does not apply `--setopt=tsflags=nodocs` for false. Thus when the global default is on, the unchecked per-install choice does not override it, contrary to SCOPE Part 3. Fix requires editing `apps.rs`, outside the permitted files.
- The existing client has no child-process timeout. Its 16 MiB total/1 MiB line limits reject oversized responses rather than displaying a truncation marker. Existing catalog and installed view input vectors and rendered strings are not fully bounded. Source acquisition and partial failure reporting belong to the unfinished shell/inventory integration; Installed already displays `failed_sources` supplied by its caller. Existing removal also blocks the UI.
- Cargo is unavailable on this host. Compilation, existing tests and new tests have not been run.

## Audit and changes

- Review already used `Apps/install` with `{names, kind, with_docs}`, matching `apps.rs`. Details defaults docs off and prevents selecting it for Flatpak or unavailable docs. Added a visible, keyboard-toggleable choice directly on RPM install review. Added bounded, sanitized helper refusal messages and fake-helper request/refusal tests.
- Installed `d` opens the existing scope/choose/review dialog. It uses `Docs/docs-restore` with `{nevras}`, matching `docs.rs`. Restore now bounds package count and individual name size before copying, and displays a bounded sanitized refusal. Added a fake-helper restore test; actual exact installed versions and origins remain validated by the helper.
- Settings already uses `Docs/docs-state` with `{}` and `Docs/docs-default` with `{always: bool}`, and checks the corresponding `detail.enabled`/`detail.always` response. Unknown or failed state is displayed rather than guessed. Added injectable fake-helper coverage for both operations.
- No evidence files were edited. `git diff --check` passed.

## CERT self-check

- MEM: no unsafe or recursion added. New refusal text and restore request copies are bounded with a visible text truncation marker. Existing view/catalog collections and helper-output limits have the gaps above.
- ERR33-C/ERR: no runtime unwrap, expect or panic added; helper outcomes and errors handled. Existing inventory partial-source handling is display-only until a producer is wired.
- STR: new refusal messages pass through `sanitize::sanitize_text`; other existing view text is sanitized at render. Commands are not constructed here.
- INT30/INT32: no unchecked size/count arithmetic added; existing totals use checked addition.
- CON: no new threads or shared mutable state. Existing synchronous helper calls violate the requested nonblocking requirement as described above.
- FIO45/FIO06, POS, ENV33/ENV03: no new process or filesystem operations. Existing helper client uses absolute pkexec/wrapper paths, clears environment, sets PATH/LC_ALL and validated display variables, uses piped stdin for JSON, no shell, and caps output; it lacks a timeout and deliberately passes display variables for authorization.
- MSC41-C: no secrets added or logged.
