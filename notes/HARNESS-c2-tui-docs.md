# Harness Job `c2-tui-docs` Notes (AvalonOS 0.4.5)

## What was done

- **`rust/software-center/src/helper_client.rs`**
  - Added `Wrapper::AutoUpdate` mapping to `/usr/libexec/avalonos/sc-autoupdate`, using the same `pkexec` execution path (`helper_client::call`) as `Wrapper::Docs`.
  - Restricted `Wrapper::AutoUpdate::accepts` to the exact allowlist `["autoupdate-state", "autoupdate-set", "autoupdate-reset"]`.
  - Extended `verb_tests::gui_literal_verbs_are_accepted` to verify `Wrapper::AutoUpdate` literals in `ui/settings.rs` and added `verb_tests::autoupdate_accepts_only_current_verbs`.

- **`rust/software-center/src/ui/settings.rs`**
  - Kept the existing system documentation checkbox as item 0 (`Always install documentation (whole system, admin)`).
  - Added item 1: **Automatic updates** with three radio states: `( ) Off  ( ) Security updates only  ( ) All updates`.
  - Added `Up`/`Down` navigation between the two items, `Space`/`Enter` to toggle/cycle (`Off -> Security -> All -> Off`, refusing to guess when state is unknown), and `r` to restore defaults on both settings (`docs-default` `{"always": false}` and `autoupdate-reset` `{}`).
  - Rendered the required policy text: off by default; changing settings asks for the system password; `"AvalonOS never restarts automatically - you will be told when a restart is needed"`; automatic runs use the same sources and signature checks as manual updates.
  - Added display of the last automatic run (`time`, `result`, `reboot_pending`) from `autoupdate-state` `out.result["detail"]["last"]`.
  - Added strict fail-closed handling for unknown or tampered helper responses: renders `?` with no radio option selected and a clear status message without guessing or echoing untrusted strings.
  - Handled helper errors (`Timeout`, `AuthCancelled`, `InvalidInput`, etc.) via `helper_client::describe("Settings change", &error)` consistently across `load_with`, `set_with`, `set_autoupdate_with`, and `reset_with`.
  - Added unit tests covering all three radio states + unknown/tampered state, policy text rendering, last-run rendering, key handling (`Up`/`Down`/`Space`/`Enter`/`r`/`Esc`/`?`/`q`), fake helper `load`/`set`/`reset`, strict JSON validation, and error descriptions (`Timeout`, `AuthCancelled`, `InvalidInput`).

- **`rust/software-center/src/ui/help.rs`**
  - Added a `Settings (More > Settings)` section documenting `Up/Down`, `Space/Enter`, `r` restore defaults, and automatic updates (off by default; never restarts automatically).
  - Added a unit test verifying the rendered help output.

- **`docs/avalonos-docs-vault/Automatic-Updates.md` and `docs/avalonos-docs-vault/Updates.md`**
  - Added `Automatic-Updates.md` documenting: explicit opt-in off by default (noting the old automatic security-patching service was removed in 0.3.2), the three modes in Software Center > More > Settings, Master Chief's no-automatic-reboots decision and pending-reboot notices, `dnf5-plugin-automatic` / `avalonos-autoupdate.{timer,service}` / `autoupdate-run` trust checks, and rollback via `sudo dnf history undo <id>` (with automatic boot-baseline re-recording on the normal update path, and `hardening-recovery` / `[[Boot-integrity-recovery]]` if the login gate appears).
  - Updated `Updates.md` (`## Installing updates`) to reflect opt-in automatic updates (off by default, never restarts automatically) and link to `[[Automatic-Updates]]`.

- **`docs/RELEASE-NOTES.md`**
  - Added the `# AvalonOS 0.4.5 (draft, unreleased)` entry covering opt-in automatic updates, no automatic reboots, same trust path, and rollback instructions.
  - Left `README.md` untouched (owned by Marketing).

## Helper JSON contract expected by the TUI

- `Wrapper::AutoUpdate` (`/usr/libexec/avalonos/sc-autoupdate`):
  - `autoupdate-state` with `{}` -> `detail.mode` strictly `"off" | "security" | "all"`, optional `detail.last` either `null`/absent or `{"time": <bounded safe string or u64>, "result": "ok"|"failed"|"refused", "reboot_pending": <bool>}`.
  - `autoupdate-set` with `{"mode": "off"|"security"|"all"}` -> `detail.mode` matching the requested mode string.
  - `autoupdate-reset` with `{}` -> `detail.mode == "off"`.

## SEI CERT self-check

| Rule | Where | Status / Notes |
| --- | --- | --- |
| ERR33-C | `rust/software-center/src/ui/settings.rs`, `helper_client.rs`, `help.rs` | **Pass.** Zero `unwrap()`, `expect()`, or `panic!()` on runtime paths (test-only inside `#[cfg(test)]`). Every `Result`, `Option`, and `out.success` is checked; errors and malformed responses fail closed to unknown (`None` / `?`). |
| STR02-C | `rust/software-center/src/ui/settings.rs`, `helper_client.rs` | **Pass.** `AutoUpdateMode::parse` accepts only the three exact strings `"off"`, `"security"`, `"all"`. `parse_last_run` restricts `result` to `"ok"`, `"failed"`, `"refused"`, requires boolean `reboot_pending`, and enforces an ASCII allowlist + 64-byte bound on `time`; invalid/untrusted strings are never rendered. `Wrapper::AutoUpdate::accepts` allowlists only the three verbs. |
| ENV03-C / ENV33-C | `rust/software-center/src/helper_client.rs` | **Pass (pre-existing documented deviation).** No shell is invoked; `Wrapper::AutoUpdate` uses the fixed absolute path `/usr/libexec/avalonos/sc-autoupdate` through `/usr/bin/pkexec` with `env_clear()`, fixed `PATH=/usr/sbin:/usr/bin`, `LC_ALL=C.UTF-8`, and the existing validated desktop session allowlist required by `pkexec`. |
| INT30-C / INT32-C | `rust/software-center/src/ui/settings.rs`, `helper_client.rs` | **Pass.** `MAX_TIME_LEN` (64) bounds `last.time`; `helper_client.rs` retains existing bounded reads (`LIMIT`, `LINES`, `checked_add`). No unchecked arithmetic introduced. |
| FIO45-C / FIO01-C / FIO21-C / FIO06-C | N/A | **N/A.** No filesystem I/O was added in this job (all privileged config/symlink/status operations live in `sc-autoupdate` / `autoupdate-run`). |
| POS36-C / POS37-C | `rust/software-center/src/helper_client.rs` | **Pass.** TUI remains unprivileged and delegates exclusively through `/usr/bin/pkexec` to `/usr/libexec/avalonos/sc-autoupdate` (polkit `auth_admin`). |
| MSC41-C | All changed files | **Pass.** No credentials, secrets, or key material handled, logged, or stored. |

## NIST SP 800-193 notes

This job did not modify boot, kernel, GRUB, or `boot-baseline` implementation paths. Documentation in `docs/avalonos-docs-vault/Automatic-Updates.md` and `docs/RELEASE-NOTES.md` documents the Protect (`gpgcheck=1`, `dnf-config-scan`, same signed repos), Detect (config integrity check before each run, journal logging, `boot-baseline verify`), and Recover (`dnf history undo <id>` re-recording baseline through the normal update path, and `hardening-recovery` if the login gate shows) behavior without relaxing any fail-closed requirement.

## Gaps and verification

- **Build/test gap (environment):** `cargo`, `rustc`, and `podman` are not available on this macOS host, so `cargo test -p software-center` and `cargo clippy` could not be executed here. Code was carefully reviewed against Rust 2024 / workspace lints (`unsafe_code = "forbid"`), existing `ratatui`/`crossterm`/`serde_json` APIs in neighboring modules, and `helper_client.rs`'s `verb_tests::gui_literal_verbs_are_accepted` literal extractor.
- **Cross-job integration gap:** The companion `sc-autoupdate` helper binary and polkit policy are built in another harness job. Verify during integration that `autoupdate-reset` returns `detail.mode == "off"` and `autoupdate-state` returns `detail.mode` + `detail.last` matching the contract above.
- **Verified locally:** `git diff --check`, `git status` (only brief-authorized files touched; `README.md` untouched), and `bash testing/offline/docs-vault-test.sh`.
