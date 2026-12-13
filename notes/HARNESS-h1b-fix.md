# QA-045-H1b independent RPM/Flatpak panic handling and fail-closed mock tests

## Cause and product fix

In `h1a-fix`, `ui::worker::run_with_notifier` sent `Reply::RpmError` unconditionally inside the `catch_unwind` handler for any worker panic. During `Command::Load`, when RPM succeeded (`Reply::Rpm` already delivered) and `flatpak.list_updates()` subsequently panicked (`extra_parity::unexpected_failure_is_visible_and_worker_stays_alive`), the panic path cleared the already-loaded RPM rows and marked RPM failed.

Product changes:
- `rust/software-center/src/ui/worker.rs`: track `invalidate_rpm_on_panic` per command (`true` only for `Command::Load` and `Command::Commit`), clearing it as soon as `Reply::Rpm`, `Reply::RpmError`, or `Reply::RpmDone` has been sent for that command.
  - A panic during `Command::Load` *before* any RPM reply is sent still sends `Reply::RpmError` followed by `Reply::Loaded`, marking RPM `Failed` and clearing any stale rows/selection (never showing `0 updates`).
  - A panic in `flatpak.list_updates()`, `Command::Flatpak`, or post-`Reply::RpmDone` restart/notifier work no longer discards or invalidates an already-delivered RPM state.
  - A panic during `Command::Commit` before `Reply::RpmDone` still invalidates RPM state via `Reply::RpmError`.
- `rust/software-center/src/main.rs`: in `apply_reply`, if `Reply::Loaded` arrives while `app.rpm_state == ui::RpmState::Loading` (defense-in-depth if a load ever finished without an RPM reply), mark RPM `Failed` rather than leaving it `Loading` or `Loaded`.
- Added unit/parity tests covering both panic orders:
  - `extra_parity::unexpected_failure_is_visible_and_worker_stays_alive` (existing assertions intact, plus `app.rpm_state == ui::RpmState::Loaded`)
  - `extra_parity::rpm_panic_before_reply_marks_state_failed_and_never_zero` (fresh load and reload after prior success; verifies `update state unknown`, never `0 updates`, never `There are 0 pending updates`, and `ConfirmFull` cannot accept)
  - `ui::worker::tests::flatpak_panic_after_rpm_success_does_not_invalidate_rpm`
  - `ui::worker::tests::post_commit_notifier_panic_does_not_invalidate_rpm`

## Existing tests updated for h1a fail-closed expectations

Reviewing the remaining `rust/software-center` tests (which `cargo test` did not reach once `src/main.rs` failed) found two pre-h1a fail-open expectations in `tests/dnf_mock.rs` and `tests/support/dnf_service.py` (the latter also drives `tests/helper_exit.rs` -> `tests/support/helper_transaction.py`):
1. `tests/support/dnf_service.py` injected an unmatched `newthing` package into the default `available` list to exercise the old silent-skip (`continue`) behavior in `list_updates()`. Because `h1a-fix` intentionally fails closed on unmatched upgrades (`incomplete update data: unmatched upgrade`), every `dnf_mock.rs` test calling `list_updates()` and `helper_transaction.py` (`slow_transaction`) would have failed. Moved `newthing` into a dedicated `unmatched` scenario and asserted fail-closed rejection in `tests/dnf_mock.rs`.
2. `tests/dnf_mock.rs` (`refresh_cache_failure_and_key_refusal` scenario `cache`, and `changelog_fallback_obsolete_and_control_stripping` scenario `controls`) previously asserted that `backend.refresh()` succeeded and proceeded to `read_all_repos` when `clean_with_options("expire-cache", ...)` returned `(false, "Cannot iterate cache")` or `(false, "before\x1b]0;title\x07after")`. That old expectation was the pre-h1a fail-open behavior. Updated both to assert fail-closed `Err` (no `read_all_repos`, sanitized control-stripped error text) and added an `absent_cache` scenario verifying that the sole allowed diagnostic (`Cache directory does not exist`) still succeeds and calls `read_all_repos`.

## CERT / SP 800-193 & validation

- CERT ERR33-C / ERR00-C / ERR50-51-equivalent & SP 800-193 Detect: failures and panics in RPM refresh/query/commit are detected and surfaced fail-closed without misreporting `0 updates`, while independent Flatpak failures do not corrupt verified RPM state. No permissions, umask, or new crates were changed.
- Validation on this Mac host: `python3 -m py_compile` on `rust/software-center/tests/support/dnf_service.py` and `overlay/usr/libexec/avalonos/update-center-notify`, `python3 -m unittest testing/offline/update-center/test_autoupdate_status.py`, `bash testing/offline/update-center-notify-action-test.sh`, and `git diff --check` passed. `cargo` is unavailable on this Mac host, so full Rust compilation and `cargo test` (including `dnf_mock.rs` and `helper_exit.rs`) require the Linux build box.
