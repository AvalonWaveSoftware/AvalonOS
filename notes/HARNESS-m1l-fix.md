# QA-045-M2 + L1–L3 + Info fix batch (`m1l-fix`)

## Summary of changes

### QA-045-M2 (libdnf5 state-file umask & upgrade repair)
- **Scope (a) — scoped `022` umask for `/usr/bin/dnf5` spawns only (CERT POS, ERR00-C, ERR33-C, FIO):**
  - `rust/sc-helper/src/core.rs`: `privileged_entry()` sets helper process umask to `0o077` (`Mode::S_IRWXG | Mode::S_IRWXO`) so `sc.lock`, `history.jsonl`, temp files, and non-`dnf5` child processes stay strictly private. `SystemRunner::run` serializes all child spawns under `SPAWN_UMASK_LOCK: Mutex<()>` and uses an RAII `UmaskGuard` (`nix::sys::stat::umask`, zero `unsafe` — `pre_exec` requires `unsafe`, which is forbidden by `unsafe_code = "forbid"` and `testing/offline/rust-no-unsafe-gate.sh`) to apply `0o022` (`Mode::S_IWGRP | Mode::S_IWOTH`) **only** when `prog == DNF5` (`"/usr/bin/dnf5"`), restoring the saved umask on `Drop` before releasing the mutex (covering both success and spawn-error paths).
  - `replace()` in `core.rs` and `reserve()` in `source_add.rs` apply `File::set_permissions` (`fchmod` on the open fd) to preserve explicit `0o644` modes on public DNF/repo/key configs while the helper process keeps `umask 077`.
  - `rust/sc-helper/src/readonly.rs` and `rust/sc-helper/src/lib.rs`: `lib.rs::run()` sets helper umask `0o077`; `readonly::SystemRunner::output` applies the same mutex-guarded `UmaskGuard` (`0o022`) strictly when `path == paths::DNF` (`"/usr/bin/dnf5"`), leaving `flatpak` and helper files at `0o077`.
  - `rust/sc-helper/data/systemd/avalonos-autoupdate.service` already sets `UMask=0022` (unchanged).
  - Added child-process-isolated unit tests in `core.rs` and `readonly.rs` verifying `/bin/sh -c umask` receives `0022` for `DNF5`, `0077` for non-`dnf5` children (`RPM`, `FLATPAK`), and that parent umask stays `0077` after both success and spawn errors.
- **Scope (b) — RPM `%post software-center` repair (SP 800-193 Protect, CERT FIO):**
  - `packaging/rpm/avalonos.spec`: `%package software-center` adds `Requires(post): coreutils` and `Requires(post): findutils`. `%post software-center` repairs `/usr/lib/sysimage/libdnf5` **only** when it is a non-symlink directory (`[ -d ... ] && [ ! -L ... ]`): `chown -h root:root`, `chmod 0755` on the directory, and `find -P /usr/lib/sysimage/libdnf5 -maxdepth 1 -type f` for `chown -h root:root` and `chmod 0644` on top-level regular files. No `-R`, no recursion, no symlink following, never touches other `/usr/lib/sysimage/*` or `/var/lib/dnf`, no group/world-writable modes, CIS `umask 027` unchanged, idempotent, logs failures to stderr and `logger` without failing the transaction (`||`).
  - `packaging/rpm/avalonos.rpmlintrc`: added scoped filter `avalonos-software-center\.noarch: W: dangerous-command-in-%post (chown|chmod)`.
- **Scope (c) — re-scoped offline gate & VM proof:**
  - Added `testing/offline/dnf5-sysimage-umask-gate.sh` (re-scoped from `h1-tests` to assert CIS `027`/`077` intact, static + rootless simulated `%post software-center` repair including symlink/non-recursion/idempotency checks, rpmlintrc filter, and `sc-helper` `core.rs`/`readonly.rs`/`lib.rs` + `avalonos-autoupdate.service` umask handling, plus `--negative-control`), wired both positive and negative controls into `testing/offline/run-gates.sh`.
  - Added `testing/vm/h1-upgraded-updates-proof.sh` from `docs/h1tests/`.

### QA-045-L1 (`dnf upgrade --refresh`)
- Updated user-facing CLI upgrade instructions to `sudo dnf upgrade --refresh` (or `dnf upgrade --refresh`) in `docs/avalonos-docs-vault/Updates.md`, `docs/dnf-repo.md`, `docs/USER-IMPACT.md`, `docs/RELEASE-NOTES.md`, `notes/RELEASE-NOTES-0.4.5.md`, and `rust/software-center/src/ui/help.rs`.
- Left `README.md` untouched (owned by Marketing).

### QA-045-L2 (Settings authorization fatigue reduction without weakening T4)
- **Polkit `auth_admin_keep` evaluation:** rejected.
  - `org.avalonos.softwarecenter.docs` and `org.avalonos.softwarecenter.autoupdate` are distinct polkit actions, so switching only `docs` to `auth_admin_keep` would still prompt twice on Settings open.
  - Switching `org.avalonos.softwarecenter.autoupdate` to `auth_admin_keep` would weaken T4 (QA T4 requires an explicit `auth_admin` prompt when changing automatic-update mode, and `testing/vm/sc-polkit-check.sh` enforces `implicit active: auth_admin` on every action in `org.avalonos.softwarecenter.policy`).
  - Decision: **leave all 6 actions in `packaging/sc-helper/org.avalonos.softwarecenter.policy` at `auth_admin`** and batch Settings operations instead.
- **Batched implementation:**
  - `rust/sc-helper/src/autoupdate.rs`: `autoupdate-state` now also returns `"docs"` (`{"enabled": true|false}` or `{"error": "invalid-config"}`) using the same `O_NOFOLLOW | O_CLOEXEC` bounded regular-file read as `docs.rs`. `autoupdate-set` and `autoupdate-reset` accept an optional `docs_always: Option<bool>` (still `#[serde(deny_unknown_fields)]`; `autoupdate-reset` rejects `docs_always: true` with `EXIT_INVALID`) so applying both settings or restoring both defaults runs in a single privileged call with `dnf-config-scan` and history logging. Existing callers omitting `docs_always` behave identically.
  - `rust/software-center/src/ui/settings.rs`: `Settings::load_with` makes **1** `pkexec` call (`autoupdate-state`) instead of 2; `Space`/`Enter` stage edits locally with **0** `pkexec` calls; `a` applies all staged edits in **1** `pkexec` call (`docs-default` if only docs changed, `autoupdate-set` if only autoupdate or both changed); `r` restores both defaults in **1** `pkexec` call (`autoupdate-reset` with `docs_always: false`); `Esc` discards unsaved edits.
  - **Policy/test changes:**
    - `packaging/sc-helper/org.avalonos.softwarecenter.policy`: updated `org.avalonos.softwarecenter.autoupdate` description/message to accurately state it views or changes Software Center system settings (automatic updates and documentation default); `<allow_any>no</allow_any>`, `<allow_inactive>no</allow_inactive>`, and `<allow_active>auth_admin</allow_active>` are **unchanged**.
    - `testing/vm/sc-polkit-check.sh`, `testing/vm/run-autoupdate-proof.py`, and `rust/software-center/src/helper_client.rs` verb tests require **no relaxation** and remain compatible.
    - Updated `rust/software-center/src/ui/settings.rs` tests (including exact helper-call count assertions) and added `batched_settings_state_apply_and_reset_include_docs` in `rust/sc-helper/src/autoupdate.rs`.

### QA-045-L3 (Full screen redraw after `pkexec` prompt returns)
- `rust/software-center/src/helper_client.rs`: `call()` restores `EnterAlternateScreen, Clear(ClearType::All), Hide, EnableMouseCapture` (and cleanly disables mouse capture / shows cursor while on the normal screen for `pkexec`) and unconditionally sets an atomic draw-state flag via `mark_needs_full_redraw()` (consumed once via `take_needs_full_redraw()`).
- `rust/software-center/src/main.rs`: `session()` consumes `take_needs_full_redraw()` and calls `draw_frame(&mut terminal, &tabs, force_redraw)` which runs `terminal.clear()` before `terminal.draw(...)` to reset ratatui's previous-frame diff buffer and force a full repaint.
- Added unit tests `full_redraw_flag_sets_and_consumes_once` (`helper_client.rs`) and `post_pkexec_redraw_flag_forces_full_repaint` (`main.rs`, reproducing the blank-screen diff bug on `TestBackend` and proving the flag forces a full repaint).

### Info items
- Documented that `root` (e.g., via `sudo`) calling `pkexec /usr/libexec/avalonos/sc-autoupdate autoupdate-set` is refused by design (`unauthorized`, logged as `from=unknown`) in `docs/avalonos-docs-vault/Automatic-Updates.md`, `docs/RELEASE-NOTES.md`, `notes/RELEASE-NOTES-0.4.5.md`, and `rust/software-center/src/ui/help.rs`.
- Created `notes/RELEASE-NOTES-0.4.5.md` (and updated `docs/RELEASE-NOTES.md`) noting that cross-environment RPM rebuilds are non-reproducible in `avalonos-rs` payloads due to an embedded build path in `avalonos-monitor-menu` while same-environment ISO builds are byte-identical, plus carried P-H3.

## Validation
- Offline gates run on this host:
  - `testing/offline/dnf5-sysimage-umask-gate.sh` (positive + `--negative-control`)
  - `testing/offline/rust-no-unsafe-gate.sh` (positive + `--negative-control`)
  - `scripts/check-packaged-dirs.sh --tree`
  - `testing/offline/autoupdate-noreboot-gate.sh`
  - `testing/offline/autoupdate-guard-test.sh`
  - `testing/offline/docs-vault-test.sh`
  - `testing/offline/protected-packaging-test.py`
  - `testing/offline/polkit-stop-rule-test.sh`
  - `testing/offline/update-center-wiring-test.sh`
  - Policy XML well-formedness check (`xml.etree.ElementTree`), `bash -n` on shell scripts, and `git diff --cached --check`.
- `cargo`, `rustc`, and `rpmlint` are unavailable on this host; Rust compilation, `cargo test`, `rpmlint-all-test.sh`, and VM checks (`h1-upgraded-updates-proof.sh`, `sc-polkit-check.sh`) must be run on the Fedora build/QA box.
