# Harness Report: f2d-fix

Scope: closes the single remaining Medium finding (`P-M16` reparenting race in descendant quiescence from `docs/CODEX-RECHECK-f2c.md`) on top of the cumulative uncommitted `f2` + `f2b` + `f2c` working tree in `./repo`, with zero new crates and `unsafe_code = "forbid"` preserved.

## Finding Closed

### Medium — Sound subreaper-backed quiescence termination (`P-M16`; SP 800-193 Detect/Recover)
- **Root cause addressed**: Previously, `quiesce_process_group` in `rust/sc-helper/src/core.rs` treated `waitpid(-1, WNOHANG)` returning `WaitStatus::StillAlive` the same as `Errno::ECHILD` and declared quiescence when a single non-atomic `/proc` traversal returned empty. A detached writer `W` reparented from an exiting intermediate parent `P` to the subreaper runner between reading `W` and `P` could be missed by that traversal and survive past `boot-baseline verify`.
- **`rust/sc-helper/src/core.rs`**:
  - Raised `QUIESCE_TIMEOUT` to `Duration::from_secs(10)` (bounded deadline).
  - Replaced `reap_reparented_children` with `reap_children_nonblocking(...) -> Result<ReapStatus, CoreError>`, which loops `waitpid(-1, WNOHANG)` (bounded by `REAP_ITER_LIMIT`, retrying `EINTR`) and returns `ReapStatus::NoChildren` **only** when the kernel returns `Errno::ECHILD` (zero live children and zero unreaped zombies), returning `ReapStatus::ChildrenRemain` on `WaitStatus::StillAlive` or iteration-cap exhaustion, and failing closed on unexpected errors.
  - Added a pre-spawn hygiene check in `run_command_bounded` verifying `reap_children_nonblocking(...) == ReapStatus::NoChildren` before spawning a tracked child so `ECHILD` is authoritative.
  - Refactored `quiesce_process_group` onto an injectable `QuiesceOps` boundary (`RealQuiesceOps` in production) and `quiesce_with_ops`:
    - Each bounded loop iteration signals `pgid` (`killpg`, guarded against `<= 1` and `self_pid`) and the direct child (while `!child_reaped`), runs `/proc` PPID-chain scanning plus best-effort `cgroup.procs` union when a dedicated cgroup is readable (`scan_descendants_real`, tolerating vanished/unreadable entries without requiring a dedicated cgroup), marks `escaped_detected` on any descendant outside `pgid`, and `SIGKILL`s every discovered descendant (`kill_target_pid`, tolerating `ESRCH`).
    - Reaps the direct child via `child.try_wait()` before calling `waitpid(-1, WNOHANG)` so `waitpid(-1)` cannot race with `Child::try_wait()`.
    - Declares quiescence **only** when `child_reaped` is true, `waitpid(-1, WNOHANG)` returns `ECHILD` (`ReapStatus::NoChildren`), `killpg(pgid, SIGKILL)` returns `ESRCH`, **and** a final descendant scan returns empty. Otherwise sleeps `QUIESCE_POLL` (clamped to remaining deadline) and repeats.
    - Fails closed with `CoreError::QuiescenceFailed` whenever the deadline expires without `ECHILD` + empty final scan, or whenever an escaped descendant was observed (still killing and reaping all descendants first).
- **`rust/sc-helper/src/autorun.rs`**:
  - Audited all subprocess spawning in `autorun.rs` and `sc-helper`: `autorun` spawns zero other children outside sequential `runner.run(...)` calls, so no unrelated children exist during quiescence.
  - Existing fail-closed handling maps `CoreError::QuiescenceFailed` from `dnf5 automatic` to `recovery_required = true`, suppresses `boot-baseline verify` and `needs-restarting`, logs `AVALONOS_AUTOUPDATE_FAIL step=verify reason=quiescence-failed rc=quiescence recovery_required=1`, and persists `recovery_required: true` to `status.json` and `history.jsonl`. Updated the verification gate comment to document the `ECHILD` + final-scan subreaper invariant.
- **Deterministic tests added/retained (`rust/sc-helper/src/core.rs`, `rust/sc-helper/src/autorun.rs`)**:
  - **(a) Race-injection of scan**:
    - `quiesce_scan_race_injection_kills_reaps_or_fails_closed` (`core.rs`): injects an omitting scan over `FakeQuiesceOps` for (1) transient P-M16 reparenting omission (scan 1 omits `P` and `W`, `waitpid(-1)` reaps `P` and returns `StillAlive`, loop repeats, scan 2 discovers `W`, kills and reaps `W` to `ECHILD`, fails closed) and (2) persistent omission (scan omits `W` on every call, `waitpid(-1)` never returns `ECHILD`, fails closed at `QUIESCE_TIMEOUT`).
    - `race_injected_scan_on_real_detached_child_still_kills_and_reaps` (`core.rs`): wraps `RealQuiesceOps` (`dedicated_cgroup = None`) with `OmittingRealOps` forcing the first 3 scans to return empty against a real double-forked `setsid` detached writer; proves real Linux `PR_SET_CHILD_SUBREAPER` + `waitpid(-1, WNOHANG)` refuses to declare quiescence across omitted scans, then kills and reaps the writer to `ESRCH` and fails closed.
  - **(b) Real detached delayed-writer (`setsid`, closed stdio)**:
    - Retained `detached_setsid_delayed_writer_detected_killed_and_fails_closed` (`core.rs`) and `subprocess_detached_setsid_writer_killed_and_fails_closed_before_verify` (`autorun.rs`) across `exit 0`, timeout, and `SIGKILL`.
  - **(c) Failure-closed on unkillable child within deadline (injectable clock)**:
    - `quiesce_fails_closed_when_child_unkillable_within_deadline` (`core.rs`): uses `FakeQuiesceOps` synthetic clock (`Duration::ZERO` advancing on `sleep`) to verify exact fail-closed termination at `QUIESCE_TIMEOUT` (10s) for (1) an unkillable same-pgid descendant (simulating D-state, `StillAlive` until deadline), (2) an unkillable direct child, and (3) a descendant persistently observed in the final scan even after `ECHILD` (with non-multiple 25ms deadline clamping).
  - Updated `quiesce_rejects_invalid_pgid_and_bounds_wait` (`core.rs`) to also unit-test `reap_children_nonblocking` (`ECHILD`, `EINTR`, `StillAlive`, cap, unexpected errno) and the clean same-pgid quiescence path.

## SEI CERT & SP 800-193 Self-Check
- **POS44-C / POS47-C & CON**: `PR_SET_CHILD_SUBREAPER` + `waitpid(-1, WNOHANG) == ECHILD` provides a kernel-atomic termination signal under `tasklist_lock`, eliminating the non-atomic `/proc` reparenting race; all `kill`/`killpg` calls guard `pid > 1 && pid != self_pid`.
- **ERR33-C**: All `Result` values checked fail-closed; zero `.unwrap()`/`.expect()`/`panic!`/`todo!`/`unimplemented!` in production code of `core.rs` and `autorun.rs`.
- **MSC41-C**: Bounded `QUIESCE_TIMEOUT` (10s) and `REAP_ITER_LIMIT`; best-effort `cgroup.procs` tolerates vanished/unreadable entries; zero `unsafe` (`unsafe_code = "forbid"` + `rust-no-unsafe-gate.sh` pass); zero new crates.
- **SP 800-193 Detect/Recover**: Quiescence failure or escaped-descendant detection fails closed before `boot-baseline verify` with `recovery_required = true` and no automatic rebaseline.

## Validation Results
- `cargo test --offline`: **NOT RUN** — `cargo` and `rustc` are not installed on this macOS (Darwin arm64) host, so Rust compilation, unit tests, and Linux subreaper/detached-writer subprocess tests must be executed on the Fedora 44 Linux build/test host.
- `bash testing/offline/rust-no-unsafe-gate.sh` and `--negative-control`: **PASS**.
- `bash testing/offline/autoupdate-noreboot-gate.sh`: **PASS** (all self-tests + repo check passed).
- `bash testing/offline/nvim-lsp-prep-checksum-test.sh`: **PASS** (10 static checks passed; live `rpmbuild -bp` controls skipped because `rpmbuild` is unavailable on this host).
- `bash testing/offline/update-center-notify-action-test.sh`: **PASS**.
- `bash testing/offline/update-center-wiring-test.sh`: **PASS** (16 passed, 0 failed; `desktop-file-validate` skipped).
- `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v testing/offline/update-center/test_autoupdate_status.py`: **PASS** (5/5 passed).
- Python static delimiter-balance and production panic-free check on `rust/sc-helper/src/core.rs` and `rust/sc-helper/src/autorun.rs`: **PASS**.
- `git diff --cached --check HEAD`: **PASS**.
