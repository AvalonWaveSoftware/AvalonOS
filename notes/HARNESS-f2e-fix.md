# Harness Report: f2e-fix

Scope: closes the 3 Medium findings (`M1`, `M2`, `M3`) from `docs/CODEX-RECHECK-f2d.md` in the quiescence code of `rust/sc-helper/src/core.rs`, on top of the cumulative uncommitted `f2..f2d` working tree in `./repo`, with zero new crates, `unsafe_code = "forbid"` preserved, and no permission/mode weakening.

## Findings Closed

### M1 — Reap with `__WALL` (`WaitPidFlag::__WALL`) everywhere quiescence waits (`POS44-C`/`POS47-C`-equivalent, `CON`, `ERR33-C`)
- **Root cause addressed**: `waitpid(-1, WNOHANG)` does not wait for Linux `CLONE_PARENT` / exit-signal-0 clone children, allowing them to remain live while ordinary `waitpid(-1, WNOHANG)` returns `ECHILD`.
- **Changes (`rust/sc-helper/src/core.rs`)**:
  - Added `reap_wait_flags() -> WaitPidFlag` returning `WaitPidFlag::WNOHANG | WaitPidFlag::__WALL` on Linux (`#[cfg(target_os = "linux")]`) and `WaitPidFlag::WNOHANG` on non-Linux targets.
  - Refactored `reap_children_nonblocking_with` / `reap_children_nonblocking` to pass `Pid::from_raw(-1)` and `reap_wait_flags()` on every wait call.
  - Updated every quiescence wait site (`RealQuiesceOps::reap_any_children`, pre-spawn hygiene check in `run_command_bounded`, and test cleanup `KillOnDrop`) to go through `reap_children_nonblocking`, eliminating all bare `Some(WaitPidFlag::WNOHANG)` waits while retaining `/proc` and optional cgroup scans as best-effort kill sources.
- **Test added**: `quiesce_reaper_uses_wall_wait_flag` injects a wait function into `reap_children_nonblocking_with` across multi-call (`Exited`, `EINTR`, `ECHILD`) and `StillAlive` paths and asserts every wait passes `Pid::from_raw(-1)` with `WaitPidFlag::WNOHANG` and (on Linux) `WaitPidFlag::__WALL`.

### M2 — `(pid, starttime)` identity re-validation before `SIGKILL` and gated `killpg` (`POS44-C`/`POS47-C`-equivalent, `CON`)
- **Root cause addressed**: Numeric PID/PGID signaling from a `/proc` snapshot or after group exit can hit an unrelated process if a PID or PGID is recycled between discovery and signaling. (`nix` 0.31 does not expose `pidfd_open`/`pidfd_send_signal` and `unsafe_code = "forbid"` disallows raw `libc::syscall`, so `/proc/<pid>/stat` field 22 `starttime` re-validation is used with zero new crates or features.)
- **Changes (`rust/sc-helper/src/core.rs`)**:
  - Extended `parse_proc_stat` and `ProcInfo` to parse and require field 22 (`starttime: u64`) from `/proc/<pid>/stat`; added `ProcIdentity { pid, starttime }`, `ProcLookup`, and `lookup_proc_info`.
  - Recorded `starttime: Option<u64>` in `DescendantEntry` at discovery (both `/proc` walk and optional `cgroup.procs` fallback) and captured `child_starttime` at spawn in `run_command_bounded`.
  - Added `validate_and_kill_pid_with` / `kill_target_pid`: immediately before sending `SIGKILL`, re-reads `/proc/<pid>/stat` and verifies `current.pid == target.pid && current.starttime == target.starttime`; skips signaling (`KillOutcome::Skipped`) if the process vanished, became unreadable, or its `starttime` changed (PID reuse).
  - Added `validate_and_kill_pgid_with` / `kill_target_pgid`: never calls `killpg(pgid, SIGKILL)` without a leader/member `ProcIdentity` witness whose `(pid, starttime, pgid)` is re-validated immediately before signaling.
  - Updated `quiesce_with_ops` to prefer killing individually discovered descendants first, only call `kill_pgid` when a validated group leader/member witness exists, and never probe/signal a numeric `pgid` after `child_reaped` when no member remains.
- **Tests added/updated**:
  - `quiesce_skips_sigkill_and_killpg_on_pid_or_pgid_reuse`: verifies `(pid, starttime)` re-validation against a temporary `/proc` tree (matching identity signaled; recycled `starttime`, changed `pgid`, or vanished stat skipped) plus end-to-end `quiesce_with_ops` injection where a discovered descendant is replaced by an unrelated process sharing the same numeric PID/PGID before signaling (asserts zero `SIGKILL`, zero `killpg`, unrelated process untouched), and verifies no `killpg` is issued on a reaped group with no members.
  - Updated `proc_stat_and_cgroup_parsers_handle_edge_cases` to verify field 22 (`starttime`) parsing and reject truncated `/proc/<pid>/stat` lines missing field 22.

### M3 — Strict deadline enforcement before success and inside `/proc`, cgroup, and reap walks (`ERR33-C`, `MSC41-C`, SP 800-193 Detect/Recover)
- **Root cause addressed**: Previously, `quiesce_with_ops` could `break` and return `Ok(())` when the final scan/reap finished after `timeout`, and `/proc` and cgroup walks lacked elapsed-time checks.
- **Changes (`rust/sc-helper/src/core.rs`)**:
  - Added `read_proc_table_bounded`, `read_cgroup_tree_pids_bounded`, and `scan_descendants_in` taking an `is_expired: impl FnMut() -> bool` predicate checked on entry, on every directory/entry/PID step, and on exit; ensured best-effort cgroup error handling never swallows deadline expiry.
  - Added `is_expired` checks inside `reap_children_nonblocking_with` (including before returning `ReapStatus::NoChildren` on `ECHILD`).
  - Added `ops.elapsed() >= timeout` checks in `quiesce_with_ops` at loop entry, inside kill loops, immediately after `final_scan.is_empty()` before `break`, and before returning `Ok(())`, always failing closed with `CoreError::QuiescenceFailed`.
- **Test added**: `quiesce_fails_closed_when_clean_result_arrives_after_deadline` tests (1) clean empty `final_scan` arriving at the deadline after reaping a child, (2) clean `ECHILD` reap crossing the deadline before empty `final_scan`, (3) mid-walk deadline expiry inside `read_proc_table_bounded`, (4) mid-walk deadline expiry inside `read_cgroup_tree_pids_bounded`, (5) deadline expiry inside the best-effort cgroup walk of `scan_descendants_in`, and (6) deadline expiry during `reap_children_nonblocking_with` returning `ECHILD`.

## SEI CERT & SP 800-193 Self-Check
- **POS44-C / POS47-C-equivalent & CON**: `__WALL` covers normal and exit-signal-0/`CLONE_PARENT` direct children; `(pid, starttime)` re-validation before `kill` and `(pid, starttime, pgid)` witness re-validation before `killpg` prevent signaling recycled PIDs/PGIDs; all `pid`/`pgid` guards (`> 1 && != self_pid`) preserved.
- **ERR33-C**: All error and deadline paths fail closed with `CoreError::QuiescenceFailed`; zero `.unwrap()`/`.expect()`/`panic!`/`todo!`/`unimplemented!` in production code of `core.rs`.
- **MSC41-C**: Strict deadline checks inside `/proc` walk, cgroup walk, reap loop, and before accepting clean quiescence; zero `unsafe` (`unsafe_code = "forbid"`); zero new crates.
- **SP 800-193 Detect/Recover**: Late or incomplete quiescence fails closed with `CoreError::QuiescenceFailed`, preserving `recovery_required = true` and preventing `boot-baseline verify` on unquiesced state.

## Validation Results
- `cargo test --offline`: **NOT RUN** — `cargo` and `rustc` are unavailable on this macOS (Darwin arm64) host; compilation, unit tests, and Linux `__WALL`/subreaper tests must be executed on the Linux build/test box.
- `bash testing/offline/rust-no-unsafe-gate.sh` and `--negative-control`: **PASS**.
- `bash testing/offline/autoupdate-noreboot-gate.sh`: **PASS**.
- `bash testing/offline/nvim-lsp-prep-checksum-test.sh`: **PASS** (10 ok, 0 failed; live `rpmbuild -bp` skipped).
- `bash testing/offline/update-center-notify-action-test.sh`: **PASS**.
- `bash testing/offline/update-center-wiring-test.sh`: **PASS** (16 passed, 0 failed; `desktop-file-validate` skipped).
- `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v testing/offline/update-center/test_autoupdate_status.py`: **PASS** (5/5 ok).
- Static Rust delimiter-balance, panic-free production code, bare-`WNOHANG` absence, and `/proc/<pid>/stat` field-22 offset verification on `rust/sc-helper/src/core.rs`: **PASS**.
- `git diff --cached --check HEAD`: **PASS**.
