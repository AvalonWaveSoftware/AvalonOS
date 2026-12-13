# Harness Report: f2c-fix

Scope: closes the two remaining open findings from `docs/CODEX-RECHECK-f2b.md` on top of the cumulative uncommitted `f2` + `f2b` working tree in `./repo`, using only existing workspace dependencies (`nix 0.31` with `process`/`signal` features, `libc 0.2`; `unsafe_code = "forbid"` preserved, zero new crates). All prior `f2` and `f2b` fail-closed invariants remain intact.

## Findings Closed

### 1. Medium — Full descendant containment across `setsid()`/process-group escape (P-M16; SP 800-193 Detect/Recover)
- **`rust/sc-helper/src/core.rs`**:
  - Added `ensure_child_subreaper()` calling safe `nix::sys::prctl::set_child_subreaper(true)` on Linux (`#[cfg(target_os = "linux")]`) before spawning any child in `run_command_bounded`, failing closed with `CoreError::QuiescenceFailed` on error so orphaned/double-forked descendants reparent directly to the runner instead of PID 1.
  - Added process-wide `SUBPROCESS_GATE` (`std::sync::Mutex<()>`) around `run_command_bounded` (and the `quiesce_rejects_invalid_pgid_and_bounds_wait` test) so concurrent test threads in the same binary cannot interfere with `/proc` descendant scans or `waitpid(-1)` reaping.
  - Added bounded, non-UTF-8-safe `/proc/<pid>/stat` parsing (`read_small_bytes` with `O_NOFOLLOW | O_CLOEXEC`, `parse_proc_stat` using first `(` and last `)` to handle spaces/parentheses/arbitrary bytes in `comm`), `read_proc_table` (fail-closed if `/proc` or `self_pid` is unreadable), and `collect_descendants` (cycle-safe BFS over `ppid`).
  - Added cgroup v2 unified hierarchy inspection (`parse_cgroup_v2_rel_path`, `parse_cgroup_procs`, `read_cgroup_tree_pids`, `detect_dedicated_cgroup_dir`): rejects root `/` and path-traversal components (`..`/`.`), activates cgroup-tree tracking only when `self_pid` is the sole member of a non-root cgroup before spawning (e.g., `avalonos-autoupdate.service`), and walks nested sub-cgroups with bounded directory count and read caps without ever signaling unrelated processes in shared user/session cgroups.
  - Upgraded `quiesce_process_group`:
    - Guards `pgid` and every kill target against `<= 1` and `self_pid` (`kill_target_pid`, POS44-C/POS47-C).
    - Reaps the direct child before reaping reparented orphans via bounded `reap_reparented_children()` (`waitpid(-1, WNOHANG)`).
    - Enumerates all `/proc` descendants of `self_pid` plus any non-self PID in a dedicated cgroup v2 subtree, sends `SIGKILL` to every live survivor (regardless of `setsid()` or `setpgid()` changes), and loops with a bounded `QUIESCE_TIMEOUT` wait until `killpg` returns `ESRCH`, `/proc` descendants are empty, dedicated cgroup has only `self_pid`, and all reparented children are reaped.
    - Tracks `escaped_detected` whenever any live descendant outside `pgid` (or unexpected dedicated-cgroup PID) is observed; after killing and reaping all survivors so they cannot write post-transaction, fails closed with `Err(CoreError::QuiescenceFailed)` (prioritized over `Timeout` or normal/signal child exit).
- **`rust/sc-helper/src/autorun.rs`**:
  - Updated comment at `run_with_logs` verification gate to reflect full descendant/cgroup quiescence. When `dnf5 automatic` returns `CoreError::QuiescenceFailed` (including on detached `setsid()` survivors), `autorun` fails closed before `boot-baseline verify`, sets `recovery_required = true`, emits `AVALONOS_AUTOUPDATE_FAIL step=verify reason=quiescence-failed rc=quiescence recovery_required=1`, records `recovery_required: true` in `status.json` and `history.jsonl`, and never runs `needs-restarting` or auto-accept/rebaseline.
- **Tests added**:
  - `rust/sc-helper/src/core.rs`: `proc_stat_and_cgroup_parsers_handle_edge_cases` (nasty `comm` with spaces/parens/non-UTF-8, cycle-safe descendant tree, cgroup v2 path validation, dedicated vs shared cgroup detection, nested sub-cgroup scanning, malformed `cgroup.procs` fail-closed) and `detached_setsid_delayed_writer_detected_killed_and_fails_closed` (real `/bin/sh` subprocesses spawning a double-forked `setsid` delayed writer with closed stdio `</dev/null >/dev/null 2>&1` across `exit 0`, timeout, and `SIGKILL`; asserts `CoreError::QuiescenceFailed`, `ESRCH` before return, and marker file never written past the delay).
  - `rust/sc-helper/src/autorun.rs`: `subprocess_detached_setsid_writer_killed_and_fails_closed_before_verify` (end-to-end `run_with_logs` with real `/bin/sh` subprocesses spawning a double-forked `setsid` delayed writer with closed stdio on both `exit 0` and `SIGKILL`; asserts fail-closed BEFORE `boot-baseline verify` is invoked, `recovery_required=1`/`true` in logs/status/history, `ESRCH` on the detached PID, and marker never written past the delay).

### 2. Info — `avalonos-nvim-lsp.spec` `%prep` SHA-256 verification (P-I116 remainder; `docs/SEC.md:38`)
- **`packaging/rpm/avalonos-nvim-lsp.spec`**:
  - Added `Source3: nvim-lsp.sha256` and updated the header comment.
  - In `%prep` (after `%setup -q -c -T` and before extracting/copying), staged `%{SOURCE0}`..`%{SOURCE3}` into `.source-check/` (using Source macros only, no `%{_sourcedir}`, keeping `rpmlint` clean), verified that all three pinned source filenames have valid 64-hex SHA-256 entries in `nvim-lsp.sha256`, ran `sha256sum -c --strict nvim-lsp.sha256` (fail-closed on any mismatch/missing/malformed line), extracted/copied from the verified `.source-check/` files to avoid TOCTOU, and removed `.source-check/`.
- **`scripts/build-rpms.sh`**:
  - Retained the existing `fetch_pinned avalonos-nvim-lsp.spec nvim-lsp.sha256` verification and added `cp -p "$ROOT/packaging/rpm/nvim-lsp.sha256" "$TOP/SOURCES/"` so `Source3` is staged alongside `nvim-parsers.sha256`.
- **Offline test added**:
  - `testing/offline/nvim-lsp-prep-checksum-test.sh` (wired into `testing/offline/run-gates.sh`): verifies static spec/checksum/wrapper invariants and runs live offline `rpmbuild -bp` positive and negative controls (valid synthetic fixture passes; tampering any of `Source0`/`Source1`/`Source2` or omitting a source from `nvim-lsp.sha256` fails `%prep` before payload extraction).

## SEI CERT & SP 800-193 Self-Check
- **POS44-C / POS47-C & CON**: `PR_SET_CHILD_SUBREAPER` + `/proc` PPID-chain walk + dedicated cgroup v2 subtree scan + `killpg`/`kill` with `pid > 1 && pid != self_pid` guards and bounded `waitpid` reaping contain both same-group and `setsid()`/group-escaped descendants before `boot-baseline verify` can run.
- **ERR33-C**: All `Result` values checked fail-closed; zero `.unwrap()`/`.expect()`/`panic!`/`todo!`/`unimplemented!` in production code of `core.rs` and `autorun.rs`.
- **FIO / STR / IDS / MSC41-C**: `O_NOFOLLOW | O_CLOEXEC` and bounded reads for `/proc` and cgroup files; non-UTF-8-safe `/proc/<pid>/stat` parsing; cgroup path traversal rejection; strict SHA-256 verification before tar/cp extraction in `%prep` without TOCTOU; zero `unsafe` (`unsafe_code = "forbid"` + `rust-no-unsafe-gate.sh` pass); zero new crates.
- **SP 800-193 Detect/Recover**: Any escaped or surviving transaction descendant is killed and reaped and forces fail-closed `recovery_required = true` with `verify` failed prior to verification, with no automatic rebaseline.

## Validation Results
- `cd rust && cargo test --offline`: **NOT RUN** — `cargo` and `rustc` are not installed on this host (`which: no cargo`, `which: no rustc`). Must be executed in the Fedora 44 Rust build environment (and enforcing-SELinux VM run remains outstanding).
- `bash testing/offline/nvim-lsp-prep-checksum-test.sh`: **PASS** (15 ok, 0 failed — including live `rpmbuild -bp` positive control and 4 negative controls for tampered sources and omitted checksum entry).
- `rpmspec -P packaging/rpm/avalonos-nvim-lsp.spec`: **PASS**.
- `bash testing/offline/rust-no-unsafe-gate.sh` and `--negative-control`: **PASS**.
- `bash testing/offline/autoupdate-noreboot-gate.sh`: **PASS** (all self-tests + repo check passed).
- `bash testing/offline/update-center-notify-action-test.sh`: **PASS** (4/4 passed).
- `bash testing/offline/update-center-wiring-test.sh`: **PASS** (17/17 passed, including `desktop-file-validate`).
- `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v testing/offline/update-center/test_autoupdate_status.py`: **PASS** (5/5 passed).
- `bash -n` on `scripts/build-rpms.sh`, `testing/offline/nvim-lsp-prep-checksum-test.sh`, `testing/offline/run-gates.sh`: **PASS**.
- Standalone Fedora 44 Linux live verification of the `PR_SET_CHILD_SUBREAPER` + `/proc` descendant walk + `setsid()` double-fork delayed-writer test scripts (`exit 0`, timeout, `SIGKILL`): **PASS** (all 3 detected, `SIGKILL`ed, reaped to `ESRCH`, fail-closed, marker never written).
- Production panic-free scan & Rust delimiter-balance check on `core.rs` and `autorun.rs`: **PASS**.
- `git diff --cached --check HEAD`: **PASS**.
