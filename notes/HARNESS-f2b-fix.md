# Harness Report: f2b-fix

Scope: closes the two open findings from `docs/CODEX-RECHECK-f2.md` on top of the uncommitted `f2-runner-units` working tree in `./repo`, using only existing workspace dependencies (`nix 0.31` with `signal`/`process` features; `unsafe_code = "forbid"` preserved, zero new crates). All prior `f2-runner-units` behavior and fail-closed invariants remain intact.

## Findings Closed

### 1. Medium — Transaction process-group containment, bounded quiescence, and fail-closed verification (P-M16; SP 800-193 Detect/Recover)
- **`rust/sc-helper/src/core.rs:41,142-327`**:
  - Added `CoreError::QuiescenceFailed`.
  - Factored `SystemRunner::run` execution into `run_command_bounded` (`:199-308`), keeping the exact program allowlist in `SystemRunner::run` (`:322-327`) and running every child in its own process group via `std::os::unix::process::CommandExt::process_group(0)` (`:212`).
  - Added `quiesce_with_probe` (`:142-156`) and `quiesce_process_group` (`:160-197`):
    - Guards `pgid` with checked `i32::try_from` and `pgid_i32 <= 1` rejection so `killpg` can never signal process group `0` or `1` (POS44-C/POS47-C).
    - Uses safe `nix::sys::signal::killpg(pgid, Signal::SIGKILL)` (no `unsafe`, no shell) to terminate the entire process group on normal exit, signal exit, timeout, output-limit error, or pipe error.
    - Reaps the direct child via bounded `child.try_wait()` and polls `killpg(pgid, Signal::SIGKILL)` until `Err(Errno::ESRCH)` confirms zero remaining members in the process group, bounded by `QUIESCE_TIMEOUT` (5 s).
    - Bounds post-quiescence pipe draining by `PIPE_DRAIN_TIMEOUT` (5 s), returning `Err(CoreError::QuiescenceFailed)` if a pipe remains open after process-group quiescence.
    - Prioritizes `Err(CoreError::QuiescenceFailed)` whenever quiescence cannot be established so callers always fail closed.
- **`rust/sc-helper/src/autorun.rs:189,201,210,1145-1180`**:
  - Mapped `CoreError::QuiescenceFailed` to static reason `"quiescence-failed"` and rc `"quiescence"`.
  - When `dnf5 automatic` fails with `CoreError::QuiescenceFailed`, `run_with_logs` fails closed without trusting verification: sets `recovery_required = true`, emits `AVALONOS_AUTOUPDATE_FAIL step=verify reason=quiescence-failed rc=quiescence recovery_required=1` to stdout and stderr, preserves `failed_step = "update"`, writes `recovery_required: true` to `status.json` and `history.jsonl`, emits `recovery_required=1` on the `AVALONOS_AUTOUPDATE` summary line, and skips `needs-restarting` (and never runs `accept`/`rebaseline`).
  - When `boot-baseline verify` itself fails with `CoreError::QuiescenceFailed`, `verify_boot_baseline` likewise logs `recovery_required=1` and sets `recovery_required = true`.
- **Tests added**:
  - `rust/sc-helper/src/core.rs:525-629`: `quiesce_rejects_invalid_pgid_and_bounds_wait`, `process_group_quiesces_surviving_delayed_writer_on_timeout`, and `process_group_quiesces_surviving_delayed_writer_on_signal_exit` (real `/bin/sh` subprocesses spawning a delayed background writer redirected to `/dev/null`, asserting the writer started, is dead with `ESRCH` before return, and never writes past its delay).
  - `rust/sc-helper/src/autorun.rs:2272-2422`: `unquiesced_transaction_fails_closed_with_recovery_required` (fail-closed `recovery_required=true` on update or verify `QuiescenceFailed`) and `subprocess_transaction_quiesces_delayed_writer_before_verify` (end-to-end `run_with_logs` with real `/bin/sh` subprocesses for both timeout and direct-child `SIGKILL` with a surviving delayed writer, asserting `ESRCH` before `boot-baseline verify` runs and no post-verify write).

### 2. Low — URL and key-value redaction component boundaries (P-L64)
- **`rust/sc-helper/src/autorun.rs:417-429,633-685,703,782-795`**:
  - Removed `,`, `;`, `)`, `]`, and `}` from `is_url_segment_terminator` (`:417-422`) and `is_url_query_value_terminator` (`:424-429`) so path tokens redact through `/`, `?`, `#`, whitespace, quotes, or `<`/`>`, and query values redact through `&`, `#`, whitespace, quotes, or `<`/`>`.
  - Added `is_url_query_key_start` (`:633-641`) and updated `skip_secret_value` (`:643-685`) so key-value redaction also no longer terminates at `,`, `;`, `)`, `]`, or `}` (preventing token suffix leaks in both pass 2 and pass 3, and redacting values starting with `,`/`;`), while honoring `#` as a fragment terminator when the key is a URL query parameter (`?`/`&`) and redacting `#` inside non-URL secret values.
- **Tests added**:
  - `rust/sc-helper/src/autorun.rs:2186-2270`: `child_output_redacts_comma_and_semicolon_in_url_and_kv` covering commas, semicolons, leading `,`/`;`, and `)` in URL path tokens, URL query values (`sig`, `access_token`, `token`, dotted `my.token`), plain key-value pairs (`password`, `api_key`, `token`), `Bearer` tokens, `#` in non-URL passwords vs URL fragments, benign URL preservation, and >2048-byte redact-before-truncation cases.

## SEI CERT & Security Self-Check
- **POS44-C / POS47-C**: Process-group isolation via `CommandExt::process_group(0)`, strict `pgid > 1` validation, safe `nix::sys::signal::killpg` `SIGKILL`, bounded direct-child reaping and `ESRCH` quiescence wait.
- **CON**: Transaction process-group quiescence is established before `boot-baseline verify` runs; unestablished quiescence fails closed with `recovery_required=true` and treats verify as failed.
- **ERR33-C**: All `Result` values checked fail-closed; verified zero `.unwrap()`/`.expect()`/`panic!`/`todo!`/`unimplemented!` in production code of `core.rs` and `autorun.rs`.
- **STR / IDS / MSC41-C**: All URL/KV slicing remains strictly on ASCII (`< 0x80`) char boundaries; comma/semicolon/ambiguous-punctuation token suffixes are redacted before 2048-byte tail truncation; synthetic placeholders only, no secrets/keys/passwords.
- **Zero `unsafe` / no new crates**: `Cargo.toml` untouched; `rust-no-unsafe-gate.sh` passes.

## Validation Results
- `cd rust && cargo test --offline`: **NOT RUN** — `cargo` and `rustc` are not installed on this macOS host (`cargo: command not found`). Must be executed in the Fedora 44 Rust build environment alongside the enforcing-SELinux VM run.
- `bash testing/offline/rust-no-unsafe-gate.sh`: **PASS** (`no unsafe found in Rust code`).
- `bash testing/offline/autoupdate-noreboot-gate.sh`: **PASS** (41 self-tests + repo check passed).
- `bash testing/offline/update-center-notify-action-test.sh`: **PASS** (4/4 passed).
- `bash testing/offline/update-center-wiring-test.sh`: **PASS** (16 passed, 0 failed, 1 skipped `desktop-file-validate`).
- `python3 -m unittest -v testing/offline/update-center/test_autoupdate_status.py`: **PASS** (5/5 passed).
- Standalone POSIX `/bin/sh` + `setpgid`/`killpg` verification of the delayed-writer signal-exit test script on this host: **PASS**.
- Production panic-free scan & Rust delimiter-balance check on `core.rs` and `autorun.rs`: **PASS**.
- `git diff --check`: **PASS**.
