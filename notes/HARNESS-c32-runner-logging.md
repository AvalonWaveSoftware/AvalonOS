# c32-runner-logging

## Problem

In VM proof `run-f020fe8` (`mode_security`), `avalonos-autoupdate.service` (`/usr/libexec/avalonos/autoupdate-run`) emitted only `AVALONOS_AUTOUPDATE result=failed mode=security reboot_pending=false` and wrote `status.json` with `result=failed` and `reboot_pending=false`, leaving the failing step (`dnf5 automatic`, `boot-baseline verify`, `dnf5 needs-restarting`, history write, or status write) and its error output unknown.

## Design

Updated `rust/sc-helper/src/autorun.rs`:

1. **Structured failure diagnostics (`stdout` + `stderr`)**:
   - Factored execution into `run_with_logs` and `early_refusal_with` writing to fallible `&mut dyn Write` handles for both `stdout` (journaled by systemd under `SyslogIdentifier=avalonos-autoupdate`) and `stderr`, using `let _ = writeln!(...)` so a broken pipe on either stream never panics or suppresses the other.
   - Every failure/refusal emits one single-line record to both streams:
     `AVALONOS_AUTOUPDATE_FAIL step=<config|scan|update|verify|needs-restarting|history|status> reason=<static> rc=<exit code | signal-<N> | timeout | output-limit | spawn | none>`
   - Config refusals (including `CoreError::Invalid` static messages normalized to single kebab-case tokens, `io::ErrorKind`/errno static mappings, and `entry()` early refusals such as `invalid-args`, `not-root`, `missing-invocation-id`, runtime dir, or `lock-timeout`) log `step=config`.
   - `core::scan_gate` remains the sole scan gate policy decision via a lightweight `ScanCapture` wrapper around `Runner` that retains only the failing `ExitStatus` and bounded 2048-byte stream tails when the scan gate rejects a child status.
   - For child-process failures returning an `Output`, logs a bounded tail (last 2048 bytes each) of child `stdout` and `stderr`, sanitized (all control characters except `\n`, plus Unicode line/paragraph separators and bidi overrides `U+061C`, `U+200E..=U+200F`, `U+2028..=U+202E`, `U+2066..=U+206F`, replaced with `?`) and redacted for secrets (URL userinfo credentials, HTTP auth/cookie headers, `Bearer` tokens, secret key/value pairs, and full or tail-truncated PEM private key blocks), each line prefixed with `AVALONOS_AUTOUPDATE_CHILD step=<step> stream=<stdout|stderr>: `, capped at 64 lines total per failure (fairly split up to 32 each when both streams exceed 32 lines, keeping the tail of each stream).
   - Preserved the existing final `AVALONOS_AUTOUPDATE` line format unchanged on `result=ok` and `result=refused`, adding `reason=<step>` only when `result=failed` (preserving the primary failing step if `history` or `status` also fails).
2. **History and status schema addition**:
   - Added `"failed_step": "<step>"` to both the `history.jsonl` entry and `/run/avalonos-autoupdate/status.json` only when `result == "failed"`.
   - Note for follow-up in the `avalonos` package (outside this `avalonos-rs` job): `overlay/usr/libexec/avalonos/update-center-notify` currently enforces `_STATUS_ALLOWED_KEYS = {"verb", "mode", "result", "reboot_pending", "packages", "time"}`, so a follow-up should add `"failed_step"` (and `"reason"`) there if failure desktop notices should accept `status.json` files carrying `failed_step`.
3. **Packaging**:
   - Added a 0.4.5-1 `%changelog` entry in `packaging/rpm/avalonos-rs.spec` (same version/release, wrapped <= 80 columns, plain English for rpmlint).
   - `rust/sc-helper/data/systemd/avalonos-autoupdate.service` was not changed.

## Unit tests added (`rust/sc-helper/src/autorun.rs`)

- `success_output_is_unchanged`: verifies `result=ok` (with `reboot_pending=false` and `reboot_pending=true`, scan warn rc 1, and noisy child output) produces the exact unchanged single `stdout` line, empty `stderr`, and no `failed_step` in `status.json` or `history.jsonl`.
- `config_refusal_logs_static_reason`: verifies `invalid-mode`, `conflicting-config`, `--stock-unit` missing symlink (`not-found` with `reason=stock-unit`), and `early_refusal_with` (`lock-timeout`).
- `scan_failure_logs_step_rc_and_child_output`: verifies `scan` exit 2 (`reason=scan-failed rc=2`) with stdout/stderr child lines, signal 9 (`reason=signal rc=signal-9`), and timeout (`reason=timeout rc=timeout`), while keeping `result=refused` and omitting `failed_step`.
- `child_step_failures_log_and_record_failed_step`: verifies `update` (rc 1), `verify` (rc 75), `needs-restarting` (rc 2), plus `timeout`, `output-limit`, `spawn` (`not-found`), and `signal-15`, checking exact `AVALONOS_AUTOUPDATE_FAIL`, `AVALONOS_AUTOUPDATE_CHILD`, final `AVALONOS_AUTOUPDATE ... reason=<step>`, and `"failed_step"` in both `history.jsonl` and `status.json`.
- `history_and_status_failures_log_and_record_failed_step`: verifies `history` failure (`unsafe-directory`), `status` failure (`is-a-directory` via directory at `status.json`, works even under root), and combined `update` + `history` failure preserving primary `failed_step=update` while logging both failures.
- `child_output_is_tail_bounded_line_capped_and_sanitized`: verifies 2048-byte tail truncation, 64-line cap for single-stream and dual-stream output, and replacement of C0/C1 controls, bidi overrides, line separators, and invalid UTF-8.
- `child_output_redacts_secrets`: verifies redaction of URL credentials, `Authorization`/`Proxy-Authorization` headers, `Bearer` tokens, key/value/query secrets, and tail-truncated PEM private key blocks without corrupting normal GPG/metalink output; constructed with zero-entropy placeholders so gitleaks stays clean.
- `failure_logging_survives_broken_pipe`: verifies broken `stdout` still logs to `stderr` and broken `stderr` still logs to `stdout` without panicking.

## SEI CERT & NIST SP 800-193 self-check

| Rule | Where | Result |
| --- | --- | --- |
| ERR (no panic/unwrap on external data, every Result checked) | `autorun.rs` logging, sanitization, redaction, `run_with_logs`, `entry` | Pass: zero `unwrap`/`expect`/`panic!` in non-test code; all `writeln!` calls are fallible (`let _ =`); UTF-8 slicing only occurs at verified ASCII boundaries or `chars().next()`. |
| STR (bounded validated strings, no control chars/newlines into logs) | `static_reason`, `sanitize_line`, `prepare_child_lines`, `log_fail_line` | Pass: `AVALONOS_AUTOUPDATE_FAIL` uses only static/validated tokens and formatted integers; child output is bounded to 2048-byte tails and <= 64 lines with all control chars (other than `\n` delimiter), `U+2028..=U+202E`, and bidi overrides replaced by `?`. |
| INT (checked arithmetic) | `tail_slice`, `redact_url_userinfo`, `log_child_streams` | Pass: uses `checked_add`, `saturating_sub`, and `.min()` with explicit length bounds. |
| Process handling (argv only, no shell, env cleared, timeouts) | `run_with_logs`, `ScanCapture` | Pass: all child calls continue through `core::SystemRunner` with fixed absolute paths, argv arrays, cleared env, and existing timeouts (`SHORT`/`LONG`). |
| MSC41-C (no secrets in logs) | `core_error_reason`, `redact_url_userinfo`, `redact_headers_and_kv`, `prepare_child_lines` | Pass: never logs config contents, raw IO error strings, or env vars; redacts URL credentials, auth/cookie headers, Bearer tokens, secret key/value pairs, and PEM private key blocks from child streams. |
| NIST SP 800-193 | Protect / Detect / Recover | Pass: polkit auth_admin, GPG checks, `core::scan_gate`, `boot-baseline verify`, and fail-closed behavior are unchanged; failure detectability is improved; no automatic reboot path added. |

## Verification

- `bash repo/testing/offline/autoupdate-noreboot-gate.sh --strict`: PASS (all self-tests + repo check).
- `python3 -m unittest repo/testing/offline/update-center/test_autoupdate_status.py`: PASS (2 tests).
- `git -C repo diff --check`: PASS.
- Limitations on this Mac: `cargo`/`rustc`, `rpmlint`, and `gitleaks` are not installed here. Run `cargo test -p sc-helper` (or `%cargo_test`), `rpmlint` on rebuilt `avalonos-rs` RPMs, and `testing/offline/gitleaks-allowlist-test.py` in the Linux build environment. Changes are left uncommitted in `./repo`.
