# c35-fix-c32

## Summary

Fixed all three findings from Review r15 against `c32` (`8773c6e`):

1. **High — Redact child output before tail truncation and handle RFC 3986 userinfo delimiters / truncated markers** (`rust/sc-helper/src/autorun.rs`):
   - Fixed `redact_url_userinfo` so `;`, `,`, `'`, `)`, and other RFC 3986 userinfo sub-delimiters no longer terminate authority parsing before `@`; only authority terminators (`/`, `?`, `#`, whitespace, `"`, `<`, `>`) stop the scan, and scanning for `//` handles both standard `scheme://` URLs, adjacent comma/semicolon-separated URLs, and scheme-truncated `//user:pass@host` fragments.
   - Added `redact_bare_credentials` to catch schemeless `user:pass@host` credential fragments where even `//` was truncated upstream, and extended `classify_secret_key` / `redact_headers_and_kv` to handle long secret-suffixed identifiers, `\t`/`\r` delimiters, and `--<secret> <val>` flags.
   - Refactored `prepare_child_lines` and `ScanCapture` to redact and sanitize the full bounded stream (`CHILD_REDACT_MAX_BYTES = 8 MiB`, matching `core::STREAM_CAP`) line-by-line into a bounded `VecDeque` (`CHILD_MAX_LINES = 64`) *before* applying the `CHILD_TAIL_BYTES = 2048` tail cap with char-boundary-safe `tail_str`. Over-cap streams (> 8 MiB) fail closed by dropping the fragment.
   - Added `classify_pem_marker` handling complete, incomplete (no `END` marker), right-truncated (`-----BEGIN ... PRIVATE`), orphan `END`, and ambiguous left-truncated (`... PRIVATE KEY-----`) private-key markers conservatively (dropping buffered preceding lines on orphan/ambiguous markers and redacting all following lines until an explicit end marker).
   - Updated `ScanCapture` to store already-redacted bounded lines instead of pre-redaction raw byte tails.
   - Added unit tests covering `;`/`,`/`'`/`)` userinfo delimiters, adjacent URLs, tail-cut-split URLs/passwords/headers, incomplete and truncated PEM markers, `ScanCapture` redaction-before-truncation, multi-byte UTF-8 boundary slicing, and over-cap drop behavior.

2. **High — Accept and strictly validate `failed_step` in `update-center-notify`** (`overlay/usr/libexec/avalonos/update-center-notify`, `testing/offline/update-center/test_autoupdate_status.py`):
   - Extended `_STATUS_ALLOWED_KEYS` with `"failed_step"`.
   - Enforced strict validation: `"failed_step"` is accepted only when `result == "failed"`, is a `str`, has length `1..=32`, and full-matches ASCII `[a-z_-]{1,32}`.
   - Kept the notification title and body static (`"Automatic update failed"` / `"Automatic update failed - open Update Center"`) so external status fields are never interpolated into `notify-send` arguments.
   - Added unit tests for valid/invalid `failed_step` values and an end-to-end subprocess test exercising the real `update-center-notify` script with a failed `status.json` matching `autorun.rs` output (verifying both failure notification delivery, default-action launch, and rejection of invalid `failed_step` values).

3. **Medium — Do not record status-write failures as success in durable history** (`rust/sc-helper/src/autorun.rs`):
   - Reordered persistence in `run_with_logs` to write `/run/avalonos-autoupdate/status.json` first (`write_status_record`), updating `result = "failed"` and `failed_step = Some("status")` on failure *before* appending to `history.jsonl`, so a status-write failure is never recorded as `result=ok` in history.
   - If `history_append` subsequently fails and changes `result` or `failed_step`, `status.json` is atomically updated to reflect the history failure (`failed_step="history"`).
   - Updated `history_and_status_failures_log_and_record_failed_step` to assert that a status-write failure produces a single history entry with `result == "failed"` and `failed_step == "status"`, and added a combined `verify` + `status` failure check preserving primary `failed_step == "verify"`.

## Unchanged Security Invariants

- `core::scan_gate` (rc 0/1 ok; >= 2, 127, signal fatal), GPG checks, no-reboot guarantees, polkit `auth_admin`, and `avalonos-autoupdate.service` are unchanged.

## SEI CERT & NIST SP 800-193 Self-Check

- **STR**: Char-boundary slicing via `is_char_boundary` in `tail_str`; ASCII regex fullmatch (`[a-z_-]{1,32}`) in Python consumer.
- **INT**: Checked/saturating arithmetic (`checked_add`, `saturating_sub`, `.min`) for all offsets, line counts, and byte budgets.
- **ERR**: Zero `unwrap`/`expect`/`panic!` outside `#[cfg(test)]`; fail-closed on over-cap streams, malformed JSON, and invalid `failed_step`; every failing step logged to journal and stderr with `step`, `reason`, and `rc`.
- **MEM**: Bounded caps (`CHILD_REDACT_MAX_BYTES = 8 MiB`, `CHILD_MAX_LINES = 64`, `CHILD_TAIL_BYTES = 2048`, `_MAX_STATUS_BYTES = 8192`, `_MAX_FAILED_STEP_LEN = 32`).
- **IDS / Log Injection / Secrets**: Child output redacted before tail truncation and sanitized against C0/C1 controls, line/paragraph separators, and bidi overrides; consumer script uses argv arrays only, no `eval`/shell, and static notification text.
- **FIO**: Existing atomic temp-file + `fsync` + `0o644` + `renameat` status writes and `O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK` status reads preserved unchanged.
- **SP 800-193 Detect**: Failed automatic updates are logged with failing step and rc, recorded durably as failed in history even on status-write failure, and surfaced by desktop notifications in `update-center-notify`.

## Verification

- `cd repo/rust && cargo test --offline`: **not executed** (`cargo: command not found` in this environment).
- `python3 -m unittest -v testing/offline/update-center/test_autoupdate_status.py`: **PASS** (4/4 tests, including end-to-end failed status notification).
- `pytest -v testing/offline/update-center/test_autoupdate_status.py testing/offline/update-center/test_no_gpgcheck_disable.py testing/offline/update-center/test_restart_flatpak.py testing/offline/update-center/test_polkit_and_dropin.py`: **PASS** (30/30 passed).
- `bash testing/offline/update-center-notify-action-test.sh`: **PASS**.
- `bash testing/offline/update-center-wiring-test.sh`: **PASS** (17/17 passed).
- `bash testing/offline/autoupdate-noreboot-gate.sh --strict`: **PASS** (all self-tests + static gate).
- `git -C repo diff --check`: **PASS**.
- Changes left uncommitted in `./repo`.
