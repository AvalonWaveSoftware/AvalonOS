# Harness Report: f2-runner-units

Branch: `work/0.4.5-fixes` (uncommitted working tree changes in `./repo`).
Scope: `rust/sc-helper` (`autorun.rs`, `autoupdate.rs`, `core.rs`, `tests/autoupdate_unit.rs`), systemd service unit and stock-automatic drop-ins, `overlay/usr/libexec/avalonos/update-center-notify`, and offline regression tests. No new third-party crates; all fail-closed behaviors (`scan_gate` rc 0/1 proceed, >=2/127/signal fatal; GPG/sslverify FAIL gates; no automatic reboot; polkit `auth_admin`; atomic `O_EXCL|O_NOFOLLOW` writes) preserved unchanged.

## Items Implemented

### 1. P-M16 — Post-transaction bounded boot-baseline verify and recovery-required signaling (SP 800-193 Detect/Recover)
- **`rust/sc-helper/src/autorun.rs:927-946,1030-1077,1112-1221`**:
  - Added `log_fail_line_with_flags` (`:927-941`) and `verify_boot_baseline` (`:1056-1077`) running `/usr/libexec/avalonos/boot-baseline verify` with bounded `SHORT` (120 s) timeout after **any** attempted `dnf5 automatic` transaction (succeeded, rc != 0, killed by signal, timed out, or error). Never invokes accept/rebaseline.
  - When `verify` fails or cannot run, sets `recovery_required = true`, preserves primary `failed_step` (`"update"` if `dnf5 automatic` failed, `"verify"` if `dnf5 automatic` succeeded), writes `result = "failed"`, `failed_step`, and `recovery_required = true` to both `/run/avalonos-autoupdate/status.json` and `history.jsonl` (`build_record`, `:1030-1054`), and logs `AVALONOS_AUTOUPDATE_FAIL step=verify reason=... rc=... recovery_required=1` to both stdout (journal) and stderr as well as `recovery_required=1` on the `AVALONOS_AUTOUPDATE` summary line (`:1217-1221`).
  - When `dnf5 automatic` fails and `verify` succeeds, records `result = "failed"`, `failed_step = "update"`, omits `recovery_required`, and skips `needs-restarting`.
- **`overlay/usr/libexec/avalonos/update-center-notify:10,83-105,135-149`**:
  - Extended `_STATUS_ALLOWED_KEYS` with `"recovery_required"` (`:10`) and enforced strict validation (`isinstance(rec, bool)` and `data["result"] == "failed"`, failing closed on non-bool values or non-failed results at `:83-86`).
  - Extended `_show_action_notice` with an allowlisted `urgency` parameter (`"normal"` / `"critical"`, `:90-98`) and displayed a critical `"Boot recovery required"` action notice when `recovery_required is True` (`:135-149`), keeping the existing `"Automatic update failed"` notice for non-recovery failures.
- **Tests added/updated**:
  - `rust/sc-helper/src/autorun.rs:1281,1486,1629-1677,1742-1748,1965-2080`: asserted `SHORT` timeout on `BOOT_BASELINE` in `Fake` and `Scripted`, updated `verify`-failure assertions for `recovery_required=1`/`true`, and added `failed_transaction_runs_bounded_verify_and_signals_recovery` covering transaction rc != 0 + verify fail, transaction SIGKILL + verify signal/spawn-error/timeout, transaction timeout + verify fail, and transaction rc != 0/SIGKILL/timeout + verify ok (confirming no auto-accept/rebaseline).
  - `testing/offline/update-center/test_autoupdate_status.py:188-311`: added `test_recovery_required_validation_and_notice` covering valid bools, invalid types (`1`, `0`, `"true"`, `"1"`, `None`, `[]`, `{}`), rejection on `ok`/`refused`, end-to-end critical notice + launch action, and fail-closed suppression on malformed `recovery_required`.

### 2. P-L64 — Child-output redaction gaps (redacted before truncation)
- **`rust/sc-helper/src/autorun.rs:348-624,687-737,836-841`**:
  - Extended `has_secret_suffix` (`:348-358`) and `classify_secret_key` (`:360-412`) to redact `sslclientkey`, `sslclientcert`, `ssl_client_key`/`ssl-client-key`, `ssl_client_cert`/`ssl-client-cert`, `username`, `proxy_username`/`proxy-username`, `proxy_user`/`proxy-user`, `proxyuser`, and `_username`/`-username`/`_client_key`/`-client-key`/`_client_cert`/`-client-cert` suffixes (including `--` long-flag forms like `--proxy-username` and `--setopt=repo.sslclientkey=...`).
  - Added linear-time, UTF-8 char-boundary-safe `redact_url_paths_and_queries` (`:414-583`) redacting URL path token segments (`/token/<x>`, `/tokens/<x>`, `/access_token/<x>`, `/auth_token/<x>`, `/api_key/<x>`, `/secret/<x>`, `/sig/<x>`, `/signature/<x>`, case-insensitive) and URL query secret parameters (`?access_token=`, `&access_token=`, `?sig=`, `&sig=`, `?signature=`, `&key=`, `&auth=`, etc.) while keeping benign repo URLs untouched and keeping `[REDACTED]` idempotent.
  - Added `is_cli_flag_boundary` and `skip_cli_value` (`:585-624`) and handled `--user user:pass` / `--user=user:pass` / `--proxy-user ...` and `-u user:pass` / `-u=user:pass` / `-U ...` (quoted or unquoted, including passwords containing `@`) in `redact_headers_and_kv` (`:687-737`) before `redact_bare_credentials` (`redact_single_line`, `:836-841`), preserving benign `-u` invocations such as `diff -u file1 file2`. All passes execute inside `prepare_child_lines` before the 2048-byte tail truncation.
- **Tests added**:
  - `rust/sc-helper/src/autorun.rs:2082-2149`: added `child_output_redacts_client_tls_usernames_url_tokens_and_cli_user_flags` testing each pattern (and benign output preservation) plus >2048-byte redact-before-truncation cases for every pattern.

### 3. P-L63 + B16 + B17-B19 — Vetted systemd unit hardening and section-aware unit tests
- **`rust/sc-helper/data/systemd/avalonos-autoupdate.service:29-40`**:
  - Added the 9 vetted compatible hardening directives in `[Service]`: `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK`, `LockPersonality=yes`, `RestrictRealtime=yes`, `ProtectKernelLogs=yes`, `ProtectHostname=yes`, `ProtectControlGroups=yes`, `SystemCallArchitectures=native`, `KeyringMode=private`, and `CapabilityBoundingSet=~CAP_SYS_TIME CAP_WAKE_ALARM CAP_SYS_BOOT`.
  - Kept `NoNewPrivileges=no`, `ProtectClock=no` (pending VM retest), `ProtectKernelModules=no`, `ProtectSystem=no`, and `RestrictSUIDSGID=no`; did not add `ReadWritePaths`, `ProtectKernelModules=yes`, `MemoryDenyWriteExecute`, or `SystemCallFilter`.
- **`rust/sc-helper/tests/autoupdate_unit.rs:1-395`**:
  - Rewrote as a section-aware, panic-free INI parser (`unfold_systemd_lines`, `parse_unit_entries`, `check_unit`, `check_stock_dropin`) closing `AGY-RECHECK-c36.md` findings:
    - **M-1 (B16)**: asserts `NoNewPrivileges=no`, `ProtectClock=no`, `ProtectKernelModules=no`, `RestrictSUIDSGID=no`, `PrivateTmp=yes`, `ProtectHome=yes`, and all 9 vetted hardening keys appear in `[Service]` exactly once with exact values; allows `ProtectSystem` only as `no` in `[Service]`.
    - **L-1 (B17)**: tracks INI `[Section]` headers, rejects directives outside any section, rejects required directives misplaced in `[Unit]`, and rejects forbidden directives in any section.
    - **L-2 (B18)**: factored `check_unit` / `check_stock_dropin` and added synthetic negative self-tests (`unit_parser_rejects_bad_values_duplicates_sections_and_continuations`, `stock_dropin_parser_rejects_missing_or_invalid_isolation`).
    - **L-3 (B19)**: added systemd `\` line-continuation unfolding (with comment handling per `systemd.syntax(5)`), added `SystemCallLog`, `PrivateUsers`, `ReadWritePaths`, `ReadOnlyPaths`, `InaccessiblePaths`, `RestrictNamespaces`, `PrivateDevices`, `ProtectKernelTunables`, `MemoryDenyWriteExecute`, `SystemCallFilter`, and `DynamicUser` to `FORBIDDEN_DIRECTIVES`, and explicitly tests rejecting `CapabilityBoundingSet` dropping `CAP_SYS_ADMIN`.
  - Repo-wide `NoNewPrivileges` audit note (closing L-3 item 2): verified `autotyper/data/avalonos-autotyper.service:12` (`ExecStart=/usr/bin/avalonos-autotyper daemon`) and `autotyper/data/avalonos-autotyper-inject.service:15` (`ExecStart=/usr/bin/avalonos-autotyper inject`) also set `NoNewPrivileges=yes`; neither invokes RPM scriptlets.

### 4. P-I116 — Stock-automatic drop-in isolation (`PrivateTmp=yes`, `ProtectHome=yes`)
- **`rust/sc-helper/data/systemd/dnf5-automatic.service.d/50-avalonos.conf:5-6`** and **`rust/sc-helper/data/systemd/dnf-automatic.service.d/50-avalonos.conf:5-6`**:
  - Added `PrivateTmp=yes` and `ProtectHome=yes` to both stock drop-ins.
- **`testing/offline/autoupdate-noreboot-gate.sh:228-243,479-480,539-540`**:
  - Updated the stock drop-in allowlist check and `make_good_tree` fixture to require `PrivateTmp=yes` and `ProtectHome=yes`, and added bad-fixture self-tests rejecting removal of either directive on both `dnf5-automatic` and `dnf-automatic`.
- **Tests added**:
  - `rust/sc-helper/tests/autoupdate_unit.rs:241-258,369-395`: added `stock_automatic_dropins_enable_private_tmp_and_protect_home` and `stock_dropin_parser_rejects_missing_or_invalid_isolation`.

### 5. B10 + B12 + B13 — Helper `reset()` primary error, typed error dispatch, single-line compound logs, and full control/bidi log sanitization
- **`rust/sc-helper/src/core.rs:69-84`** & **`rust/sc-helper/src/autorun.rs:238-240`** & **`rust/sc-helper/src/autoupdate.rs:173-178`** (**B13**):
  - Extracted shared `core::sanitize_line` replacing all Unicode control characters (`c.is_control()`) and bidi/line-separator characters (`0x061c`, `0x200e..=0x200f`, `0x2028..=0x202e`, `0x2066..=0x206f`) with `'?'`; wired both `autorun::sanitize_line` and `autoupdate::write_log` to use it.
- **`rust/sc-helper/src/autoupdate.rs:45-357`** (**B10 + B12**):
  - Introduced typed `Rollback` and `AutoUpdateError` enums (`InvalidRequest`, `TamperedConfig`, `AliasResolutionFailed`, `SetFailed`, `ResetFailed`, `HistoryFailed`, `Other`), removing all error-string matching from `FailureContext::mark`, `reset`, `perform`, and `dispatch_with_sink`.
  - Centralized dispatch failure logging in `dispatch_with_sink` (`:315-357`) so every failure — including compound failures (operation + rollback + history, operation + rollback, operation + history, history + rollback) — emits **exactly one** structured log line (with `history=failed` appended when history append is a secondary failure).
  - Updated `reset()` (`:253-287`) so when both the reset operation and `history_append` fail, it returns `AutoUpdateError::ResetFailed { primary, history_failed: true }`, reporting the primary failure message (with `"history_failed": true` secondary and without `"code": "history-failed"`), while preserving `"code": "history-failed"` when the reset operation succeeded and only history append failed.
- **Tests added/updated**:
  - `rust/sc-helper/src/autoupdate.rs:480-494`: expanded `sink_survives_broken_stderr_and_sanitizes` to cover C0/C1 controls and all bidi/line-separator codepoints (B13).
  - `rust/sc-helper/src/autoupdate.rs:526-596`: updated `history_and_operation_failures_keep_primary_failure` to assert single-line compound logging (`lines.len() == 1`) for both op+rollback+history and history+rollback failures (B12), and added `reset_operation_and_history_failure_reports_primary_in_one_line` covering both dual failure (primary reported, single log line) and history-only failure in `reset()` (B10 + B12).

## SEI CERT & Security Self-Check
- **ERR33-C**: Every `Result` handled fail-closed; verified zero `.unwrap()`/`.expect()`/`panic!`/`todo!`/`unimplemented!` in production code paths across `core.rs`, `autorun.rs`, `autoupdate.rs`.
- **STR02-C / IDS / char-boundary slicing**: Unified control+bidi sanitization (`core::sanitize_line`); all string slicing in redaction and unit parsing occurs strictly on ASCII (`< 0x80`) or `chars().next()` / `is_char_boundary` boundaries.
- **INT30/32-C / FIO45-C / MEM**: Checked/saturating arithmetic preserved; atomic `O_EXCL|O_NOFOLLOW` writes and stream/tail/line caps unchanged; zero `unsafe` verified by `rust-no-unsafe-gate.sh`.

## Test Results
- `cd rust && cargo test --offline`: **NOT RUN** — `cargo` and `rustc` are not installed on this macOS host (`cargo: command not found`). Requires execution in a Rust/Fedora 44 build environment (plus an enforcing SELinux VM update run to validate the new `avalonos-autoupdate.service` hardening directives with kernel-install/dracut).
- `bash -n testing/offline/autoupdate-noreboot-gate.sh testing/offline/update-center-notify-action-test.sh testing/offline/update-center-wiring-test.sh`: **PASS** (rc 0).
- `python3 -c 'import py_compile; py_compile.compile("overlay/usr/libexec/avalonos/update-center-notify", doraise=True)'`: **PASS** (rc 0).
- `bash testing/offline/autoupdate-noreboot-gate.sh`: **PASS** (41 self-tests + repo check passed, rc 0).
- `bash testing/offline/rust-no-unsafe-gate.sh`: **PASS** (`no unsafe found in Rust code`, rc 0).
- `bash testing/offline/update-center-notify-action-test.sh`: **PASS** (4/4 passed, rc 0).
- `bash testing/offline/update-center-wiring-test.sh`: **PASS** (16 passed, 0 failed, 1 skipped `desktop-file-validate`, rc 0).
- `python3 -m unittest -v testing/offline/update-center/test_autoupdate_status.py`: **PASS** (5/5 passed, rc 0).
- `cd testing/vm && python3 -m unittest -q test_autoupdate_proof`: **43 passed, 3 failed, 1 skipped** (47 total; the 3 failures are pre-existing macOS host-environment failures in untouched `testing/vm` tests where `/bin/bash` invokes Linux-path `rm`/`sync` or host TLS probe; `testing/vm` was not modified).
- `git diff --check`: **PASS** (rc 0, clean whitespace).
