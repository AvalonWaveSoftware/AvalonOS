# f4-harness: VM proof harness fixes (B20-B26) and P-I115

Test harness and test-only fixes. No shipped product, helper, scanner, boot-baseline, polkit, or packaging behavior was changed. Every fail-closed gate and verdict check is preserved.

## Items and Changes

### B20 — Bare CR line splitting and guest/host parser agreement
- `testing/vm/run-autoupdate-proof.py:1312-1327` (`split_transcript_lines`): normalized `\r\n` to `\n`, preserved trailing `\r` on the final segment (so trailing CR on `Password:` or a trailing banner remains matchable), and split every internal bare `\r` into its own line using linear string operations (no regex backtracking).
- `testing/vm/run-autoupdate-proof.py:1378-1394` (`parse_prompt_transcripts`): switched from `text.splitlines()` to `split_transcript_lines(text)` so the guest PTY driver (`check_prompt`) and host evaluator (`parse_prompt_transcripts` + `validate_prompt_transcript`) use the exact same line splitter.
- Regression test: `testing/vm/test_autoupdate_proof.py:1151-1190` (`test_bare_cr_splits_transcript_lines_and_guest_host_agree`), including execution of the embedded `build_guest_pkexec_pty_driver()` helpers to confirm guest/host agreement.

### B21 — Prevent OSC payload bypass of banner and password contiguity checks
- `testing/vm/run-autoupdate-proof.py:1178-1208` (`_strip_edge_ansi`) and `testing/vm/run-autoupdate-proof.py:2931-2940` (`build_guest_pkexec_pty_driver` `helpers`): added a linear-time outer CSI/OSC stripper that returns `None` if any ESC remains inside the core or if visible text follows a trailing escape sequence.
- `testing/vm/run-autoupdate-proof.py:1210-1256` (`polkit_banner_action`): replaced raw substring check `(prefix + action_id + suffix) in raw` with outer-stripped core matching `_strip_edge_ansi(raw_stripped)` and verified outer wrappers do not smuggle `====` or `AUTHENTICATING` markers.
- `testing/vm/run-autoupdate-proof.py:1270-1309` (`polkit_line_is_password_prompt`): replaced raw substring check `"Password:" in raw` with a single-pass linear scanner that strips leading CSI/OSC, requires literal `Password:` immediately outside any escape sequence, and allows only whitespace, valid CSI/OSC, and (when `allow_redacted=True`) at most one contiguous `[REDACTED]` afterward.
- Regression test: `testing/vm/test_autoupdate_proof.py:1192-1278` (`test_osc_payload_cannot_bypass_banner_or_password_contiguity`), covering OSC+CSI/OSC banners, trailing OSC banners, OSC+split `Password:`, legitimate colored prompts, 65 KiB adversarial linear-time inputs, and a subprocess run of `pkexec-pty-driver.py`.

### B22 — Bound all c33 diagnostic output under `MAX_EVIDENCE_BYTES` and avoid symlink reads
- `testing/vm/run-autoupdate-proof.py:160-162`: added `DIAG_SECTION_CAP = 65536` alongside `DIAG_AUSEARCH_CAP = 262144` and `DIAG_BASELINE_CAP = 65536` (worst-case combined c33 diagnostic cap ~1.06 MiB << 4 MiB `MAX_EVIDENCE_BYTES`).
- `testing/vm/run-autoupdate-proof.py:2097-2177` (`build_diagnostic_sections`): byte-capped all remaining c33 diagnostic commands (`service_journal_verbose`, `audit_journal`, `dnf_history`, `getenforce`, `dnf5_log`, `boot_files`, `kernel_install`, and `baseline_state` directory/metadata listings) and checked `[ -L "$diagnostic_file" ]` before `[ -f "$diagnostic_file" ]` so baseline marker symlinks and non-regular files are reported via `ls -ld` without being dereferenced or read.
- Regression test: `testing/vm/test_autoupdate_proof.py:339-385` (`test_diagnostic_bounds_symlinks_and_real_rcs`).

### B23 — Malformed second `AUTHENTICATING FOR` banner taints prompt (f4b-fix)
- `testing/vm/run-autoupdate-proof.py:1210-1256` (`polkit_banner_action`): tightened clean-banner matching to require `_strip_edge_ansi(raw_stripped)` to match exact `==== AUTHENTICATING FOR <id> ====` with a valid polkit action ID (`[A-Za-z0-9._-]+`, alphanumeric endpoints, no `..`) and clean outer ANSI wrappers (no smuggled `====` or `AUTHENTICATING`). Any other line containing `AUTHENTICATING` (after CSI/OSC normalization or raw stray-ESC removal) or an unrecognized `====` banner marker (excluding valid `polkit_line_is_auth_end` lines) returns `("", False)` instead of `None`, closing the `REVIEW-rf4.md` bypasses where stray ESC after the closing delimiter, between `FOR` and its space, immediately before the closing delimiter, or disrupted prefixes/suffixes made a malformed banner invisible.
- `testing/vm/run-autoupdate-proof.py:1330-1375` (`check_prompt`) and `testing/vm/run-autoupdate-proof.py:1397-1424` (`validate_prompt_transcript`): fail closed on NUL bytes and oversized lines (`> 65536` chars) in both the embedded guest PTY driver and host evidence evaluator so oversized lines cannot hide a second banner, while keeping an incomplete mid-read first banner line without `\n` in `"pending"` (never `"ready"`) so legitimate chunked PTY reads are not prematurely aborted.
- Regression test: `testing/vm/test_autoupdate_proof.py:1280-1388` (`test_malformed_second_banner_taints_prompt`), verifying both the embedded guest PTY driver (`build_guest_pkexec_pty_driver()` `check_prompt`) and host paths (`validate_prompt_transcript` and `evaluate_updateall_evidence`) across all `REVIEW-rf4.md` ESC positions, stray ESC anywhere, empty/invalid action IDs, disrupted prefixes/suffixes without ESC, OSC-smuggled banners, oversized lines, and partial first-line PTY streaming.

### B25 — `debugfs` stat stderr-only classification and newline before `ausearch_rc`
- `testing/vm/run-autoupdate-proof.py:859-872` (`read_proof`): classified `_INCONSISTENT_RE` and anchored `/<name>: File not found by ext2_lookup` exclusively from `stat.stderr` (never `stat.stdout`), so a fast symlink whose `Fast link dest:` in `stat.stdout` contains lookup or checksum strings reaches the `Type: regular` check and raises `ValueError`.
- `testing/vm/run-autoupdate-proof.py:2100-2103` (`build_diagnostic_sections`): emitted `echo` after capturing `diagnostic_rc=("${PIPESTATUS[@]}")` and before `echo "ausearch_rc=..."` so `ausearch_rc=` always begins on its own line after truncated `ausearch` output.
- Regression tests:
  - `testing/vm/test_autoupdate_proof.py:387-411` (`test_read_proof_fast_symlink_stdout_does_not_bypass_type_check`)
  - `testing/vm/test_autoupdate_proof.py:433-449` (`test_live_debugfs_checksum_mismatch_retries_and_catastrophic_fallback`, live ext4 `SYMLINK_NF` and `SYMLINK_CSUM` fast symlinks via `debugfs`)
  - `testing/vm/test_autoupdate_proof.py:330-335` and `testing/vm/test_autoupdate_proof.py:368-373` (verifying `ausearch_rc=... head_rc=0` on its own line)

### B26 — Record real `baseline_file_rc` before `echo`
- `testing/vm/run-autoupdate-proof.py:2155-2172` (`build_diagnostic_sections`): saved `baseline_file_rc=$?` immediately after `head -c __BASELINE_CAP__ -- "$diagnostic_file" 2>&1` (and `PIPESTATUS` in the symlink/nonregular branches) before printing the separating `echo`.
- Regression test: `testing/vm/test_autoupdate_proof.py:362-385` (`test_diagnostic_bounds_symlinks_and_real_rcs`, verifying `baseline_file_rc=1` on a simulated `head` read failure) and `testing/vm/test_autoupdate_proof.py:336` (`baseline_file_rc=0` on a valid regular file).

### B24 — Deterministic stdin drain in `child_inherits_callers_process_group`
- `rust/software-center/src/helper_client.rs:451-460` (`timeout_tests::child_inherits_callers_process_group`): prefixed the test-only `/bin/sh -c` script with `cat >/dev/null;` so the child drains stdin before exiting, eliminating the `BrokenPipe` race with the request writer thread without changing product behavior.
- Regression test: `rust/software-center/src/helper_client.rs:462-472` (`timeout_tests::child_inherits_callers_process_group_drains_large_request`), exercising the same pattern with a `LIMIT / 2` request payload exceeding the kernel pipe buffer.

### P-I115 — Remove committed `testing/vm/__pycache__/*.pyc` and ignore in `.gitignore`
- Removed tracked `testing/vm/__pycache__/run-autoupdate-proof.cpython-313.pyc` and `testing/vm/__pycache__/test_autoupdate_proof.cpython-313.pyc` (`git rm`, left uncommitted) and removed the empty `__pycache__` directory.
- `.gitignore:22-24`: added `testing/vm/__pycache__/` and `*.pyc`.
- Regression test: `testing/vm/test_autoupdate_proof.py:413-417` (`test_gitignore_ignores_vm_pycache_and_pyc`).

## Test Results

- `cd testing/vm && python3 -B -m unittest -q test_autoupdate_proof`: **Ran 53 tests in 5.289s — OK** (0 failures, 0 errors; live `debugfs`/`mke2fs` test ran and passed, including real fast-symlink checks; `-B` ensured no `__pycache__/*.pyc` files were created).
- Shell syntax check (`bash -n` across all generated guest scripts, including updated `build_diagnostic_sections`): covered and passed inside `test_scripts_have_valid_shell_and_no_automatic_reboot`.
- `cd rust && cargo test --offline`: **not run — `cargo` is not installed on this host** (`which: no cargo`). The Rust edit in `rust/software-center/src/helper_client.rs` is test-only (`#[cfg(test)] mod timeout_tests`) and verified by inspection against existing `use super::*;` symbols (`LIMIT`, `Wrapper`, `run_args`, `serde_json`, `Duration`, `nix::unistd::getpgrp`).
- `git diff --check`: clean.
- No secrets, keys, or passwords were used; no network calls were added.

## CERT Python & SP 800-193 Check

| Rule | Verification |
| --- | --- |
| IDS | Transcript lines split on bare CR consistently across guest and host; OSC payloads cannot satisfy contiguity; malformed second banners taint the prompt; `debugfs` stat errors read only from `stderr`; baseline symlinks are not dereferenced. |
| ERR | Fail-closed behavior preserved everywhere; real `baseline_file_rc` and `PIPESTATUS` values captured before `echo`; non-regular proof inodes raise `ValueError`. |
| FIO | All c33 diagnostic producers are strictly byte-capped well under `MAX_EVIDENCE_BYTES`; `debugfs` reads remain read-only with no `-w`. |
| STR | `_strip_edge_ansi`, `polkit_line_is_password_prompt`, and `split_transcript_lines` are strictly linear $O(N)$ with no backtracking (verified on 65 KiB adversarial CSI/OSC/CR inputs). |
| SP 800-193 Detect | Evidence still proves the expected polkit action; no verdict or boot-integrity Detect check was relaxed. |
