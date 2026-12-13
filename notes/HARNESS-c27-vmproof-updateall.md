# c27 Update all VM proof — completed by c28

## Changes

- `testing/vm/run-autoupdate-proof.py`:
  - c27 added `evaluate_updateall_evidence`, a pure, fail-closed evaluator for structured Update all evidence.
  - c28 completed the harness integration: added `build_guest_updateall_script()` and its companion Update all guest scripts (`updateall-pre.sh`, `updateall-plan.sh`, `updateall-remediate.sh`, `updateall-replan.sh`, `updateall-prep-apply.sh`, `updateall-apply.sh`, `updateall-collect.sh`), `run_guest_pkexec()`, `is_empty_updateall_plan()`, `step_update_all()`, throwaway disk copy (`update-all-fresh.qcow2`) + `finally` cleanup, empty-plan remediation, conditional forced-WARN fixture + cleanup, polkit prompt and final screenshots, `evidence-update-all.txt`, `RESULT.json` step `"update_all"`, and `main()` wiring after `fresh_boot` PASS and before `prep_security`.
- `testing/vm/test_autoupdate_proof.py`: added offline evaluator fixtures (c27) and offline script-syntax, quoting, no-reboot, plan-extractor, stubbed `step_update_all` (with fixture header, empty-plan remediation, and cleanup on PASS/FAIL), and `main()` step-order/failure-isolation tests (c28).
- `testing/vm/README-autoupdate-proof.md`: documented the `update_all` proof step, artifacts, and screenshots (c28).

## Remaining gaps

- No end-to-end Fedora/KVM VM run has been executed in this Mac workspace (KVM, QEMU, OVMF, Fedora proof kit, and local RPM repo are unavailable here). Actual live execution of `update_all` against the 0.4.5 ISO, visual verification of `pkexec-prompt-update-all.png` and `final-update-all.png`, and real guest `dnf5`/`sc-update-all`/`polkit` timing must be verified on the Fedora KVM host.

## Validation

- `PYTHONPYCACHEPREFIX=/tmp/c28-pycache python3 -m py_compile testing/vm/run-autoupdate-proof.py testing/vm/test_autoupdate_proof.py`: passed.
- `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s testing/vm -v`: 13 tests ran, 13 passed (`OK`).

## CERT and SP 800-193 self-check

| Rule | Where | Result |
| --- | --- | --- |
| ERR33-C | `run_cmd(..., check=True)` for `qemu-img convert`, `wait_done` markers, guest rc recording (`scan_rc`, `plan_rc`, `update_rc`, `nr_rc`, `baseline_rc`, `extract_rc`), fail-closed `evaluate_updateall_evidence` | Pass: every host subprocess rc and guest script exit/command rc is checked or recorded; failures fail closed. |
| ENV03-C / ENV33-C | Host fixed absolute tool paths (`QEMU_IMG`, `CLEAN_ENV`, argv lists, no `shell=True`); guest scripts `export PATH=/usr/sbin:/usr/bin LC_ALL=C`, no `eval` | Pass: verified by offline `bash -n` and static checks. Guest wrapper uses `set -u` (not `set -e`) so failing guest commands still record their rc and evidence. |
| STR02-C / INT30-C / INT32-C | Bounded `parse_sections`, `parse_json_object` (64 KiB cap matching `HISTORY_CAP`), guest plan extractor bounded read (64 KiB), regex-validated script/marker names | Pass: untrusted guest JSON is parsed in `try/except` with explicit schema checks. |
| FIO42-C / FIO45-C | Context managers for files, `finally` VM stop and throwaway disk/VARS deletion, guest proof writes confined to `/mnt/aosproof` (`$P`), root-owned sticky `1775` mount dir for `qa` pkexec outputs | Pass with documented test-only exceptions: `tls.sh` writes guest trust anchor/hosts; conditional WARN fixture writes and removes `/etc/dnf/repos.override.d/99-avalonos-proof-warn.repo` on the throwaway disk only when stock scan returns `rc=0`. |
| MSC41-C | Password read once, sent only via `vm.line_secret(pw)` after confirming `pkexec` marker is still active, masked in exception logs, never placed in guest scripts or argv | Pass. Existing `RepoServerTests.test_tls_concurrency_and_http_semantics` creates a temporary test cert/key inside `tempfile.TemporaryDirectory` that is immediately deleted on exit. |
| SP 800-193 | `update_all` runs on throwaway disk copy (`-no-reboot`), verifies `boot-baseline verify` rc 0, unchanged `boot_id` and `list-boots`, records `needs-restarting -r` rc, never reboots automatically, and never modifies shipped scanner/helper code | Pass (harness-level); end-to-end VM verification on Fedora KVM remains pending. |
