# c28 Update all VM proof step (completes c27)

## Summary of Changes

Test harness only — no shipped product, helper, scanner, or packaging code was modified.

- `testing/vm/run-autoupdate-proof.py`:
  - Added constants `SC_UPDATE_ALL_BIN`, `DNF_CONFIG_SCAN_BIN`, `UPDATEALL_WARN_FIXTURE_PATH`, `UPDATEALL_FIXTURE_HEADER`, and `ALL_STEP_NAMES` (with `"update_all"` placed after `"fresh_boot"` and before `"prep_security"`).
  - Added guest script builders delivered on the AOSPROOF ext4 image via `make_proof()` and wrapped with `wrap_guest_script()` (`STARTED` marker + `EXIT` trap recording `rc=N` in `*.done`):
    - `build_guest_updateall_pre_script()` (`updateall-pre.sh`, `UA_PRE`): sets `root:qa` `1775` permissions on `/mnt/aosproof` so non-root `qa` pkexec scripts write only to the proof mount, records `boot_id_before`, `list_boots_before`, and initial `stock_dnf_config_scan`.
    - `build_guest_updateall_plan_script()` (`updateall-plan.sh` / `updateall-replan.sh`, `UA_PLAN` / `UA_REPLAN`): runs `printf '{}' | /usr/bin/pkexec /usr/libexec/avalonos/sc-update-all update-all-plan` as `qa`, capturing stdout, stderr, and `plan_rc` separately on `/mnt/aosproof`.
    - `build_guest_updateall_remediate_script()` (`updateall-remediate.sh`, `UA_REMED`): invoked only when `is_empty_updateall_plan()` confirms a valid `rc=0` empty plan; downgrades one small harmless non-core installed package from configured repos via `/usr/bin/dnf5` (fixed argv lists, no `--allowerasing`, excluding boot/kernel/security/AvalonOS packages) and records the exact package and before/after NEVRAs in `UA_REMEDIATION.txt`.
    - `build_guest_updateall_prepare_apply_script()` (`updateall-prep-apply.sh`, `UA_PREP_APPLY`): validates and extracts the inner `detail` `Plan` JSON object (bounded to 64 KiB) from `UA_PLAN.out` into `UA_PLAN_REQ.json` (the exact schema `sc-update-all update-all` expects per `rust/sc-helper/src/updateall.rs`), records `UA_PLAN_PKGS.txt`, re-runs `/usr/libexec/avalonos/dnf-config-scan --diagnose`, and if (and only if) stock scan returns `rc=0`, creates the minimal WARN drop-in `/etc/dnf/repos.override.d/99-avalonos-proof-warn.repo` (`[avalonos-proof-warn-fixture]\nenabled=0`) and records `TEST-ONLY fixture: forced WARN finding`. Stock `rc=2` fails closed without applying any fixture.
    - `build_guest_updateall_apply_script()` (`updateall-apply.sh`, `UA_APPLY`): runs `/usr/bin/pkexec /usr/libexec/avalonos/sc-update-all update-all` as `qa` with `UA_PLAN_REQ.json` on stdin, capturing stdout, stderr, and `update_rc` separately on `/mnt/aosproof`.
    - `build_guest_updateall_script()` (`updateall-collect.sh`, `UPDATE_ALL`): removes `/etc/dnf/repos.override.d/99-avalonos-proof-warn.repo` if present, emits all structured `=== SECTION: ... ===` blocks evaluated by `evaluate_updateall_evidence()` (`boot_id_before`, `list_boots_before`, `vm_tls`, `remediation`, `stock_dnf_config_scan`, `fixture`, `dnf_config_scan`, `plan_rc`, `plan_json`, `plan_stderr`, `plan_packages`, `update_rc`, `update_json`, `update_stderr`, `history_tail`, `journal`, `boot_id_after`, `last_x`, `list_boots_after`, `needs_restarting`, `boot_baseline`), and displays a concise final summary on VT2 for the final screendump.
  - Added `run_guest_pkexec()` to invoke non-root `pkexec` scripts on VT2, wait for the `STARTED` marker, capture the polkit `pkttyagent` prompt screendump, verify the `.done` marker has not already been written before typing the password (`MSC41-C`), and wait deterministically via `wait_done()`.
  - Added `step_update_all()`: converts the fresh-booted disk to `<out>/update-all-fresh.qcow2` via `qemu-img convert -O qcow2` (and copies UEFI NVRAM to `update-all-VARS.fd`), boots headless with `-no-reboot` and the same netdev/guestfwd/TLS, captures `pkexec-prompt-update-all.png` (for `org.avalonos.softwarecenter.update-all`) and `final-update-all.png`, shuts down the throwaway VM via the existing host-side QMP `vm.powerdown(90)` pattern (matching `step_boot_and_check`), deletes the throwaway disk and NVRAM copy in `finally:` (including on failure; `cleanup_qcow2_disks` also covers all `*.qcow2`), and writes `evidence-update-all.txt` with `CHECK` lines and plain header notices if the WARN fixture or empty-plan remediation was used.
  - Wired `update_all` into `main()` after `fresh_boot` PASS and before `prep_security`. Exceptions or FAIL in `update_all` are recorded in `RESULT.json` (making `overall` `FAIL` and exit code `1`) without blocking `prep_security` or any per-mode step. Updated module docstring summary.
- `testing/vm/test_autoupdate_proof.py`:
  - Extended `ProofTests.test_scripts_have_valid_shell_and_no_automatic_reboot` with all 7 Update all scripts.
  - Added `test_generated_updateall_scripts_syntax_path_quoting_and_no_reboot` (`bash -n`, fixed `PATH` and `LC_ALL`, quoted `$P`, no `eval`, no `reboot`/`shutdown`/`poweroff`/`halt`/`kexec` tokens, `compile()` check on embedded Python heredocs, all required section headers present).
  - Added `test_empty_plan_detection` and `test_embedded_plan_extractor_outputs_detail_json_and_packages`.
  - Added `test_step_update_all_stub_vm_pass_fixture_header_and_cleanup` and `test_step_update_all_deletes_throwaway_disk_on_failure`.
  - Added `test_main_wiring_order_and_update_all_failure_does_not_block_later_steps`.
- `testing/vm/README-autoupdate-proof.md`: documented the `update_all` step, throwaway disk handling, empty-plan/WARN-fixture behavior, script delivery, and output artifacts.
- `notes/HARNESS-c27-vmproof-updateall.md`: updated status and renamed `Gaps` to `Remaining gaps`.

## Harness-side Poweroff Pattern

No Update all guest script contains any `reboot`, `shutdown`, `poweroff`, `halt`, or `kexec` command (verified by unit tests). As in `step_boot_and_check()`, the host driver requests clean ACPI shutdown of the throwaway VM via QMP `vm.powerdown(90)` (`system_powerdown`) after evidence collection and the final screendump, followed by `vm.stop()` in `finally:`.

## Validation

- `PYTHONPYCACHEPREFIX=/tmp/c28-pycache python3 -m py_compile testing/vm/run-autoupdate-proof.py testing/vm/test_autoupdate_proof.py`: passed (exit 0).
- `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s testing/vm -v`: 13 tests ran, 13 passed (`OK`), including all offline evaluator, script-syntax/quoting/no-reboot, plan-extractor, stub-VM `step_update_all`, and `main()` wiring tests.

## CERT and SP 800-193 Self-Check

| Rule | Where | Pass / Deviation + Reason |
| --- | --- | --- |
| ERR33-C | `run_cmd(..., check=True)` (`qemu-img convert`), `wait_done()`, guest `*_rc` capture, `evaluate_updateall_evidence()`, `main()` exception capture around `step_update_all` | Pass: every host subprocess rc and guest script/command rc is checked or recorded; failures fail closed and are never swallowed silently. |
| ENV03-C / ENV33-C | Host fixed absolute paths (`QEMU_IMG`, `CLEAN_ENV`, argv lists, no `shell=True`/`os.system`); guest scripts `export PATH=/usr/sbin:/usr/bin` and `LC_ALL=C`, no `eval` | Pass: verified by `bash -n` and offline tests. Guest wrapper uses `set -u` (not `set -e`) so failing guest commands still emit rc and evidence sections, matching c23/c24. |
| STR02-C / INT30-C / INT32-C | `parse_sections`, `parse_json_object` (64 KiB bound), `read_proof` (4 MiB bound), guest plan extractor (64 KiB read bound + strict schema validation), regex allowlists on script/marker names | Pass: all guest JSON is parsed inside `try/except` with explicit field/type validation. |
| FIO42-C / FIO45-C | Context managers on all host/guest file opens; `finally:` stops QEMU and unlinks throwaway `update-all-fresh.qcow2` and `update-all-VARS.fd`; guest scripts write only to `/mnt/aosproof` (`$P`), with sticky `1775` `root:qa` dir | Pass with test-only exceptions: `tls.sh` writes guest trust anchor/hosts; conditional WARN fixture writes and removes `/etc/dnf/repos.override.d/99-avalonos-proof-warn.repo` on the throwaway disk only when stock scan returns `rc=0`. |
| MSC41-C | `read_test_password`, `vm.line_secret(pw)` gated on `read_proof(proof, marker) is None`, `mask_secret()` on exception logs, no secrets in guest scripts/argv/env | Pass: checking `marker is None` before typing `pw` avoids leaking the password to an active shell prompt if `pkexec` exits early. |
| SP 800-193 | Throwaway disk copy booted with `-no-reboot`; `evaluate_updateall_evidence()` enforces `boot-baseline verify` rc 0, unchanged `boot_id`, unchanged `journalctl --list-boots`, recorded `needs-restarting -r` rc, `scan_rc=1` warning gate | Pass (harness-only): shipped scanner, boot-baseline, and helper code untouched; no automatic reboot occurs. |

## Remaining Gaps

- No end-to-end Fedora/KVM VM execution was performed on this Mac workspace (no `/dev/kvm`, QEMU, OVMF, proof kit, or local RPM repo here). Run `testing/vm/run-autoupdate-proof.py` on the Fedora KVM host to validate live `update_all` execution, inspect `evidence-update-all.txt`, `pkexec-prompt-update-all.png`, and `final-update-all.png`, and confirm `RESULT.json` records `update_all: PASS` alongside all existing steps.
