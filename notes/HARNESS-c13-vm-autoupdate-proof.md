# c13 VM Automatic-Updates Proof Driver

## Summary of Changes

Added the headless Fedora QEMU/KVM VM proof driver and documentation for AvalonOS 0.4.5 automatic updates (no product code modified):

- `testing/vm/run-autoupdate-proof.py` (mode `0755`, Python 3 stdlib only):
  - Self-contained headless UEFI KVM driver adapted and hardened from the 0.4.0-f `run-vm-proof.py` kit driver (`-display none`, never invokes host `sudo`).
  - Verified the exact privileged helper protocol against `rust/sc-helper/src/bin/sc-autoupdate.rs`, `rust/sc-helper/src/autoupdate.rs`, `rust/sc-helper/src/autorun.rs`, `rust/sc-helper/src/core.rs`, and `rust/software-center/src/helper_client.rs`:
    - `sc-autoupdate` takes the verb in `argv[1]` (`autoupdate-set`) and JSON `{"mode":"security"}` or `{"mode":"all"}` on `stdin`, invoked via `/usr/bin/pkexec /usr/libexec/avalonos/sc-autoupdate autoupdate-set`.
    - Status file path: `/run/avalonos-autoupdate/status.json`.
    - Software Center history path: `/var/lib/avalonos/software-center/history.jsonl`.
    - Structured journal line from `autoupdate-run`: `AVALONOS_AUTOUPDATE result=ok mode=<MODE> reboot_pending=true`.
  - Executes the full single-VM UEFI proof flow:
    1. `fresh_install` + `fresh_boot`: installs from `<kit>/iso/f`, drives `firstboot_tui` on VT1, collects `evidence-fresh.txt` and `greeter-fresh.png`.
    2. `prep_security` (manual setup, explicitly marked in evidence and `RESULT.json` as not part of the automatic proof): installs `kernel-core-6.19.10-300.fc44`, `kernel-modules-core-6.19.10-300.fc44`, and `kernel-modules-6.19.10-300.fc44`, sets default via `grubby`, manually reboots, verifies `uname -r` is `6.19.10-300.fc44` before removing `kernel*-7.3.8-200.fc44*`, verifies `boot-baseline verify` rc `0`, and powers off.
    3. `mode_security` + `post_reboot_security`: serves `--repo-dir` via a threaded `http.server` bound to `127.0.0.1:18080` (reachable by guest at `http://10.0.2.2:18080/repo/44/x86_64/`), enables `security` mode via `pkexec` on VT2 (capturing `pkexec-prompt-security.png` before entering the test password), runs `systemctl start avalonos-autoupdate.service`, verifies `service_rc=0`, `kernel-core-7.3.8-200.fc44` installed, `uname -r` and `boot_id` unchanged, `journalctl --list-boots` unchanged (handling systemd 255+ `IDX BOOT ID` header), `dnf5 needs-restarting -r` rc `1`, `status.json` `reboot_pending: true`, structured journal line, history entries, `boot-baseline verify` rc `0`, no `/run/avalonos/hardening.failed`, and user-notifier journal capture if present. Runs QEMU with `-no-reboot` so any unexpected automatic reboot exits early and fails fast; then performs a manual `sudo systemctl reboot` and runs `boot_and_check(first_boot=False)` verifying `greeter-post-security.png`, `hardening.verified`, `boot-baseline verify` rc `0`, and booted kernel `7.3.8-200.fc44`.
    4. `prep_all` + `mode_all` + `post_reboot_all`: re-selects already-installed `6.19.10-300.fc44` via `grubby`, reboots, removes `7.3.8-200.fc44`, verifies baseline rc `0`, then transitions `security -> all` through `pkexec` (capturing `pkexec-prompt-all.png`) and repeats the full unattended proof and post-reboot check.
  - Writes `RESULT.json` (overall and per-step `PASS`/`FAIL`/`SKIP` with full check lists), deletes `*.qcow2` disks unless `--keep-disks`, and writes `SHA256SUMS` over `--out` using `hashlib.sha256`.
  - CLI options: `--out`, `--kit`, `--repo-dir`, `--install-timeout`, `--keep-disks`; exit codes `0` (all pass), `1` (fail), `2` (missing tool/KVM/firmware/kit/repo or invalid args).
- `testing/vm/README-autoupdate-proof.md`: Documents Fedora host prerequisites, `--kit` and `--repo-dir` layouts (webroot and flat), CLI flags, exit codes, proof stages, and output artifacts.

## CERT Self-Check Table

| CERT rule | Where | Result |
| --- | --- | --- |
| STR02-C | `parse_sections`, `parse_uuid`, `parse_rc`, `parse_uname`, `parse_rpm_lines`, `parse_readlink`, `parse_json_object`, `parse_list_boots`, `parse_history_lines`, `read_proof`, `send_script`, `make_repo_handler`, `parse_bounded_env_int` | Pass: bounded reads (`MAX_EVIDENCE_BYTES`, `MAX_JSON_BYTES`, `MAX_PW_BYTES`), strict regex/JSON allowlist validation for every guest output field, duplicate-section rejection, proof filename allowlist, and `os.path.realpath` containment check on HTTP `--repo-dir` serving. |
| ERR33-C | `run_cmd`, `VM.start`, `VM.rd`, `VM.ex`, `VM.keys`, `VM.wait_exit`, `make_proof`, `read_proof`, `step_install`, `step_prep_downgrade`, `step_autoupdate_mode` | Pass: every host subprocess (`qemu-img`, `mke2fs`, `debugfs`, `qemu-system-x86_64`) and QMP RPC response checks return codes/errors and fails closed; VM handles and HTTP server are always cleaned up in `finally` blocks. |
| ENV03-C | `QEMU_BIN`, `QEMU_IMG`, `MKE2FS`, `DEBUGFS`, `CLEAN_ENV`, `run_cmd`, guest scripts (`export PATH=/usr/sbin:/usr/bin; export LC_ALL=C`) | Pass: fixed absolute paths verified executable before running; host subprocesses run with minimal `CLEAN_ENV`; no shell invocation on the host (`subprocess.run`/`Popen` with arg lists only). |
| MSC41-C | `read_test_password`, `validate_typeable(..., is_secret=True)`, `mask_secret`, `log`, `VM.line_secret`, `sudo_auth_vt`, `step_autoupdate_mode` | Pass: throwaway test password is never placed in argv, env, guest scripts, or logs; untypeable-character errors omit the character when `is_secret=True`; `sudo -k && sudo -v` and `pkttyagent` read passwords with tty echo disabled; `pkexec-prompt-*.png` is taken on a cleared VT before typing the password; `mask_secret` scrubs exception strings as defense in depth. |

## NIST SP 800-193 Notes

No boot/baseline product code was modified. The proof driver verifies SP 800-193 Protect and Detect invariants end-to-end inside the VM: signed-repo automatic updates refresh the boot baseline through the existing libdnf5 actions hook, `/usr/libexec/avalonos/boot-baseline verify` must return `0` after PREP, after each unattended run, and after each manual reboot, and no automatic reboot path is permitted (`-no-reboot` catches any unintended reset immediately).

## Validation and Gaps

- Ran `python3 -m py_compile repo/testing/vm/run-autoupdate-proof.py` (passed).
- Ran offline Python unit checks covering all 95 printable ASCII QMP keymap entries, secret-error redaction, QMP typeability of every guest script template, `evaluate_boot_evidence`, `evaluate_prep_a`, `evaluate_prep_b`, `evaluate_mode_evidence` (including negative mutations for changed `boot_id`, `reboot_pending: false`, and duplicate sections), `LocalRepoServer` (both webroot and flat layouts plus `../` traversal rejection), `cleanup_qcow2_disks`, `write_sha256sums`, and exit code `2` on missing KVM/tools/args (all passed).
- Ran `bash repo/testing/offline/autoupdate-noreboot-gate.sh` and `git diff --check` (all passed).
- **Gap (expected on Mac host):** Full live KVM execution of `run-autoupdate-proof.py` requires a Fedora host with `/dev/kvm`, QEMU/OVMF, the 0.4.5 TEST ISO kit, and a signed local `--repo-dir` carrying `updateinfo.xml` for `kernel*-7.3.8-200.fc44*`; execute and verify live timings (especially `pkexec` prompt settle delay and `dnf5` kernel install duration) on the Fedora test host.
