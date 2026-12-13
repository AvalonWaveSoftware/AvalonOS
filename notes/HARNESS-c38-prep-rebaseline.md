# c38 prep_all rebaseline and prep diagnostics

Test harness only. No shipped product, boot-integrity, helper, scanner, or packaging code was modified. No verdict check or SP 800-193 Detect behavior was weakened. Kernel command line is unchanged (`systemd.journald.forward_to_console=1` is not added).

## Cause

In `run-5ee604a-b`, `prep_all` boot A ran `GUEST_PREP_SET_619_EXISTING` (`prep-a-existing.sh`), where kernel `6.19.10-300.fc44` is already installed so there is no DNF transaction. It ran `grubby --set-default /boot/vmlinuz-6.19.10-300.fc44.x86_64` and rebooted without rebaselining. Because `boot-baseline` records `grubby --default-kernel` (`rust/boot-integrity/src/baseline.rs:147,187`), `avalonos-hardening-verify` correctly failed on boot B (SP 800-193 Detect), preventing `greetd` and login services from starting. `prep_security` passed only because its DNF install of 6.19 ran inside a baselined transaction.

`packaging/integrity/README.md:34` and `rust/boot-integrity/src/recovery.rs:75-126,300-306` document the root CLI recovery path: `/usr/libexec/avalonos/hardening-recovery rebaseline`, which verifies integrity RPMs, displays changed boot paths (`[FAIL]`), `Default kernel: <old> -> <new>`, `GRUB saved entry: <old> -> <new>`, and the last `boot-baseline.log` event, then prompts `Type REBASELINE to accept: ` on stdout/stdin without PAM before rechecking the snapshot and atomically updating the baseline.

## Changes

`testing/vm/run-autoupdate-proof.py`

- Added `validate_rebaseline_diff` (shared via `inspect.getsource` between host and guest) and `validate_rebaseline_section`. The validator accepts only a single `Default kernel: /boot/vmlinuz-... -> /boot/vmlinuz-6.19.10-300.fc44.x86_64` change (with old != new), an optional matching `GRUB saved entry: <old> -> <new>` targeting `6.19.10-300.fc44.x86_64` (updated by `grubby --set-default` on BLS systems), and an optional valid `Last baseline event:` JSON line whose event is in `("initialized", "refreshed", "rebaselined")` (rejecting `"refused"`). Any changed boot path (`[FAIL]`), missing baseline listing, wrong target kernel, unexpected saved entry, extra line, control/NUL/CR byte, or oversized output fails closed.
- Added `build_guest_rebaseline_driver()` and installed `rebaseline-driver.py` into `make_proof`. The driver executes `/usr/libexec/avalonos/hardening-recovery rebaseline` directly without a shell under a clean environment, reads stdout/stderr via `select` within a 65536-byte cap and 120 s timeout, validates the displayed diff at `Type REBASELINE to accept: ` with empty stderr, and writes `REBASELINE\n` only when the diff is strictly limited to the default-kernel change. Otherwise it closes stdin without confirming, terminates the child if needed, logs `rebaseline_refused: <reason>`, and exits nonzero.
- Updated `GUEST_PREP_SET_619_EXISTING` (`prep-a-existing.sh`, already run under `sudo`) to capture `grubby_rc` and, only when `grubby_rc -eq 0`, run `rebaseline-driver.py /boot/vmlinuz-6.19.10-300.fc44.x86_64`, pipe its output through `tail -c 65536`, and record `=== SECTION: hardening_rebaseline ===` with `rebaseline_rc` (skipping with `rebaseline_rc=99` when `grubby` fails). `GUEST_PREP_SET_619_INSTALL` is unchanged.
- Updated `evaluate_prep_a(..., require_rebaseline: bool = False)` and `step_prep_downgrade` so the existing path (`install_619=False`) adds `"rebaseline rc 0"`, requiring both `rebaseline_rc == 0` and `validate_rebaseline_section(...)`. A nonzero `rebaseline_rc` or an unlimited diff fails boot A before reboot. The install path (`install_619=True`) is unchanged.
- Updated `GUEST_PREP_REMOVE_738` (`prep-b.sh`) to record bounded (`tail -c 65536`) diagnostic sections `hardening_verify_status` (`systemctl status avalonos-hardening-verify --no-pager`) and `hardening_verify_journal` (`journalctl -b -u avalonos-hardening-verify --no-pager`) along with pipeline return codes. `evaluate_prep_b` verdict checks are unchanged.
- Added `read_serial_tail` (`O_NOFOLLOW`, regular-file check, bounded tail read up to 65536 bytes) and `format_serial_console_diag` (secret-masked) and wired `write_evidence_file(..., extra_diag=...)` in `step_prep_downgrade` to record `=== SECTION: serial_console ===` in prep B evidence and whenever a prep boot's guest script fails to start/finish, strictly after `evaluate_prep_a`/`evaluate_prep_b` have run on raw guest evidence so host serial output cannot satisfy `prep_a evidence present` or `prep_b evidence present`.

## Tests

`cd testing/vm && python3 -m unittest -q test_autoupdate_proof`

47 tests, all passed (`OK`). New tests in `PrepRebaselineAndDiagTests`:
- `evaluate_prep_a` install path leaves checks and `GUEST_PREP_SET_619_INSTALL` unchanged; existing path passes on valid default-kernel-only diff and fails closed on nonzero/missing/duplicate `rebaseline_rc`, changed boot file `[FAIL]` lines, missing baseline listings, wrong target kernel, unexpected saved entry, `"refused"` baseline event, and extra lines.
- `rebaseline-driver.py` happy path sends `REBASELINE\n` and exits 0; refuses without sending `REBASELINE` on changed boot files, missing baseline, wrong target kernel, unexpected saved entry, `"refused"` event, oversized output, and timeout; propagates pre-prompt (RPM verify) and post-confirm errors.
- Wrapped `prep-a-existing.sh` runs rebaseline after `grubby --set-default` succeeds and skips with `rebaseline_rc=99` when `grubby` fails; wrapped `prep-b.sh` caps oversized `systemctl status` and `journalctl` output at 65536 bytes while preserving `evaluate_prep_b` checks; `systemd.journald.forward_to_console` is absent from the driver.
- `read_serial_tail` handles missing, empty, oversized, secret-bearing, and symlink paths safely; `step_prep_downgrade` fails boot A without rebooting on nonzero `rebaseline_rc`, captures serial console on failed boot A / boot B without weakening `prep_a`/`prep_b evidence present`, and keeps `install_619=True` unchanged.

No live VM run. No secrets, keys, or passwords were read or logged.

## CERT and SP 800-193

| Rule | Where | Result |
| --- | --- | --- |
| ERR | `rebaseline-driver.py` and `evaluate_prep_a` fail closed on non-matching diffs, stderr, timeouts, EOF, and nonzero exit codes; `read_serial_tail` logs and reports `OSError` instead of swallowing it. | Pass |
| IDS | `validate_rebaseline_diff` strictly validates every line before sending `REBASELINE\n` and again on the host; guest outputs and serial tails are capped at 65536 bytes. | Pass |
| FIO | `read_serial_tail` opens with `O_NOFOLLOW`, verifies `S_ISREG`, bounds reads via `lseek`/`os.read`, and closes fds in `finally`; `rebaseline-driver.py` uses `Popen` with argv list and clean env (no shell). | Pass |
| STR | Bounded anchored regular expressions on kernel paths, saved entries, and CLI arguments; strict UTF-8 and NUL/CR rejection before confirmation. | Pass |
| Shell ENV/ERR | Fixed `PATH`/`LC_ALL`, quoted variables, explicit `grubby_rc` and `PIPESTATUS` checks, bounded `tail -c 65536`. | Pass |
| SP 800-193 Detect/Recover | Uses only documented `/usr/libexec/avalonos/hardening-recovery rebaseline` with `REBASELINE` confirmation gated on default-kernel-only diff; no Detect or verdict checks weakened. | Pass (harness-only) |
