# c3-runner

Added the systemd-triggered unattended runner, fixed configuration fragments, and daily timer/service. The runner requires root and systemd invocation (or root's explicit `--manual-test`), locks its runtime directory, checks the selected configuration and competing overrides, uses the shared scan gate, runs dnf5 automatic with a two-hour timeout, verifies the boot baseline, checks reboot status, and records history, status and a structured journal line. It never initiates a reboot. The timer is not enabled by these files; packaging and presets are outside this job's permitted files.

| CERT rule | Where | Self-check |
| --- | --- | --- |
| ERR33-C | runner, history/status, commands | Pass: failures stop the operation and produce a nonzero exit; best-effort cleanup and early journal output cannot be guaranteed on I/O failure. |
| ENV03-C / ENV33-C | core::SystemRunner | Pass: fixed allowlisted absolute commands, cleared environment and fixed PATH/locale. |
| STR02-C | configuration parsing, mode selection, journal | Pass: fixed symlink targets and selected content, bounded and validated overrides; journal values are fixed strings. |
| INT30-C | bounded file reads and drop-in count | Pass: 64 KiB limit and checked count. |
| FIO45-C / FIO01-C / FIO21-C | config, lock and status | Deviation: directory traversal to initial trusted system directories uses pathname opens; parent directory trust is inherited from the system. Subsequent drop-in and runtime operations are anchored to open directory descriptors. History uses the existing shared helper. |
| POS36-C | entry point | Pass: root required; service is not a polkit helper and does not accept a caller identity. |
| MSC41-C | commands, records | Pass: no secret material accepted or recorded. |

## SP 800-193

Protect: the shared dnf-config-scan gate is applied before dnf and no repository policy is relaxed. The existing package actions hook remains responsible for baseline refresh. Detect: selected configuration and competing overrides are checked on each run, the refreshed baseline is verified, and a journal record is attempted. Recover: no reboot is issued; package rollback and re-baselining remain the existing recovery path.

## Gaps and verification

- `packages` is recorded as 0 because this runner has no reliable machine-readable count from `dnf5 automatic`; it is a placeholder, not a measured count. A reliable transaction count needs a defined dnf5 output contract or transaction-history query. This is a deviation from the requested package count.
- A run that cannot acquire its lock or open its runtime directory emits a refusal journal line but cannot safely write status/history while another run owns the lock or storage is unavailable. History or status I/O failure returns failure; an already-written record cannot be made transactional with the other sink.
- Tests were added for mode/tampering, scan refusal, update and baseline failure, reboot status, history/status, and lock contention. They could not be run here: Cargo/Rust are unavailable and the job prohibits Cargo on this Mac. Fedora build and tests remain required.
