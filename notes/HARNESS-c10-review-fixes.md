# c10 review fixes

Changes are uncommitted. Rust and RPM builds were not run: this Mac harness explicitly prohibits cargo and podman. The Python tests, shell syntax check, source-input inspection, and no-reboot static gate passed. The Rust tests below were added or updated but require a Linux Rust 1.100 build environment to execute.

| Finding | Fix | Test / evidence |
| --- | --- | --- |
| 1 | Allow only explicitly validated commands and emitter keys; reject other sections and keys. Require the distribution drop-in to match shipped bytes and reject other distribution entries. | `strict_overrides_and_distribution`, `resolves_and_rejects_tampering` (Rust; not run). |
| 2 | Place status in `/run/avalonos-autoupdate/status.json`; add tmpfiles entry, update reader, notifier, path unit, documentation and gate. Settings receives the status through the helper. Shared lock stays in `/run/avalonos`. | `readable_status_and_private_shared_lock_coexist`, `success_records_reboot_and_history`, `refuses_writable_directory_and_reads_status` (Rust; not run); static gate passed. |
| 3 | Add the two test inputs to the Rust source tar staging list. Spec install inputs are generated binaries or files under the staged Rust tree. | `test_rpm_source_staging` passed; full RPM build not run. |
| 4 | Accept non-boolean unsigned 64-bit epoch integers in notifier. | `test_epoch_validation` passed including bounds and boolean rejection. |
| 5 | Hold `core::HelperLock` through checks, update, history and status. | `readable_status_and_private_shared_lock_coexist` and existing `core` lock contention test (Rust; not run). |
| 6 | Dedicated reset removes a tampered link or regular file, disables and verifies timers, records reset including tampered prior state, and still rejects unsafe directories. | `rejects_invalid_and_tampering`, `refuses_writable_directory_and_reads_status`, `toggles_reset_and_history` (Rust; not run). |
| 7 | Create status temp privately, write and sync then fchmod and sync before rename; chmod newly created status directory through its descriptor; service sets `UMask=0022`. | `readable_status_and_private_shared_lock_coexist`, `success_records_reboot_and_history` (Rust; not run). An actual restrictive-umask service run remains unverified. |
| 10 (part) | Recognize masked and missing stock timer states. UI mismatch reporting remains deferred. | `stock_timer_masked_or_missing_is_disabled` (Rust; not run). |
| 11 | Use exact known repository IDs for reporting, hashing unrecognized prefixes. | `sha256_and_repo_id_reporting` (Rust; not run). |
| 12 (part) | Open status nonblocking to avoid FIFO hangs. Other path/schema hardening remains deferred. | Code inspection; Rust tests not run. |
| 16 | Reset now logs its own verb. | `rejects_invalid_and_tampering`, `toggles_reset_and_history` (Rust; not run). |

Deferred medium findings: #8 static gate test-module parsing and forbidden-command matching; #9 signing home validation (outside named files); #10 UI timer mismatch warning; #12 component-wise ancestor and gid validation, descriptor-relative operations, and strict status schema; #13 migration test and scriptlet (outside named files). The no-reboot gate passes but retains the #8 blind spots. Low/informational #14, #15, #17 and #18 remain as reviewed, except #16 above. The package count remains omitted because no trustworthy count is available.

| CERT self-check | Where | Result |
| --- | --- | --- |
| ERR33-C | runner, reset, status writes | Checked results and fail-closed errors; Rust execution unverified. |
| ENV03-C / ENV33-C | shared runner, build script | Existing fixed command environment retained; shell syntax passed. |
| STR02-C | override parser, notifier, report IDs | Strict allowlists and bounded integer time; #12 status schema remains deferred. |
| INT30-C / INT32-C | config/status bounds and parser | Existing bounded reads retained; numeric overrides bounded. |
| FIO45-C / FIO01-C / FIO21-C / FIO06-C | status and config | Exclusive temporary status creation, descriptor chmod, sync and rename; #12 ancestor and descriptor-relative gaps remain. |
| POS36-C / POS37-C | existing entry checks and shared lock | Existing privilege checks retained; no setuid added. |
| MSC41-C | IDs and logs | Unknown report IDs hashed; no secret material added. |

SP 800-193: Protect retains the shared DNF scan and signed-package policy while refusing unsafe automatic overrides. Detect verifies the shipped distribution drop-in and records runs; the gate has the deferred #8 limitations. Recover permits reset of a tampered selection without trusting its target, while retaining directory safety checks. No boot baseline code changed; baseline verification remains in the update path. No automatic reboot path was added.
