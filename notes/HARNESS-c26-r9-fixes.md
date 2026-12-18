# c26 r9 fixes

| Finding | Fix | Test / evidence |
| --- | --- | --- |
| 1: stderr panic | Write through a fallible writer and attempt journal delivery regardless of stderr failure. | `sink_survives_broken_stderr_and_sanitizes` injects a broken writer and checks delivery. |
| 2: systemd integration | Use the Fedora 44 digest fixture when available; retain the rootless systemd image, readiness wait and optional RPM flow; check the target timer is disabled with exit 1. | `bash -n testing/systemd/alias-is-enabled-test.sh`; live Podman test not run on this Mac. |
| 3: incorrect diagnostics | Default rollback to none; validate the entry verb and label auth, request parsing, lock and status failures; classify invalid requests and record tampered reset state. | `diagnostic_validation_and_reset_are_single_lines`, `invalid_status_logs_read_status`; entry labels inspected in the binary. |
| 4: duplicate and masked failures | Mark already reported operation failures, preserve the operation result on a combined failure, and report failed rollback once. | `diagnostic_validation_and_reset_are_single_lines`, `history_and_operation_failures_keep_primary_failure`, `history_failure_after_success_rolls_back_once`. |
| 5: journal blocking/injection | Set the socket nonblocking before sending; replace newline, carriage return and NUL at the sink and terminate the journal message. | `sink_survives_broken_stderr_and_sanitizes`; socket error paths inspected. |
| 6: coverage | Add captured alias/state, malformed output, signal, status, rollback and history diagnostics tests. | `alias_dispatch_logs_and_state`, `rejects_abnormal_systemctl_output` and other tests above. |

## CERT self-check

| Rule | Where | Result |
| --- | --- | --- |
| ERR33-C | stderr and nonblocking journal writes, timer and history paths | Pass: environmental errors are handled or explicitly best-effort; no runtime unwrap added. |
| STR02-C | validated verb mapping, fixed diagnostic fields and sink sanitization | Pass: no untrusted verb is echoed; alias validation remains strict. |
| ENV03-C / ENV33-C | existing runner; integration script | Pass: helper process invocation remains fixed argv and environment; script uses fixed PATH and quoted variables. |
| INT30-C / INT32-C | existing bounded systemctl and status parsing | Pass: no limit weakened. |
| FIO | existing directory and rollback operations; journal socket | Pass: filesystem checks unchanged; journal sends are nonblocking and best-effort. |
| POS36-C / POS37-C | binary authorization and lock | Pass: authorization remains in force. |
| MSC41-C | fixed-format diagnostics | Pass: no secrets or untrusted request values logged. |

SP 800-193: Protect and the existing scan/signature policy are unchanged. Detect retains best-effort journal reporting even if stderr is broken. Recover retains the existing restoration and verification path, with truthful rollback diagnostics. No reboot path was added.

Verification limitations: Rust unit tests were added but not run because the common rules prohibit cargo on this Mac. The systemd integration test requires Podman and an image build, also prohibited here; no network was contacted. `bash -n` and `git diff --check` passed.
