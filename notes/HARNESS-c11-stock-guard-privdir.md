# c11 stock guard and private directory

- Installed RPM-owned 0644 service drop-ins for both stock dnf automatic service names. Each clears ExecStart and runs the AvalonOS runner with `--stock-unit`; the spec owns the directories and files without `%config`. The existing preset continues to disable both stock timers. Timer drop-ins are unnecessary because both services are routed through the same guarded runner even if a timer is enabled.
- Added strict runner arguments and stock-unit refusal logging, history and status when no valid mode is available; a selected mode uses the existing configuration checks, scan, update, baseline verification and pending-restart detection. Set and reset disable and verify both stock timers; state reports whether either is enabled.
- Refuse insecure final state directories, retaining only the exact 0755 to 0700 upgrade repair for the expected owner and group (root:root in production). The existing private-directory test established this repair; `testing/offline/install-upgrade-gate.sh` also models the old 0755 state. Added writable-directory refusal tests.
- The offline no-reboot gate checks both drop-ins and has independent missing, missing reset, and wrong command fixtures for each.

| CERT rule | Where | Result |
| --- | --- | --- |
| ERR33-C | runner, timer operations, private directory | Pass: failures refuse or return errors; existing early failure paths cannot guarantee history/status when storage is unavailable. |
| STR02-C | runner argument parser, static drop-in gate | Pass: fixed argument and command allowlists. |
| ENV33-C | existing shared runner and fixed systemctl arguments | Pass: no shell invocation added to privileged Rust paths. |
| FIO45-C / FIO01-C | private directory and existing runner state paths | Pass: final directory is opened without following links and checked through its descriptor; writable modes are refused. |
| POS36-C | existing privileged entry and sc-autoupdate authorization | Pass: existing root and caller checks retained. |

SP 800-193: Protect retains the existing signed-package policy and shared scan gate; stock units cannot bypass the guarded service through their vendor ExecStart. Detect retains configuration checks, baseline verification and journal reporting. Recover retains existing history undo and re-baseline procedures. No automatic reboot path was added.

Validation: `bash testing/offline/autoupdate-noreboot-gate.sh` passed all fixtures and the repository scan; `git diff --check` passed. Rust tests and RPM/systemd and 0.3.2 upgrade integration were not run: Cargo and Podman are prohibited on this Mac. Validate these on Linux, including stock unit invocation and timer behavior. If history or runtime status storage is unavailable, the existing fail-closed runner cannot guarantee those records and exits nonzero.
