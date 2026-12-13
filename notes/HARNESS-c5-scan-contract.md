# c5 scan contract

- Added `core::scan_gate` for update paths: exit 0 is pass, exit 1 is warn, and other exit statuses or signals produce `ScanError`. Runner failures propagate and prevent the update.
- Update-all uses the gate before resolving or applying updates and records the verdict in its outcome, including `"scan":"warn"` for a warning. The outcome is returned and included in history.
- `write_then_scan` remains strict for source edits and rolls back on any nonzero scan result. The scan's package gpgcheck FAIL rules are unchanged.
- Added unit coverage for exit codes 0, 1, 2, 127, signal 9, and update-all's warning and refusal behavior.

| CERT rule | Where | Self-check |
| --- | --- | --- |
| ERR33-C | `scan_gate`, `updateall::apply` | Pass: runner errors and fatal statuses stop the operation; no runtime unwraps added. |
| INT30-C | `scan_gate`, outcome | Pass: no arithmetic or unbounded reads added on runtime paths. |
| STR02-C | scan verdict and outcome | Pass: only fixed verdict strings are serialized; scan output is not logged. |

Validation: `git diff --check` passed. Unit tests were not run because the common rules prohibit cargo on this Mac; run the sc-helper tests in the appropriate Rust 1.100 environment. No boot or baseline paths were changed.
