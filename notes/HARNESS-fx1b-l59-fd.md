# fx1b-l59-fd

Converted baseline, recovery, marker and verification state operations to retain validated directory descriptors and use descriptor-relative opens, metadata checks, renames and unlinks. State directory syncs use the retained descriptor. Shared helpers provide no-follow, close-on-exec state opens and symlink-aware entry checks. Updated directory and marker tests and added tests for symlink entries and replacement of a validated directory with a symlink before a write.

| CERT rule | Where | Self-check |
| --- | --- | --- |
| FIO45-C | private_dir, baseline, recovery, marker, verify | Pass by inspection: state operations retain validated directory handles and address entries relative to them. Boot inventory and other non-state inputs retain their existing handling. |
| FIO01-C | private_dir, marker and migration stamp checks | Pass by inspection: ancestors and directory owner/mode are checked on opened descriptors; marker and stamp metadata are checked on opened files. |
| FIO21-C | atomic_write_at, log and removal paths | Pass by inspection: exclusive same-directory temporary creation, file sync, rename and directory sync use the retained descriptor. |
| ERR33-C | changed state operations | Deviation: failed temporary-write cleanup remains best-effort, as before; primary errors propagate. Compilation and runtime tests are pending. |
| INT30-C | bounded state reads and writes | Pass by inspection: existing bounds retained; no new unbounded state reads. |

## SP 800-193

Protect: package and boot-component policy is unchanged. Detect: verification and baseline checks retain their existing fail-closed outcomes. Recover: authenticated rebaseline and the scan gate remain in place, with state changes anchored to the validated directory. Linux integration validation is still needed.

## Gaps

- Cargo and Rust tests were not run because the common rules prohibit cargo on this Mac. Run compilation and unit tests on a permitted Linux builder, including the new directory-swap case.
- The earlier privileged ownership and full upgrade-to-greeter integration scenarios remain unverified.
