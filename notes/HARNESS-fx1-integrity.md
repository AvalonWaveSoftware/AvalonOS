# fx1-integrity

## Changes

- Share the full hardening marker check between verification and recovery, including the opened file's owner, mode, type and bounded contents. Recovery checks migration stamps before use, clears invalid stamps, removes a valid stamp when the marker is already valid, and runs the scan before writing a repaired marker or accepting a baseline. An authenticated marker-only recovery handles the upgrade case where a planted marker prevented creation of a migration stamp.
- The standalone marker writer checks effective UID, validates its state directories, takes the baseline lock, and uses directory-relative creation and rename. Ancestor mode checks were added to the existing baseline directory validation. Directory syncs called out in the brief use no-follow directory opens.
- Added targeted unit cases and an offline post-transaction fixture for the 0644 marker case. The offline test passes; `git diff --check` passes. Rust tests were not run: the common rules prohibit cargo on this Mac.

## CERT self-check

| Rule | Where | Result |
| --- | --- | --- |
| FIO45-C | marker writer, baseline and recovery | Deviation: marker writer retains directory descriptors and writes relative to them, but baseline and recovery still reopen validated directories by pathname. These paths remain exposed to ancestor replacement races and require a complete descriptor-relative conversion. |
| FIO01-C | private directory validation, marker check | Partial: owner and writable-ancestor checks are present, but the existing baseline pathname traversal is not race-free. |
| FIO21-C | marker writer, recovery | Partial: marker writer uses exclusive creation, sync and rename relative to a directory descriptor; existing baseline and recovery writes still use pathname operations. |
| ERR33-C | changed runtime paths | Partial: primary errors propagate; cleanup of a failed temporary write is best-effort, and Rust compilation and tests have not been run. |
| INT30-C | marker parsing and existing record limits | Pass by inspection: marker reads are bounded; no new unchecked size arithmetic on runtime paths. |
| POS36-C | marker writer and recovery | Partial: marker writer rejects non-root effective UID and recovery retains its root and administrator checks; runtime validation remains untested here. |

## SP 800-193

Protect: no package policy or boot component change was made. Detect: the existing scan gate precedes marker repair and baseline acceptance. Recover: recovery requires administrator authentication online and retains the existing rebaseline flow; unsafe migration stamps are cleared and reported for retry. These properties require Linux integration validation, including the full upgrade-to-greeter scenario.

## Gaps

- P-L59 is incomplete: convert baseline and recovery state and lock operations to use the retained validated directory descriptors, including reads, logs and unlinks, and eliminate the existing pathname-based validation/use sequence. The shared marker check and recovery stamp handling also need descriptor-relative parent traversal.
- Run Rust compilation and unit tests on a permitted Linux builder. The new wrong-UID test simulates a mismatch but cannot prove the resulting on-disk owner is root without a privileged integration test. The scan failure unit case checks that no baseline exists in its fixture; it does not exercise the interactive acceptance path.
- Run the full 0.3.2 upgrade with a planted 0644 marker, authenticate recovery and verify the greeter starts. The offline shell fixture only establishes that post-transaction scheduling skips this marker; it does not execute recovery.
