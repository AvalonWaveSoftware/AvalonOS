# c22-rpmlint

Added 0.4.5-1 changelog entries to the six RPM specs using each spec's existing packager style. In avalonos-rs, retained the existing systemd post macro, added tmpfiles creation, and declared the runtime directory as a ghost directory with the tmpfiles entry's 0755 root:root attributes. The systemd-rpm-macros build requirement was already present. No rpmlint filters were added.

| CERT rule | Where | Self-check |
| --- | --- | --- |
| ERR33-C | avalonos-rs %post | Pass: uses the requested systemd tmpfiles macro; no additional error suppression. |
| ENV03-C / ENV33-C, STR02-C, INT30-C / INT32-C, FIO45-C / FIO01-C / FIO21-C / FIO06-C, POS36-C / POS37-C, MSC41-C | Changelog and RPM metadata | N/A: no new application logic or handling of external input, secrets, or privileges. |

SP 800-193: no boot or baseline paths changed.

Verification:
- `bash testing/offline/packaged-dirs-test.sh`: 7 passed, 0 failed.
- `bash testing/offline/rpmlint-all-test.sh`: skipped because the built RPM directory is absent. RPM, rpmspec, and rpmlint are unavailable in this environment, so 0 errors / 0 warnings cannot be verified here; rerun against rebuilt RPMs in the Fedora build environment.
- `bash testing/offline/scap-l2-nvr-test.sh`: failed because the existing SCAP lock says 0.1.0-3 while the spec already says 0.4.5-1 at HEAD. Neither NVR nor the lock was changed by this job; changing the lock is outside the brief.
- `git diff --check`: passed.
