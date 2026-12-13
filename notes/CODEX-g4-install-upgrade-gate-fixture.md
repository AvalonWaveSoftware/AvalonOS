# g4 install/upgrade gate fixture

- Model first-boot user setup on the fresh path by creating user-ready before baseline initialization and recording its result.
- Install kernel-core and grubby if needed with a per-command OpenH264 repository exclusion; construct the BLS fixture from the installed kernel and require grubby to report the exact expected default.
- CERT self-check: new external commands and writes have their results checked (ERR33-C); the single kernel version is validated against the specified allowlist (STR02-C); new executable paths and fixture paths are absolute (ENV03-C/ENV33-C). The fixture operates inside its dedicated container and uses fixed paths and a validated kernel version (FIO45-C).
- Verification: bash -n and git diff --check passed. ShellCheck and podman were unavailable, so ShellCheck and the container gate were not run. Real boot integrity and login remain subject to VM boot tests.
