# Released RPM banner gate

The gate checks the old CIS RPM's file list before extracting its legacy banner. RPMs that contain it retain the existing banner cleanup and upgrade checks. For the released RPM without it, the gate reports the skip and records an install and upgrade check that verifies Fedora defaults and the packaged helper.

CERT self-check: listing and extraction failures are checked and fail closed (ERR33-C); the member match is exact and paths are quoted (STR02-C); temporary files remain in the gate's private directory and are cleaned by its existing trap (FIO21-C). The existing execution environment is unchanged (ENV03-C).

Validation: Bash syntax checked. The full gate requires a disposable Fedora 44 container and both RPM repositories; those were not available in this environment.
