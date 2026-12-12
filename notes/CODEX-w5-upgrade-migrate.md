# w5-upgrade-migrate

Added a one-time pre-login upgrade migration, ordered before hardening verification.
The RPM schedules it only for a ready user with neither marker nor baseline;
the service scans repository configuration before initializing a baseline and
writing the marker. Added the preset, recovery documentation and offline gate.

CERT self-check: the scriptlet checks the state directory is a directory and
not a symlink and refuses a symlink stamp (POS35-C/FIO15-C); umask restricts
new stamp permissions (FIO01-C). Commands use absolute paths in the unit;
scriptlet creation failures are reported while the transaction continues
(ERR33-C/ENV03-C). No secrets are logged (MSC41-C).

Gaps: the shell's symlink checks and redirection are not atomic against a
concurrent privileged directory writer. End-to-end boot and recovery require a
system with the w2, w3 and w4 changes and systemd; they were not exercised here.
