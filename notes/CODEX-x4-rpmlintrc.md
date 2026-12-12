# x4-rpmlintrc notes

Added one package-specific rpmlint filter for the two intentionally replaced integrity configuration files. The accompanying comment explains why package updates restore the hardened hook and PAM stack and how local changes are detected.

CERT self-check: This change adds only a bounded, exact-path warning filter; it introduces no runtime code, external input handling, commands, filesystem writes, arithmetic, or secret handling. The filter was checked against both intended warnings and similar unintended paths and packages.

Validation: Python loaded the configuration and verified positive and negative regex matches. `testing/offline/rpmlint-all-test.sh` skipped because the default built RPM directory is absent. Full rpmlint verification remains to be run with built RPMs and specs available.
