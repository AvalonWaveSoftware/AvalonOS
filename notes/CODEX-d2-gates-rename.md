# d2 gates rename

- The smoke and UI parity gates now launch `avalonos-software-center`. The
  parity driver retains the Python fixture and translates its product title
  only for the Rust screen; all existing behavioral checkpoints remain. The
  smoke test selects Continue with Tab before Enter because the Rust preview
  defaults to Cancel, and checks the process exit status. The parity negative
  control still requires a correct baseline before testing a deliberately
  impossible expectation; a driver test also rejects a bad Rust screen.
- Inspected the configured `src/main.rs`, `src/ui/mod.rs`, worker and fake
  backends, and `uc-parity`. The configured binary still uses the original
  System/Flatpak demo and `--demo`; the newer tab/helper modules are not wired
  into that entry point. `uc-parity` already imports `software_center` and
  its protocol and executable name are unchanged. No sub-check was skipped.
- The teardown **test was wrong**: its timeout shim logs `timeout 10 systemctl
  ...` and then the systemctl shim logs `systemctl ...`; the unanchored grep
  counted both records for one shutdown invocation. Count the exact systemctl
  line instead. The session's normal path issues one call, the signal path
  exits from its teardown function, and the guard is an independent recovery
  path. No product or guard behavior was weakened. The EXIT trap now prints
  the calls file on any failing test exit.

## Verification and gaps

- `session-teardown-test.sh`: passed, including guard scenarios and archived
  negative controls, on this host.
- Driver unittest: 8 passed, including PTY transport and negative controls.
  Python compilation, shell syntax checks, and `git diff --check` passed.
- Full UI smoke, real-binary parity and its negative control, and backend
  parity could not be run: neither release executable nor Cargo is available
  here. The Python update-center suite could not run because pytest is absent.
  Run these gates on the Fedora build host with `AVALONOS_RS_BIN_DIR` pointing
  to the release binaries and the Python test dependencies installed.

## CERT self-check

- ERR33-C: process launch, exit, timeout and assertions remain checked; the
  teardown failure path now emits its recorded calls.
- ENV33-C: no product command execution or environment handling was changed.
- FIO45-C: no product filesystem writes or temporary-file mechanisms changed;
  the test retains its private `mktemp -d` directory and cleanup.
- MSC41-C: no credentials or secrets added to arguments, environment or logs;
  the diagnostic prints only the test harness's recorded command calls.
