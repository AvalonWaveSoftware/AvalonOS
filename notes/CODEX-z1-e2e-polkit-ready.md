# z1-e2e-polkit-ready

- Poll the D-Bus daemon's `NameHasOwner` for the polkit name for up to 20 seconds before invoking `pkaction`. Other `wait_until` callers retain their 15-second limit.
- Capture polkitd output in the private work directory and print it if ownership or the subsequent action check fails. Install `dbus-tools` in the Fedora runner for `dbus-send`.
- Verification: `bash -n` on both scripts and `git diff --check` passed. A mocked startup exercise passed delayed ownership, timeout (21 probes including the final probe, no `pkaction`), and failed `pkaction`; both failure cases printed the daemon diagnostic.
- CERT self-check: ERR33-C: failed ownership and action checks stop the harness and report diagnostics. ENV33-C: the new probe uses fixed command arguments without evaluating external text as shell code. FIO45-C: the log is created under the `mktemp`-created private directory with the existing restrictive umask. Existing unrelated harness behavior was left unchanged.
- Gap: the full Fedora 44 container E2E was not run; no container runtime is available in this environment. Package installation and real D-Bus/polkit interaction therefore remain to be verified there.
