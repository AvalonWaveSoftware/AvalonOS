# z2-e2e-polkit-ready2

- Capture the D-Bus reply before testing polkit ownership, and reject a failed `dbus-send` even if it produced matching output.
- Capture other potentially long outputs before matching: pkaction, postqueue, postconf -n, and recursive leak scans. The runner at `testing/e2e/email-alerts/e2e-run.sh` contains no affected grep pipeline. Short, single-value producers and echo pipelines were left alone.
- CERT self-check: ERR33-C: captured D-Bus, pkaction, postqueue and postconf commands are checked before their output is used; recursive grep distinguishes no matches from errors. The filename scan retains the existing behavior for unmatched glob paths. ENV33-C: no new command interpreter or dynamic command execution was introduced; the harness's existing Bash and commands remain in use.
- Verification: `bash -n` for both scripts and `git diff --check` passed. Extracted functions passed mocked long-output, false-owner and failing-producer checks under `set -o pipefail`.
- Gap: the full end-to-end test was not run here; it requires the Fedora 44 container, built RPMs and system services described by the runner.
