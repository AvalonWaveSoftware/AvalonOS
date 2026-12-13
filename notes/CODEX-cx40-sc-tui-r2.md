# Software Center round 2 notes

## Summary

This round is incomplete. The existing full-update confirmation and RPM transaction preview now initially focus Cancel; accepting the action requires switching focus. The UI title says Software Center. The subprocess utility clears the environment, supplies the required PATH and locale, bounds each output stream, and reports read and reader-thread errors. The date and restart notification children also get a restricted environment. Tests were added for the default confirmation, its rendered focus indicator, subprocess environment and output limit; existing tests were adjusted to select the action before accepting.

The companion `sc-helper` tree is still fail-closed scaffolding: it accepts only an empty request and reports every operation unavailable. It provides no implementation or usable schemas for the requested transactions. It was not changed because it belongs to another job. The current Software Center is still the legacy Updates UI and must not be shipped as the requested v6-c implementation. Its RPM daemon and Flatpak transaction paths do not use the specified pkexec JSON protocol.

## Files changed

- `rust/software-center/src/main.rs`: default preview focus and updated interaction tests.
- `rust/software-center/src/ui/mod.rs`: default full-update focus, title, and focus tests.
- `rust/software-center/src/process.rs`: bounded output, restricted child environment, and tests.
- `rust/software-center/src/restart.rs`, `src/ui/worker.rs`: restricted environments for child processes.
- `notes/CODEX-cx40-sc-tui-r2.md`: this record.

## Open work and questions

Browse, Search, Installed, Categories, Sources, app details, documentation options, source editing, typed TURN OFF, History/undo, Help/More, update-all v6-c review, drift handling, source-specific failures and their UI tests remain unimplemented. Unprivileged dnf5 CLI data access, the pkexec JSON protocol and terminal suspension also remain. Existing Updates behavior and legacy tests have not been verified in this environment. The new tests do not constitute the requested screen-by-screen coverage. The helper team needs to deliver working verbs and request/response schemas before integration can be verified end to end.

Cargo and rustc are unavailable, so no build or tests were run. `git diff --check` was used for whitespace validation.

## CERT self-check

Partial, not a full compliance audit. The shared process utility now bounds each captured output stream and clears the child environment. UI rendering filters terminal controls and bidi controls, as in round 1. Existing backends retain dynamic test executable hooks, legacy privileged paths, and other unchecked or unbounded paths; all external inputs, process behavior, errors and transaction boundaries still need a comprehensive review. No file-writing or secret-handling code was added.
