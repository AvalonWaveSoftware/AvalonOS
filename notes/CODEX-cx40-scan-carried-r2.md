# cx40-scan-carried round 2

## Summary

**Incomplete; do not ship the scanner.** The new Rust crate contains preliminary effective-dump parsers, conservative checks, an injectable runner interface, a retry-once stability function, and a few fixture-based tests. Its executable intentionally emits a failure and exits 2: it does not perform a scan. This is not the full P3.3 implementation.

The first-round autotyper changes remain in the tree. This round documents the evdev device permission in the service comment, gates launcher trace output behind `AVALONOS_TEST_HOOKS=1`, handles pane write failures, adds descriptor and trace tests, and puts timeouts around many session-script calls. Failure to clear an old session ID now aborts startup. The long-lived `systemctl --wait`, login-shell re-exec and interactive terminal read remain unbounded to avoid forcibly ending a running session; this does not meet the literal request to bound every external call.

## Files changed this round

- `rust/Cargo.toml`, `rust/dnf-config-scan/{Cargo.toml,src/lib.rs,src/main.rs,tests/fixtures/*}`
- `packaging/dnf-config-scan/README.md`
- `autotyper/data/avalonos-autotyper-inject.service`
- `overlay/usr/bin/avalonos-launcher`, `overlay/usr/share/AvalonOS/rofi-grouped`
- `overlay/usr/bin/avalonos-session`, `overlay/usr/libexec/avalonos/session-guard`
- `testing/offline/launcher-pane-gate.sh`, `testing/offline/request-pane-test.py`
- `notes/CODEX-cx40-scan-carried-r2.md`

## Open work and questions

- Implement the dnf5 runner (30-second timeout, independent bounded streams and checked status), static inventory with descriptor-based traversal, owner/mode and symlink checks, provenance/conflict/override parsing, policy file parser and generator, structured finding output, and complete allow-list. Connect them to the binary, packaging, installer and verifier. Add all P3.3 QA fixtures and tests, including retry, command errors, symlinks, dotfiles, duplicates and missing overrides. The current parser and check functions have not been validated against real Fedora 44 dumps and must not be considered complete or secure. In particular release policy and checks for disabled built-in repos remain unfinished.
- `rust/sc-helper` is existing fail-closed scaffolding with no source-write transaction to integrate or roll back. Implement that transaction before attaching its scan hook; do not replace the fail-closed behavior with a superficial hook.
- The autotyper empty-input and poisoned-device paths still need executable tests, including a release failure. The static modifier gate is textual, not a proof of data flow. Existing first-round notes describe those changes.
- Verify session semantics and call boundaries on Fedora; decide how to bound the long-lived session without unexpectedly ending it. Add dedicated interval, stale-ID, failure and timeout tests. Launcher integration tests also need a Linux environment.
- Cargo and rustc are unavailable here; Rust compilation, workspace lockfile regeneration and cargo tests remain outstanding. The existing lockfile is not updated.

## Verification and CERT self-check

`request-pane-test.py` passed three tests (regular, symlink, FIFO and simulated unowned files; trace gate). `autotyper-static-test.sh`, shell syntax checks, and `git diff --check` passed. `launcher-pane-gate.sh` reported 7 passes and 5 failures and `session-test.sh` failed its scenarios on this macOS host where GNU `timeout` is absent; these are not successful integration tests. Python syntax was exercised by importing the launcher script in the unit test.

The pane open uses O_NOFOLLOW and O_NONBLOCK and checks the descriptor before truncation (FIO45-C); tests do not prove protection against every concurrent writer. Scanner finding examples suppress untrusted values to avoid credential leakage (MSC41-C), but scanner input bounds, file identity, process execution, full validation and error handling are not implemented end to end. No complete CERT compliance claim is made.
