# c25 alias fix

`rust/sc-helper/src/autoupdate.rs` resolves the compatibility timer's `alias` response with a bounded, exact `systemctl show` target check. Only `dnf5-automatic.timer` is accepted; the stock timer loop checks that target directly and never disables the alias. Unknown states and targets fail closed. Set rollback and history behavior remain in place. The safe Unix datagram journal protocol and stderr record fixed step/reason labels and validated mode names; the injectable sink exercises failure logging. `sc-autoupdate.rs` also reports failures before dispatch. The automatic-updates design note and existing 0.4.5 spec changelog describe the fix.

Tests added cover the valid alias, other and malformed targets, show failure and timeout, alias on the AvalonOS timer or direct target, direct target disabling, and failure step/rollback logging. `testing/systemd/alias-is-enabled-test.sh` is a Linux Podman reproduction that checks the exact real-systemd bytes against the parser fixtures. Shell syntax (`bash -n`) and `git diff --check` passed. Cargo and Podman are unavailable on this Mac, so Rust tests and the Fedora 44 container test remain for the Architect to run; no network was contacted. Run `cargo test` from `rust/` and `sudo bash testing/systemd/alias-is-enabled-test.sh` on Linux. RPM lint was not available/run.

| CERT-style check | Where | Result |
| --- | --- | --- |
| ERR00/ERR33 | parser, operations, rollback and history | Pass: failures propagate or are logged; no runtime unwrap on external data. Journal socket delivery is best effort when journald is unavailable, with stderr also attempted. |
| STR02/STR31 and IDS | `enabled` | Pass: exact status/token, bounded target, ASCII allowlist, newline and target checks; no lossy UTF-8 conversion. |
| ENV03/ENV33 | existing Runner and `enabled` | Pass: fixed absolute program, argv, cleared environment and timeout; no shell in helper. |
| INT30/INT32 | target validation | Pass: lengths checked before slicing; Runner bounds output. |
| FIO47/FIO30 | `SystemLog` | Pass: safe native journal socket, no FFI or dynamic format string; workspace unsafe prohibition preserved. |
| MSC41 | diagnostics | Pass: static reasons/steps and validated mode names only; no secrets. |
| FIO/POS | existing directory and privilege paths | Unchanged; no new privileged filesystem operations or authorization changes. |

SP 800-193: protect retains existing polkit authorization and package/scan policy; detect rejects unrecognized timer state and target; recover retains set rollback and reports its outcome. No reboot path was added. Reset retains its existing recovery semantics (it does not restore the prior configuration on failure).
