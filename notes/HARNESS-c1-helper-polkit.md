# c1-helper-polkit

Implemented the privileged automatic update state, set, and reset protocol, polkit action, and systemctl runner allowlist. Mode selection uses a descriptor for the checked configuration directory and an exclusive symlink creation followed by rename and directory sync. Timer changes and verification are followed by restoration of the previous link and timer state on failure. Each attempted change that reaches the transaction records the caller, old and requested modes, and result in Software Center history. The helper does not initiate a reboot.

| CERT rule | Where | Self-check |
| --- | --- | --- |
| ERR33-C | autoupdate.rs, sc-autoupdate.rs | Pass: operation results and command statuses are checked; rollback failure is reported. Test-only assertions use unwrap. |
| ENV03-C / ENV33-C | core::SystemRunner, autoupdate.rs | Pass: fixed systemctl path and argument allowlists, cleared environment, no shell. |
| STR02-C | dispatch, mode, enabled | Pass: strict request schemas and mode, symlink target, and timer-output allowlists; untrusted values are not logged. Status JSON is returned as parsed data. |
| FIO45-C / FIO01-C | directory, mode, replace, last | Deviation: the final configuration directory is opened O_NOFOLLOW and checked by descriptor; ancestor directories are resolved by the OS rather than individually opened and validated. The selected entry is manipulated relative to that descriptor; temporary symlink creation is exclusive, rename and directory sync are checked. |
| POS36-C / POS37-C | sc-autoupdate.rs, core::privileged_entry | Pass: explicit effective-root check and existing PKEXEC_UID/wheel checks; no setuid mechanism. |
| MSC41-C | dispatch and history | Pass: no credentials or secrets handled or logged. |

Verification: policy XML parsed with xmllint and `git diff --check` passed. Unit tests were added for transitions, reset, invalid input, tampering, systemctl failure rollback, history and unsafe directory permissions. Cargo and Rust compilation/tests were not run: the brief prohibits Cargo on the Mac and no Rust compiler is installed. The nix 0.31 readlinkat/symlinkat interfaces and Linux systemctl behavior therefore require validation in the intended Linux build/test environment. Timer rollback can itself fail, which is reported; no software can guarantee restoration after a persistent systemctl or filesystem failure. A failed history write cannot itself be recorded. This job does not touch boot or baseline paths.
