# h1c fixes

RPM joins accept multiple installed EVRs and display the newest using RPM-style epoch/version/release comparison. Duplicate available name/arch keys are rejected as incomplete data. Empty/inconsistent lists and all but the exact documented Fedora 44 absent-cache diagnostic fail closed. Refresh failures close the session, and malformed advisory data is reported unavailable.

Successful RPM transactions still check and notify restart status after reload failure. Flatpak list/update errors, panics and worker disconnection invalidate rows and selections and display an unknown state. The confirmation footer reflects RPM availability. Added tests for the revised paths and notification behavior.

Verification on this Mac: update-center wiring (19 passed), notification action, no-unsafe and autoupdate no-reboot gates passed. `update-center-test.sh` failed: Python pytest is unavailable and unrelated existing rofi, monitor-menu and nvim parser checks fail. Rust UI smoke and parity scripts cannot run because the Rust binaries are absent; cargo/rustc are unavailable. Rust unit and private-D-Bus integration tests require a Linux Rust environment with their dependencies and were not executed here. desktop-file-validate was unavailable.
