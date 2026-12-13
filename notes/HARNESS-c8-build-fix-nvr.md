# Harness c8: build fix and NVR

Moved the canonical automatic-update inputs into the Rust source archive and bumped the suite to 0.4.5-1. The main and autotyper specs use the main source archive, which includes `autotyper/` and the remaining `packaging/sc-helper/` policy files. The Rust spec uses the separate archive containing `rust/` and selected test fixtures; all five relocated install inputs and the embedded config files are now under `rust/`. The parser, LSP and SCAP specs use their separately supplied pinned sources; their installed inputs were not moved.

Changed files:

- `packaging/sc-helper/autoupdate/{security.conf,all.conf,50-avalonos.conf}` → `rust/sc-helper/data/autoupdate/{security.conf,all.conf,50-avalonos.conf}`: move unchanged canonical configuration into the Rust archive.
- `packaging/sc-helper/systemd/{avalonos-autoupdate.service,avalonos-autoupdate.timer}` → `rust/sc-helper/data/systemd/{avalonos-autoupdate.service,avalonos-autoupdate.timer}`: move unchanged unit inputs into the Rust archive.
- `rust/sc-helper/src/autorun.rs`: embed the relocated canonical configurations.
- `packaging/rpm/avalonos-rs.spec`: install the relocated inputs and use the 0.4.5 source archive and NVR.
- `packaging/rpm/avalonos.spec`, `packaging/rpm/avalonos-autotyper.spec`, `packaging/rpm/avalonos-nvim-lsp.spec`, `packaging/rpm/avalonos-nvim-parsers.spec`, `packaging/rpm/avalonos-scap-l2.spec`: bump Version to 0.4.5 and Release to 1.
- `rust/Cargo.toml`, `rust/Cargo.lock`: bump workspace version and workspace package lock entries.
- `autotyper/Cargo.toml`: align the standalone crate version with its RPM.
- `scripts/build-rpms.sh`, `scripts/rust-builddeps.sh`: use the 0.4.5 Rust archive name and directory.
- `testing/offline/autoupdate-noreboot-gate.sh`: follow relocated sources and fixtures.
- `testing/offline/scap-cis-test.sh`: update the product version assertion.
- `notes/HARNESS-c8-build-fix-nvr.md`: record changes and checks.

The release notes already have a 0.4.5 header; their reference to upgrades from 0.4.0 is intentional. No kickstart version pin or relevant packaged-directory manifest entry required a change. Historical changelog and release-note versions are retained.

| CERT rule | Where | Self-check |
| --- | --- | --- |
| ERR33-C | Source paths and static verification | Pass for this change: no new runtime error handling. |
| ENV03-C / ENV33-C | Build scripts and gate | Pass for this change: existing command behavior is unchanged; only paths and versions changed. |
| STR02-C | Configs and units | Pass for this change: inputs were moved byte-for-byte; no new external input handling. |
| INT30-C / INT32-C | All changes | Pass: no arithmetic or reads added. |
| FIO45-C / FIO01-C / FIO21-C / FIO06-C | All changes | Pass for this change: no runtime filesystem operations added. |
| POS36-C / POS37-C | All changes | Pass: no privilege handling changed. |
| MSC41-C | All changes | Pass: no secret handling or logging added. |

SP 800-193: no boot or baseline paths were changed. The existing signed-package, integrity gate and baseline behavior remains unchanged; the moved automatic-update configurations and units retain their contents and no-reboot policy.

Verification: strict autoupdate no-reboot gate (including negative fixtures), `testing/offline/scap-cis-test.sh` (162 checks), `scripts/check-packaged-dirs.sh --tree`, shell syntax checks, `git diff --check`, and static checks of all five install inputs, embedded config paths, workspace lock entries and spec NVRs passed. RPM and Cargo builds were not run: the common rules prohibit cargo/podman on this Mac, and a Fedora RPM build environment is not available here. A full offline Fedora RPM build and its `%check` remain necessary to verify the actual build artifacts.
