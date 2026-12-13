# c4-packaging handoff

The committed partial work packages the two expected Rust binaries, units, plain RPM-verified configuration files, preset and ghost selection path, adds the automatic plugin dependency, notifier, manifest entries, kickstart changes and registered no-reboot gate. The finishing pass removed the production `TEST_STATE` owner bypass from the integrity migration scriptlet, made the gate's fixture substitutions work with BSD and GNU sed, and added explicit golden-manifest checks for the path unit and its wants link.

## CERT self-check

| Rule | Where | Result |
| --- | --- | --- |
| ENV03-C / ENV33-C | gate and manifest test | Partial: fixed shell environment; test seed still invokes commands through PATH and needs rewrite. |
| STR02-C | notifier, gate | Partial: notifier validates status fields, but its schema accepts missing fields and duplicate JSON keys; needs tightening against the eventual runner's actual schema. |
| ERR33-C | gate, scriptlet | Partial: gate fixtures pass; end-to-end gate skips because sibling feature files are missing. |
| FIO45-C / FIO01-C | integrity %posttrans | Partial: root ownership and directory mode checked, exclusive noclobber stamp, symlink and FIFO checks; pathname checks are not descriptor-based and cannot eliminate directory replacement races. |
| MSC41-C | test seed | Deviation: existing seed code is broken and has not been rewritten; it must never place a credential in argv or logs. |

## SP 800-193

The migration stamp schedules the existing verification and baseline initialization; it does not itself establish trust. No verification policy was relaxed. The missing runner prevents verifying config detection, signed update execution, post-update baseline verification, journaling, and recovery behavior. Existing recovery remains dnf history undo followed by the boot-baseline workflow.

## Gaps and validation

* QA-L2 cannot be implemented using the specified real CLI: `rust/make-user/src/main.rs` has no CLI or noninteractive stdin contract, requires a real TTY, and performs root and GRUB password setup. The existing seed carries only a crypt hash, which cannot supply the plaintext fields or GRUB password. `testing/testseed/testseed-user` still incorrectly imports the binary as Python. A separately authorized first-boot interface and seed protocol are needed; do not bypass the existing boot/security checks. The release bcond remains off.
* The sibling autoupdate configurations, units, Rust binaries and modules are absent. Therefore the spec install and actual no-reboot behavior cannot be built or validated here; the gate returns 77 after passing its valid fixture and 18 bad fixtures. Release gate treats skips as fatal.
* The manifest matches all tracked overlay paths, including both new entries. The working-tree golden test fails on this case-insensitive Mac checkout: distinct tracked `usr/share/avalonos` and `usr/share/AvalonOS` paths collapse. Re-run on a case-sensitive Linux filesystem. The existing `packaging/overlay.manifest` is the golden fixture.
* `scripts/check-packaged-dirs.sh --tree .` passed; shell syntax and notifier compilation passed; `git diff --check` passed. The integrity migration test expects its non-root `TEST_STATE` override and fails after that unsafe production bypass was removed; run an adapted test with a root-owned fixture on Linux. RPM, cargo and systemd integration were not run on this Mac.
* P-I111 is present on the kickstart upgrade. The spec lists all requested new files, `dnf5-plugin-automatic`, the non-restarting systemd macros and unconfigured RPM-owned confs; their missing source files prevent RPM verification.
