# cx40-integrity round 2 notes

## Summary

Partial implementation; the requested integrity service is **not complete or deployable**. Added a Rust library for bounded v1 baseline record parsing and serialization, deterministic file-difference enumeration, streamed SHA-256 hashing of regular files with a no-follow final component, and atomic 0600 state-file replacement. Added offline static checks for the previously staged actions, akmods hooks, PAM stack and first-boot ordering. The existing staged gates remain uninstalled; installing them without working executables would block login.

## Files changed in this round

- `rust/Cargo.toml`: add `boot-integrity` workspace member.
- `rust/boot-integrity/Cargo.toml` and `src/lib.rs`: record, hashing and atomic-write primitives with unit tests.
- `testing/offline/integrity-packaging-test.py`: checks staged hook lines, first-boot ordering and PAM stack layout.
- `notes/CODEX-cx40-integrity-r2.md`: this report.

The earlier round's staged `packaging/integrity/` files and `notes/CODEX-cx40-integrity.md` are retained.

## Validation and open work

- `python3 testing/offline/integrity-packaging-test.py`: four tests pass. These are static packaging checks; they do not establish that a dnf post-transaction callback runs after kernel `%posttrans`.
- Cargo and rustc are unavailable in this environment. The Rust code and its unit tests have not been built or run. Fedora 44, PAM, systemd and VM tests have not been run.
- The three required executables, inventory derivation and selected-entry validation, root/wheel PAM authentication, recovery flow, state machine, locking, alarms and unreconciled notice are not implemented. RPM integration, first-login notification, akmods-run coverage, full offline scenarios, and the tested offline rebaseline route remain outstanding. In particular, a pre/post interval lock cannot be implemented by having the short-lived `pre` process take a normal flock and exit: a surviving lock holder and reliable invocation binding, including nested dnf/akmods behavior and crash recovery, are still needed.
- `hash_file` only rejects a symlink at the leaf; callers must establish trusted parent directories without symlink traversal. `atomic_write` assumes a trusted private state directory and an externally held lock. These primitives are not sufficient to safely enable the verifier.
- The recorded default change is not itself reported by `changed_paths`; callers must compare `Record::default` separately. Complete inventory discovery and validation must ensure all kernel, initramfs, BLS and required bootloader files are present and handle GRUB selection.
- The existing README describes the install-ISO rescue/chroot route as unverified; neither an offline rebaseline implementation nor an end-to-end test exists yet. The threat-model note there correctly avoids promising detection before an attacker-selected boot entry executes.

## CERT and SP 800-193 self-check

Record input and file counts are bounded, sizes use checked accumulation, path and record fields are validated, and runtime library paths propagate errors. The library uses exclusive 0600 temporary files, file and directory sync and atomic rename, and never invokes a shell or handles passwords. Its directory-trust precondition and untested build remain important limitations; it is not yet a complete implementation of the required file safety controls. Protect, Detect and Recover are not delivered by these primitives alone. The design's same-disk baseline and rpmdb, absent Secure Boot/measured boot, unsigned local akmods, uncovered firmware and first-boot trust window remain gaps. No claim is made that login gating, password protection, recovery, or the hook protocol works.
