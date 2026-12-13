# cx40-integrity work notes

## Summary

Partial implementation only. Staged systemd units, drop-ins, the two-line dnf actions file, and a proposed PAM stack under `packaging/integrity`. They are deliberately not wired into the RPM or enabled: the requested executables are absent and enabling the gate now would block logins. No baseline, verifier, recovery, first-login notice, akmods-run coverage, or workspace crate has been implemented. The task is not complete.

## Files

- `packaging/integrity/systemd/`: verifier, recovery and baseline-init units; login and firstboot gate drop-ins; three akmods hook drop-ins.
- `packaging/integrity/actions.d/avalonos-boot-baseline.actions`: unfiltered pre/post transaction actions.
- `packaging/integrity/avalonos-rebaseline.pam`: proposed full faillock/unix stack; root/wheel enforcement still needs code.
- `packaging/integrity/README.md`: staging warning, offline route, boot-selection limitation and manual-writer guidance.
- `notes/CODEX-cx40-integrity.md`: these notes.

## Open work and questions

- Implement and test all three Rust binaries, including the full record, all installed boot files, selected-entry handling, fixed-order verifier, PAM authentication and safe direct diff output. Add the crate to the workspace and wire the RPM subpackage, dependencies, installation, permissions, presets and first-login notice.
- Resolve and test lock ownership across pre/post: independent action processes and systemd ExecStartPre/ExecStartPost do not automatically share a lock file descriptor. A design that truly holds the lock throughout the writer and binds it to the correct invocation is needed, including nested dnf/akmods behavior and crash recovery. A prestate alone is not an interval lock.
- Cover manual akmods-run and durable unreconciled state; test offline rebaseline and transaction ordering against kernel %posttrans. The proposed offline route is not verified here.
- Validate PAM failure counts, persistent lockout, root/wheel authorization and correct-password behavior on Fedora 44. Verify service dependencies and first-boot behavior using systemd-analyze and VM boot tests, including potential interaction with existing firstboot ExecStartPost actions.
- The referenced effective dnf-config scanner and hardening marker format must be integrated with their owning work before enabling the verifier.

## CERT / SP 800-193 self-check

The staged files do not implement the security controls; no claim of Protect, Detect or Recover completeness is made. The intended design retains same-disk baseline and rpmdb exposure, no Secure Boot or measured boot, unsigned local akmods, no firmware/SPI coverage, and the first-boot trust window. Rust input validation, bounded reads, checked arithmetic, safe child execution, atomic no-follow state writes and error handling remain to be implemented and reviewed. The staged PAM policy and unit ordering are untested. Cargo is unavailable on this machine; no Rust build or unit tests were run. No VM, Fedora PAM, dnf transaction, or systemd verification was run.
