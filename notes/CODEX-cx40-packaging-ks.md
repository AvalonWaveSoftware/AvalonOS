# cx40 packaging and installer work

## Summary
Partial implementation only. This checkout omits kickstart/, scripts/, docs/, keys/, packaging/sc-helper/ and the new software-center, sc-helper, polkit-agent, dnf-config-scan and boot-integrity crates. Do not treat this branch as a complete or release-ready 0.4.0 integration. The baseline service referenced by the firstboot unit is not present in this checkout.

Updated present suite version metadata and lockfile; added the managed DNF drop-in and subpackage; changed SCAP NOTICE to a license; removed the firstboot upgrade/reboot path and adjusted its tests; requested baseline and greetd after firstboot; added deferred upgrade and unreconciled baseline notifications; tightened custom CA settings and reapplied managed mail TLS policy before test sends.

## Files changed
- autotyper/Cargo.toml; rust/Cargo.toml; rust/Cargo.lock
- packaging/rpm/avalonos.spec, avalonos-rs.spec, avalonos-autotyper.spec, avalonos-scap-l2.spec, avalonos.rpmlintrc, 50-avalonos-optimize.conf
- overlay/usr/bin/avalonos-make-user; overlay/usr/lib/systemd/system/avalonos-firstboot-user.service
- overlay/usr/libexec/avalonos/cis-apply, email-alerts-helper, update-center-notify
- rust/make-user/src/main.rs and operations.rs
- testing/offline/ctrlc-test.py, email-alerts-helper-test.sh, mu-test.py, rust-parity-make-user.py; testing/testseed/testseed-user
- notes/CODEX-cx40-packaging-ks.md

## Outstanding work and questions
- Restore the omitted sources, then implement all kickstart ordering, offline upgrade/retry, package pins, AIDE ordering, ext4 layout and documentation changes in the brief. The current firstboot transition assumes that installer work is in place and is not independently deployable.
- Integrate and package the five new crates, their units, presets, policies, integrity data and dependencies; add avalonos-integrity and its meta-package requirement. Do not add paths for artifacts that are not present without coordinating the other jobs.
- Update the absent build scripts, manifest generator, golden tarball and kickstart order checks; update SCAP mode checks to use spec attributes. The DNF check currently verifies literal content and notes the 102400 equivalence but does not run dnf5 --dump-main-config; add that Fedora build-time verification.
- Exercise notification, mail policy, firstboot unit, RPM builds, install/upgrade and integration tests on Fedora 44. Confirm the service ordering and the handling of pre-existing systems. Testseed still accepts the historical upgrade setting but ignores it.
- The test-send policy reapplication and CA transitions need full Linux integration testing, including failure and tamper cases; test helper extension currently checks emitted custom CA lines only.

## Verification and CERT self-check
- Python firstboot offline test: 15 passed. Bash syntax checks and Python compilation passed. git diff --check passed.
- Email helper suite could not be meaningfully run on macOS: GNU stat/base64 and Linux environment are required; the kickstart fixture is absent. No cargo or Fedora RPM toolchain is available, so Rust, RPM and dnf tests were not run.
- Changes add no new secrets, password logging, Rust unsafe code, or new Rust dependencies. The mail helper uses the existing validated managed-state generator and fixed tools; failure aborts a test send. Existing surrounding shell/Python code was not comprehensively audited against all CERT requirements. Notification marker checks and RPM integration require further security review and tests on the target system.
