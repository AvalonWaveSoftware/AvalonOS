# w7-fix-spec

- Replaced the unsupported long options passed to `%cargo_build` with a direct
  Cargo invocation using the macro's common options and `rpm` profile. It builds
  every workspace binary into the directory used by the install section.
- Reviewed both specs, the source staging in `scripts/build-rpms.sh`, workspace
  target declarations, install inputs, conditional test-seed inputs and package
  manifests. A static comparison of staged overlay files against the avalonos
  file lists found no uncovered overlay files; separately installed and generated
  files are listed in the appropriate package manifests. The Rust install list
  and file list correspond. No other macro misuse was identified by inspection.
- `git diff --check` passed. This host has no `rpmbuild`, `rpmspec`, or Cargo,
  so macro expansion, actual builds, generated dependency/license output, RPM
  file ownership and the release/testseed builds could not be verified here.

## Gaps blocking a full build

- `hardening-recovery` and `avalonos-polkit-agent` are installed from
  `rust/target/rpm`, but the workspace has no binary targets for either. Their
  services call those exact paths. The existing `recovery.rs` and `registrar.rs`
  are library fragments, not runnable entry points. The install step is left
  failing if these are absent rather than shipping missing services or stubs.
  Implementing the missing programs is outside the brief's allowed files.
- Neither `keys/RPM-GPG-KEY-avalonos` nor `keys/RPM-GPG-KEY-avalonos-test` is
  present in this checkout. `scripts/build-rpms.sh` stages one based on the
  build variant; both variants require the corresponding public key to be
  supplied in the source tree before source tarball creation.

## CERT self-check

The change only selects the Cargo build command; it adds no runtime input,
commands, filesystem writes, arithmetic, or secret handling. Existing build
and install failures remain fatal. Runtime behavior and the security properties
of the existing Rust and shell code were not changed or re-audited.
