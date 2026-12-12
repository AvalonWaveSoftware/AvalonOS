# w4 packaging integration

- Added workspace binary installation, the Software Center command and legacy command symlink, Rust build dependencies, and renamed the existing Update Center subpackage with versioned Provides/Obsoletes.
- Added integrity units, drop-ins, PAM and DNF action ownership, system presets and post-install preset application. The PAM and integrity files are plain RPM files, not config files. The meta-package requires integrity and DNF configuration.
- Added user agent and fallback units and a user preset, switched the packaged niri configuration away from directly starting lxpolkit, and included the floating window rule. The existing config(noreplace) means an upgraded machine may retain its previous niri configuration and requires review.
- Generate the DNF policy from the actual Fedora and RPM Fusion release-package repository files in the build root and the staged AvalonOS repo; verify required IDs and reproducibility in %check. Include new packaging inputs in Source0.

## CERT self-check

The packaging uses fixed input paths and quoted shell expansions, no eval, no secrets, and checks commands through RPM's build shell; generated data is produced inside the build tree. The release policy generator has pipefail and rejects malformed or duplicate policy entries. The systemctl preset scriptlets intentionally tolerate systems without a running systemd, consistent with existing packaging. This job adds no privileged runtime program or mutable security state. The existing Rust implementations and their security properties were not changed or audited in full.

## Verification and gaps

- `bash -n` passed for both build scripts and the policy generator. `git diff --check` passed. The generator produced the expected policy keys for the checked-in installer repository examples and AvalonOS template (these examples are not used for the packaged policy).
- This machine has no cargo, rpm, rpmbuild, rpmspec or rpmlint, so a Fedora RPM build, Rust tests, dependency resolution, systemd boot/session checks, and rpmlint remain unverified.
- The requested `hardening-recovery` and `avalonos-polkit-agent` binaries do not exist in this work tree. Their corresponding Rust files explicitly describe incomplete, unwired components. The spec deliberately requires the binaries, so the RPM build fails instead of shipping a broken security gate or placeholder. `boot-baseline` also has no `rebaseline` verb. These upstream components must be completed before release; the integrity README warns that enabling the incomplete gate can prevent login.
- The existing `rust/software-center/tests/policy_reference.rs` asserts the former `%package update-center` and `%files update-center` names, and will need updating outside this job's authorized file list to match the requested package rename. Until then the workspace test suite will fail that test.
- Policy generation depends on Fedora and RPM Fusion release packages being available as build dependencies. Confirm their repository definitions and the generated policy on the target Fedora 44 build root, and test installation, upgrades, presets, login recovery, agent fallback and kickstart coverage there. The installer already lists `libdnf5-plugin-actions`; the meta-package supplies both AvalonOS subpackages.
