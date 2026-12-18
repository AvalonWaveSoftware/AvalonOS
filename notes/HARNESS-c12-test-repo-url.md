# c12-test-repo-url

TEST builds validate the optional URL, default to the QEMU host URL, remove the unconditional baseurl macro from the staged TEST spec, and pass the chosen macro only to the avalonos.spec rpmbuild invocation. Release builds reject the variable even if empty and retain the original spec and rpmbuild arguments. The ISO documentation describes the override and scanner limitation. The offline repo test exercises validation, refusal, staging, and build arguments without network access.

| CERT rule | Where | Result |
| --- | --- | --- |
| STR02-C | build-rpms.sh URL allowlist | Pass: anchored allowlist; rejected values are not logged. |
| ENV03-C | build-rpms.sh | Deviation: fixed PATH and LC_ALL added; pre-existing script invokes commands by name and inherits other build environment variables. Changing the entire build environment is outside this brief and could change release builds. |
| ERR33-C | URL validation, staged spec transformation | Pass for added operations: errors terminate under set -e, and unexpected macro count fails closed. |

Gaps: The requested URL in dnf-policy.v1 cannot be implemented within the named files: gen-dnf-policy.sh stores only priority, cost, and skip_if_unavailable; the scanner rejects other policy keys. The scanner also requires HTTPS for enabled repository baseurls, so guarded updates reject the requested HTTP TEST URL. Altering that security gate would relax fail-closed behavior contrary to the common rules; no such change was made. Full RPM output and byte-for-byte release artifacts were not verified: rpmbuild and dnf are unavailable on this Mac, and network access is prohibited. The offline check verifies build arguments and spec staging rather than inspecting built RPM contents. Documentation changes are included in Source0, so a literal byte-for-byte comparison of all release artifacts would also differ.

Verification: bash syntax checks and testing/offline/avalonos-repo-test.sh passed (17 checks; dnf check skipped); git diff --check passed. No boot or baseline paths were modified; SP 800-193 boot-path notes are not applicable.
