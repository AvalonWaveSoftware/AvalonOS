# c14 release repository URL gate

Added an RPM gate that recursively enumerates RPMs, extracts each payload into a temporary tree, checks release payloads and scriptlets for test endpoints, rejects the testseed package in release mode, and requires exactly one repo file and policy with matching URLs. The repo file must explicitly enforce the three signature/TLS settings. TEST mode requires the test URL. The self-test exercises release and TEST trees and negative controls. Registered the release gate in run-gates and in verify-iso's release branch, which already extracts and inspects the ISO repository RPMs. RPM extraction uses a temporary cpio file between rpm2cpio and cpio, retaining both exit statuses and avoiding pipefail/SIGPIPE problems noted by verify-iso.

| CERT rule | Where | Result |
| --- | --- | --- |
| ENV03-C | New gate prologue | Pass: fixed PATH and LC_ALL; /bin/mkdir and /bin/rm are explicit for macOS and Linux. |
| STR02-C | Arguments, RPM name and URL checks | Pass for interpreted values: fixed options, RPM names and URLs are allowlisted; paths are quoted and untrusted values are not printed. Repository directory paths must remain usable as filesystem paths rather than being constrained to a character allowlist. |
| ERR33-C | Extraction, metadata and content checks | Pass: fail closed on command/query/extraction/scan failures; set -euo pipefail; no-RPM case exits 77. |
| FIO45-C | Temporary trees | Pass: mktemp -d with EXIT cleanup. |

Verification: shell syntax checks for all three scripts, self-test (both positive fixtures and negative controls), empty-repository exit 77, invalid-option exit 2, and git diff --check. No actual RPM or ISO integration run was possible on this Mac: rpm and rpm2cpio are unavailable, and no built artifacts were supplied. ShellCheck is unavailable.

Gap: current dnf-policy.v1 does not contain an avalonos.baseurl key; the prior c12 notes explain that the policy generator and scanner support only priority, cost and skip_if_unavailable. Therefore the new gate intentionally rejects current built artifacts until that policy/schema mismatch is resolved in an authorized change. The gate expects `avalonos.baseurl=<full repo baseurl>` and requires it to match the repo file. The policy generator/scanner are outside this brief's permitted files. TEST mode likewise requires the matching test policy URL. No boot or baseline paths were changed; SP 800-193 boot-baseline notes do not apply.
