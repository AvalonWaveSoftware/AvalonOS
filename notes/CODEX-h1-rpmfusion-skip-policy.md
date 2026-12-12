# RPM Fusion skip policy

Changed the generated implicit `skip_if_unavailable` policy to 1, retaining explicit values and the existing priority and cost defaults. Updated generator coverage for explicit False, explicit 0, implicit values, and default IDs. Added scanner tests for the Fedora 44 RPM Fusion effective configuration and a skip mismatch. Added four RPM Fusion release-style repo fixtures to both install/upgrade container paths before scan-dependent steps.

CERT self-check: generator ID and value validation remains intact; scanner comparisons and production Rust are unchanged. The new container commands use fixed absolute executable paths, fixed repository names constructed from controlled literals, and direct writes without check-then-use. Command failures propagate to the recorded gate check. Rust fallible test operations use expect only within the test module.

Verification: shell syntax checks passed for all three edited scripts; `bash testing/offline/dnf-policy-gen-test.sh` passed; `git diff --check` passed. Cargo is unavailable, so the Rust tests were reviewed but not run. The Fedora container install/upgrade gate was not run; it requires prepared RPM repositories and Podman.
