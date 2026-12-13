# w13: DNF policy build requirements

Removed the RPM Fusion release BuildRequires. The spec obtains Fedora repository files from the installed fedora-repos package, reads the shipped AvalonOS repo template, and asks the existing policy generator for default-only entries for the four RPM Fusion IDs. Both install and check use the same generator inputs. The generator validates the comma-separated IDs and rejects duplicates, including collisions with input repository sections.

Validation: `bash testing/offline/dnf-policy-gen-test.sh`, `bash -n packaging/dnf-config-scan/gen-dnf-policy.sh testing/offline/dnf-policy-gen-test.sh`, and `git diff --check` passed. The offline test covers defaults for all four IDs, explicit file overrides, the AvalonOS template, invalid IDs, duplicates, and missing inputs.

CERT self-check: the option is restricted to repository ID characters before being passed to awk; inputs are quoted and file contents are passed via stdin, with fixed paths for generator utilities. Shell error handling and pipefail propagate failures, and duplicate policies are rejected. The change does not handle secrets, invoke dynamically constructed shell commands, or add persistent file writes; the spec's existing build-root output handling is unchanged.

Gap / QA assumption: RPM Fusion release repo files are assumed to set none of `priority`, `cost`, or `skip_if_unavailable`; QA must confirm this on an installed system with the RPM Fusion release packages and compare the generated defaults with effective DNF policy. `rpmbuild` and Fedora release packages are unavailable in this environment, so a Fedora 44 RPM build and installed-system verification remain to be run.
