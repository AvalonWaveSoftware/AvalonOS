# w12 fix tests

- Corrected the exact no-relay managed TLS expectation to include the existing unsets for `smtp_tls_CApath` and `tls_append_default_CA`. These clear CA-mode settings when returning to public mode. The helper was not changed: CA mode still emits an empty CApath and `tls_append_default_CA = no`, and test send still re-applies the managed settings before sending.
- Compared every manifest path with the paths and parent directories tracked under `overlay/` in Git: both sets match exactly, including `./usr/share/AvalonOS/cis/pwhistory.conf`. The lowercase tree reported by Fedora is not present in this checkout; the host filesystem is case-insensitive. Changing the manifest to match that report would make it disagree with this checkout and a clean case-sensitive checkout. No manifest edit was made.

## Checks and gaps

- `bash -n testing/offline/email-alerts-helper-test.sh` and `git diff --check` passed. A standalone invocation of the existing `tls_lines` function confirmed the corrected public output and the CA-mode settings. Existing source and test coverage were inspected for test-send re-assertion.
- Full offline test could not be validated on this macOS host: Bash is 3.2 and BSD tools differ from the GNU/Linux tools required by the script; the attempted run reported 65 passed and 160 failed with platform errors.
- `make-golden-tarball.sh /tmp/w12-overlay.tar` passed its overlay/manifest comparison but failed at GNU-specific `touch -d` on macOS. Fedora 44 verification remains necessary, including investigation of why its overlay tree differs from the tracked tree.

## CERT self-check

The change adjusts a literal test expectation only; it adds no commands, input handling, secrets, arithmetic, or filesystem writes to the helper. Existing helper behavior and its security properties are unchanged. The tests and tarball build need a supported Linux environment for full validation.
