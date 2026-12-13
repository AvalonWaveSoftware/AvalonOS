# c20 VM HTTPS repository proof

TEST and release RPM builds now retain the same production HTTPS repository URL; the obsolete TEST URL override is rejected. `docs/iso.md` and `testing/offline/avalonos-repo-test.sh` describe and check this. Both modes of `testing/offline/release-repo-url-gate.sh` enforce the production URL and scan payloads and scriptlets for test endpoints. Its reverse test covers production URL acceptance in both modes, HTTP rejection in both modes, and leaked endpoint and disabled signature-check negatives. Release mode still rejects the TEST seed package.

`testing/vm/run-autoupdate-proof.py` creates a short-lived EC TEST CA and server certificate under a private `tls` directory, loads the server key into a TLS 1.2+ loopback server and removes the temporary private files. The public CA is retained. Post-install QEMU networking forwards the guest-only address to the local HTTPS server. Manual PREP installs the TEST-only trust anchor and hosts entry in the VM, probes the production URL, and records and checks the result before the mode proof. `testing/vm/README-autoupdate-proof.md` documents the design and requirements.

## CERT self-check

| Rule | Where | Result |
| --- | --- | --- |
| ERR33-C | OpenSSL calls, TLS setup and guest probe | Pass for new paths: checked return codes; setup or probe failure fails PREP. |
| ENV03-C / ENV33-C | OpenSSL and shell changes | Pass: fixed OpenSSL path, clean subprocess environment, no shell invocation; shell scripts retain strict mode, fixed PATH and quoted expansions. Guest setup uses the existing controlled console script mechanism. |
| STR02-C | Generated CA and fixed guest URL | Pass: bounded, validated PEM before console transfer; fixed hostname and forwarding endpoint. Existing path and argument validation remains in effect. |
| INT30-C / INT32-C | CA transfer | Pass: PEM read is bounded; no new arithmetic on external sizes. |
| FIO06-C / FIO21-C | TLS directory and keys | Pass for normal execution and caught failures: 0700 directory, private temporary directory, restrictive umask and 0600 keys, temporary directory cleanup after loading. Abrupt process termination can leave temporary keys; remove the private directory if a run is forcibly interrupted. |
| FIO01-C / FIO45-C | TLS output | Deviation: this unprivileged proof harness uses a newly created private directory and Python temporary directory, not root-owned descriptor-based path handling or atomic durable writes; it does not modify product integrity files. |
| MSC41-C | OpenSSL and guest evidence | Pass: private key material is neither printed nor sent to the guest; OpenSSL output is captured. |
| POS36-C / POS37-C | Host proof | Not applicable: no host privilege escalation or new privileged helper. Guest trust changes use the existing authenticated TEST VM sudo session. |

## SP 800-193

No product boot, baseline, integrity, or scanner code was changed. The HTTPS-only DNF scan remains fail-closed. The VM trust anchor and name mapping are TEST-only and are not shipped in RPMs; normal repository signature and TLS checks remain enabled.

## Validation and gaps

- `python3 -m py_compile testing/vm/run-autoupdate-proof.py` passed with `PYTHONPYCACHEPREFIX=/private/tmp/c20-pycache`; the default macOS cache location was outside the writable sandbox.
- `bash -n` passed for the four changed shell scripts.
- `release-repo-url-gate.sh --self-test` passed; `avalonos-repo-test.sh` passed 9 checks, with DNF unavailable.
- `release-repo-url-gate-reverse.sh` could not run: its fixed `/usr/bin/bash` prerequisite is absent in this environment; `rpmbuild` is also unavailable. Synthetic RPM cases need a Fedora build host.
- Full VM proof was not run: this Mac lacks the required Fedora KVM, QEMU, firmware, and test kit. HTTPS forwarding, guest trust setup, and update behavior still require the Fedora VM run.
