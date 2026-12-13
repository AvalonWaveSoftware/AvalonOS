# c24 VM proof diagnostics

Changed `testing/vm/run-autoupdate-proof.py`, its offline tests and `testing/vm/README-autoupdate-proof.md`. QEMU now invokes socat for each guest connection; the previous TCP guestfwd used one persistent chardev connection, so later guest connections could hang. TLS accept no longer performs the handshake on the serving thread: request threads handshake with a timeout. The loopback server supports HEAD and single byte ranges, including signatures. A proof-disk pre-call snapshot and post-call diagnostics capture timer, link, history, package, stderr, journal and repository connectivity evidence. Failed sets are checked for rollback before starting the service.

| CERT rule | Where | Result / deviation |
| --- | --- | --- |
| ENV03-C / ENV33-C | Host subprocess argv and fixed socat path; guest scripts fixed PATH and locale | Pass for new host calls. Guest mode evidence retains the existing shell wrapper (`set -u`, not `set -euo pipefail`); snapshot pipelines explicitly use pipefail and record status. Existing proof scripts depend on collecting failing commands. |
| ERR33-C | Snapshot sections, host prerequisites and TLS handling | Snapshot commands record return codes; failures in TLS handshake are logged. Existing guest proof commands retain their prior handling; pkexec redirection and rc file remain under `/tmp` as specifically requested. |
| STR02-C / INT30-C | Mode allowlist, bounded range parser and existing evidence limits | Pass; invalid/multiple ranges are ignored or rejected as appropriate. |
| FIO45-C | Proof snapshots and temporary test certificate | New evidence snapshots write to proof mount; pkexec stdout/stderr/rc use the brief's `/tmp` convention. The TLS test creates a throwaway key in a private temporary directory at mode 0600 because the brief explicitly requires a throwaway certificate; it is deleted with the directory. Existing TLS setup changes guest trust/hosts as before. |
| MSC41-C | Certificate and proof diagnostics | Test key is not logged. Existing password masking and prompt handling preserved. |

SP 800-193: no shipped or boot code changed. Existing baseline verification, boot ID and boot journal comparisons, needs-restarting, manual reboot and greeter checks remain. No automatic reboot added. On a failed mode set the harness stops before starting the service, preserving the evidence for rollback inspection.

Validation: `python3 -m py_compile` passed for both Python files (with cache under `/tmp`). Five offline unit tests passed, including rollback evaluation and guest shell syntax. The full six-test suite was attempted: its HTTPS integration test failed at loopback `bind` with `PermissionError: [Errno 1] Operation not permitted` under this sandbox, before server requests could run. Run the full suite on a host permitting loopback sockets. No VM proof was run here; KVM and the proof kit are not available in this Mac environment. No network service was contacted.
