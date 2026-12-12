# Migration scan gate

The migration now invokes `hardening-verify --scan-gate` before baseline initialization. The gate and full verification share the scan exit classification: 0 passes, 1 warns, and all other statuses or execution errors fail. The gate emits only the classification. The offline migration test expects the updated command and ordering.

CERT self-check: ERR33-C: scan execution and exit status are checked and failures block migration. ENV33-C/ENV03-C: the existing SystemRunner uses a fixed absolute scanner path, clears the environment, and sets a fixed PATH and locale without a shell. MSC41-C: scan output and values are not printed by the gate. Baseline initialization remains a separate, failure-blocking ExecStart.

Gaps: Rust unit tests could not be run on this machine because cargo is unavailable.
