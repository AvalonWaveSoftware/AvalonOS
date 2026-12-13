# c15 stock-unit highs

## Changes and design

- `rust/sc-helper/data/systemd/{dnf5-automatic,dnf-automatic}.service.d/50-avalonos.conf`: set `TimeoutStartSec=7500`, matching the AvalonOS service.
- `testing/offline/autoupdate-noreboot-gate.sh`: require that timeout in both stock drop-ins, and check the exact sections and settings of the existing distribution automatic configuration. Synthetic fixtures exercise missing/short timeouts and damaged distribution settings. The gate was already registered in `testing/offline/run-gates.sh`.
- The existing `rust/sc-helper/data/autoupdate/50-avalonos.conf` supplies the fallback `reboot=never` and `emit_via=stdio`, installed as an ordinary RPM-verified `%files` entry by `packaging/rpm/avalonos-rs.spec`. The runner already checks its exact contents and rejects competing unsafe configuration before its own transaction. No check was relaxed.

## Residual risk / unfinished H1

This is the brief's fallback, not a transaction-level fix. The available offline tree does not include libdnf5 5.4.9 actions implementation or documentation establishing reliable identification of all automatic invocations and action failure semantics; network access and Cargo are prohibited by the common rules. A proposed hook based on an unverified process or action interface could either break manual transactions or silently fail open. No such hook was added.

A direct `dnf5 automatic` or an unrecognized service can still bypass the runner's scan, config and post-transaction baseline verification. The distribution settings are defaults, not a guaranteed enforcement boundary against higher-priority overrides or options; consequently an unattended reboot cannot be ruled out on that bypass path. The existing post-transaction action can still refresh the baseline after such a transaction. Thus the requested guarantee that baseline refresh never follows an unmediated automatic transaction is **not met**, and H1 remains open. Validate the actual 5.4.9 action interface and ordering on the target, then implement and integration-test a fail-closed gate before relying on this as a security boundary. Manual DNF and PackageKit behavior was not changed.

## Verification

- `bash testing/offline/autoupdate-noreboot-gate.sh`: passed, including positive and negative fixtures.
- `git diff --check`: passed.
- Full offline gate suite and target RPM/systemd/libdnf integration tests not run on this Mac. Cargo tests not run (common rules prohibit Cargo; no Rust changed).

## CERT self-check

| Rule | Where | Result |
| --- | --- | --- |
| ERR33-C | Static gate and fixtures | Pass: failure propagates and bad fixtures must fail. |
| ENV03-C / ENV33-C | Existing gate shell | Pass for changed shell: strict mode, fixed PATH and locale; no new external runtime helper. |
| STR02-C | Static comparisons | Pass: exact expected settings and unit directives. |
| INT30-C / INT32-C | Changes | Pass: no new arithmetic or runtime reads. |
| FIO45-C / FIO01-C / FIO21-C / FIO06-C | Changes | Pass: no marker or privileged filesystem operation added; fixtures use existing temporary directory and cleanup. |
| POS36-C / POS37-C | Changes | Not applicable: no privileged helper added. |
| MSC41-C | Changes | Pass: no secrets added. |

## SP 800-193

The existing runner retains repository scan and baseline verification, and failures still report through its existing path. The timeout reduces premature service termination during a legitimate run. Protect/Detect remain incomplete for bypass invocations as described above; in particular the current baseline post hook may bless a bypass transaction. Recovery remains the existing DNF history undo and re-baseline procedure; no boot or baseline code was changed.
