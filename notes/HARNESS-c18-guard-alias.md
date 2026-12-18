# Harness c18: automatic command alias guard

- `packaging/integrity/autoupdate-guard` classifies the fixed action argument as automatic in addition to argv, retains the runner and root UID checks, rejects incomplete or over-1 MiB cmdlines, and best-effort scans the three DNF5 alias directories for matching `attached_command` sections. Missing, empty, or unexpanded action arguments fall back to argv and alias detection. The action file passes `${conf.user_agent}`.
- `rust/sc-helper/data/autoupdate/50-avalonos.conf` sets the marker in `[base]`. The runner already includes that file as `DIST_TEXT` and checks it byte-for-byte; `autorun.rs` now pins the complete text in a unit test. `user_agent` is a string main option the runner and ordinary commands here do not set. It does not change package selection or verification, though it changes the HTTP User-Agent for automatic runs.
- Both stock service drop-ins and `avalonos-autoupdate.service` have 7800-second timeouts, exceeding the 7590-second runner budget. Offline guard fixtures and the no-reboot gate cover the marker, aliases, malformed input, exact distribution text and timeouts; `run-gates.sh` retains the guard registration.

## CERT self-check

| Rule | Where | Result |
| --- | --- | --- |
| ENV03-C | Guard fixed PATH, locale, absolute interpreter and utility paths | Pass |
| ERR33-C | Guard read/open outcomes and runner config checks | Pass; alias scan is explicitly best effort, with marker as primary signal |
| FIO45-C | Runner distribution read uses no-follow descriptor and metadata checks | Pass for runner; alias scan is best effort and does not lock files against concurrent modification |
| INT31-C | Guard byte and argument counts, bounded reads | Pass: cmdline limited to 1 MiB and 65536 tokens |
| STR02-C | Fixed marker comparison, alias name allowlist, fixed log messages | Pass |
| MSC41-C | Guard logs fixed messages only | Pass |
| Rust safety / exact text | `autorun.rs` and shipped config | Pass by inspection: no new unsafe or unchecked runtime Result; exact text test added |

## SP 800-193 and gaps

Protect: the pre-transaction action refuses detected unauthorized automatic transactions before package changes; no package policy was relaxed. Detect: the runner verifies the exact distribution config before invoking DNF; existing journal and verification paths remain. Recover: existing DNF history and boot-baseline procedures remain available. No automatic reboot path was introduced.

Alias scanning is deliberately best effort: unreadable files, unusual alias syntax, option values before the command, races, and a changed or suppressed marker can prevent detection. Correct substitution and precedence of the DNF5 automatic `[base]` option and action variable require validation on the target DNF5 system; this environment cannot run that integration. The marker affects HTTP user-agent identification, and a root administrator can change privileged configuration. The guard's existing `/proc` parent/UID model remains unchanged.

## Verification

- `bash testing/offline/autoupdate-guard-test.sh` — pass.
- `bash testing/offline/autoupdate-noreboot-gate.sh` — pass, including negative fixtures.
- `git diff --check` — pass.
- Cargo unavailable on this Mac; Rust unit tests were not run. Architect should run the Rust tests and validate the DNF5 integration on target.
