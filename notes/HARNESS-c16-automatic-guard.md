# c16 automatic guard

Closes HIGH H1 from the c11 recheck: `dnf5 automatic` / `dnf automatic` invoked by anything other than `/usr/libexec/avalonos/autoupdate-run` can no longer bypass the `dnf-config-scan` gate, `boot-baseline verify`, and `reboot=never` enforcement, or reach `post_transaction` to refresh the boot baseline.

## Files changed / added

- **NEW** `packaging/integrity/autoupdate-guard` (installed to `/usr/libexec/avalonos/autoupdate-guard`, mode `0755` root:root): pre-transaction guard script invoked by `libdnf5-plugin-actions`.
- **NEW** `packaging/integrity/actions.d/00-avalonos-autoupdate-guard.actions` (installed to `/etc/dnf/libdnf5-plugins/actions.d/00-avalonos-autoupdate-guard.actions`, mode `0644`): single action line `pre_transaction:::raise_error=1:/usr/libexec/avalonos/autoupdate-guard`, sorting before `avalonos-boot-baseline.actions`.
- **MODIFIED** `packaging/rpm/avalonos.spec`: installs both files in `%install`; lists `%config %{_sysconfdir}/dnf/libdnf5-plugins/actions.d/00-avalonos-autoupdate-guard.actions` (without `noreplace`, matching `avalonos-boot-baseline.actions`), `%dir %{_libexecdir}/avalonos`, and plain `%{_libexecdir}/avalonos/autoupdate-guard` (no `%config`) under `%files integrity` so `rpm -V` detects tampering.
- **VERIFIED** `scripts/build-rpms.sh`: line 51 already copies `packaging/integrity` recursively into `avalonos-$VER.tar.gz`, so no tarball list edit was needed.
- **NEW** `testing/offline/autoupdate-guard-test.sh` and **MODIFIED** `testing/offline/run-gates.sh`: fixture, status-parser, direct-execution, and static packaging tests for the guard, registered in `run-gates.sh`.

## Design

- `00-avalonos-autoupdate-guard.actions` registers `pre_transaction:::raise_error=1:/usr/libexec/avalonos/autoupdate-guard` ahead of `avalonos-boot-baseline.actions`. Any nonzero exit from the guard aborts the libdnf5 transaction before packages are modified or `post_transaction` runs.
- `autoupdate-guard` runs with `#!/bin/bash -p` (ignoring `BASH_ENV`, `SHELLOPTS`, and exported shell functions), `set -euo pipefail`, `PATH=/usr/sbin:/usr/bin`, and `LC_ALL=C`.
- The guard validates `$PPID` (`^[1-9][0-9]*$`) and reads `/proc/$PPID/cmdline` once as NUL-separated tokens (bounded at 65,536 args). If unreadable, empty, or missing `argv[0]`, it fails closed (logs a fixed warning and exits `1`).
- Classification is deliberately fail-closed: an invocation is treated as automatic if `basename(argv[0])` matches `*automatic*` or any `argv` element equals `automatic` exactly. Non-automatic transactions (manual `dnf5`, Software Center, PackageKit, including `dnf5 install dnf5-plugin-automatic`) exit `0` immediately without reading grandparent metadata.
- For automatic transactions, the guard reads `/proc/$PPID/status` once (bounded at 512 lines) to extract `PPid:` (`^[1-9][0-9]*$`) and `Uid:` (requiring all four UIDs `0`), verifies `/usr/bin/stat -c %u -- "/proc/$PPID"` is `0`, and checks `/usr/bin/readlink -- "/proc/<gp>/exe"` equals `/usr/libexec/avalonos/autoupdate-run` exactly and `/usr/bin/stat -c %u -- "/proc/<gp>"` equals `0`.
- Any failed check logs a fixed literal message (no untrusted argv/path echo) via `/usr/bin/logger -t avalonos-autoupdate-guard -p authpriv.warning` and exits `1`.
- Decision logic is factored into `autoupdate_guard_decide(argv_file, gp_exe, gp_uid, dnf_uid)`. `AVALONOS_GUARD_SOURCE_ONLY=1` returns before `autoupdate_guard_main` **only** when sourced (`${BASH_SOURCE[0]} != "$0"`), so setting it in the environment cannot bypass direct execution.

## CERT self-check

| CERT rule | Where | Status |
| --- | --- | --- |
| ENV03-C / ENV33-C | `packaging/integrity/autoupdate-guard` | Pass: `#!/bin/bash -p`, fixed `PATH=/usr/sbin:/usr/bin`, `LC_ALL=C`, absolute tool paths (`/usr/bin/logger`, `/usr/bin/stat`, `/usr/bin/readlink`), all expansions quoted, no `eval`. |
| FIO45-C | `autoupdate_guard_classify_cmdline`, `autoupdate_guard_parse_status`, `autoupdate_guard_main` | Pass: each `/proc` field (`cmdline`, `status`, `stat` uids, `readlink exe`) is read once per transaction decision and validated before use; no second read of `cmdline`. |
| ERR33-C | `packaging/integrity/autoupdate-guard` | Pass: `set -euo pipefail`; every unreadable, malformed, missing, or unauthorized path exits nonzero (deny). |
| STR02-C | `autoupdate_guard_decide_classified`, `autoupdate_guard_log` | Pass: logged warnings are fixed literal strings; untrusted `argv` and `/proc` values are never interpolated into logs (verified by test). |
| INT30-C / INT31-C / INT32-C | `autoupdate_guard_main`, `autoupdate_guard_parse_status`, `autoupdate_guard_classify_cmdline` | Pass: PIDs validated against `^[1-9][0-9]*$`, UIDs validated against `^[0-9]+$` and exact `"0"`, reads bounded (`max_args=65536`, `max_lines=512`). |
| MSC41-C | `packaging/integrity/autoupdate-guard`, tests | Pass: no secrets, credentials, or key material handled or logged. |

## NIST SP 800-193 notes

- **Protect:** Only root-owned `/usr/libexec/avalonos/autoupdate-run` (which enforces the mode symlink check, config integrity checks, `dnf-config-scan` gate, and `reboot=never`) may execute `dnf5 automatic` / `dnf automatic` transactions.
- **Detect:** Refused automatic transaction attempts are logged to the journal via `logger -t avalonos-autoupdate-guard -p authpriv.warning`. Both `/etc/dnf/libdnf5-plugins/actions.d/00-avalonos-autoupdate-guard.actions` (`%config`, not `noreplace`) and `/usr/libexec/avalonos/autoupdate-guard` (plain file) are owned by `avalonos-integrity`, so `rpm -V` and `hardening-verify` detect local edits or removal.
- **Recover:** Refusal occurs in `pre_transaction` with `raise_error=1` before any RPM is modified and before `post_transaction` runs `boot-baseline post`, leaving the system and boot baseline at their known-good state.

## Tests run

Ran on macOS (no cargo/podman):
- `bash testing/offline/autoupdate-guard-test.sh` — PASS (31 assertions: static actions/spec/build-rpms/hygiene checks, manual install, `dnf5-plugin-automatic` install, Software Center upgrade, `dnf5 automatic` with bash vs `autoupdate-run`, option-before-`automatic`, `argv0` `dnf-automatic`, missing/dir/empty/NUL-only/`chmod 000` cmdline, `gp_uid=1000`, `dnf_uid=1000`, deleted exe, non-numeric/leading-zero UIDs, STR02-C log sanitization, `/proc/<pid>/status` parser fixtures, and direct-exec non-bypass with `AVALONOS_GUARD_SOURCE_ONLY=1`).
- `bash testing/offline/autoupdate-noreboot-gate.sh` — PASS.
- `bash scripts/check-packaged-dirs.sh --tree .` — PASS (`2938 declared dirs`).
- `python3 testing/offline/integrity-packaging-test.py` — PASS (4 tests).
- `bash -n` on `packaging/integrity/autoupdate-guard`, `testing/offline/autoupdate-guard-test.sh`, `testing/offline/run-gates.sh` and `git diff --check` — PASS.

## Gaps and residual risk

- **rpmlint filter follow-up (out of brief file scope):** `packaging/rpm/avalonos.rpmlintrc:100` currently filters `conffile-without-noreplace-flag` only for `avalonos-boot-baseline.actions` and `avalonos-rebaseline`. Because `00-avalonos-autoupdate-guard.actions` is intentionally `%config` (not `noreplace`), `rpmlint-all-test.sh` on Linux will flag `conffile-without-noreplace-flag` until `00-avalonos-autoupdate-guard\.actions` is added to that filter in `packaging/rpm/avalonos.rpmlintrc`. Left untouched per the brief's file-scope rule.
- **Linux / live dnf5 validation not run on Mac:** RPM build (`scripts/build-rpms.sh`), `rpmlint-all-test.sh`, and live Fedora 44 `dnf5 automatic` (both direct refusal and `/usr/libexec/avalonos/autoupdate-run` allow) must be verified on Linux. Note `packaging/integrity/autoupdate-guard` uses `while IFS= read -r -d ''` instead of `mapfile -d ''` so it runs identically on macOS bash 3.2 and Fedora bash 5.x.
- **Residual risk (accepted):** A privileged root attacker can still edit or remove `/etc/dnf/libdnf5-plugins/actions.d/00-avalonos-autoupdate-guard.actions` or pass `--disable-plugin=actions`; local modification/removal of the packaged files is detected by `rpm -V` and `hardening-verify`, which is accepted within the threat model.
