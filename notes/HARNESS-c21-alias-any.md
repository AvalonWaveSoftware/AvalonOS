# c21 alias fail-closed guard

The guard scans the same system and process XDG/HOME alias directories for every classifiable transaction. An exact `attached_command` value of `automatic` after TOML unescaping, or a scan/read/size/parse error, classifies the transaction as automatic regardless of alias ID or argv. The argv and user-agent rules still apply. Only the root-owned runner parent with a root dnf process is allowed through. On refusal the guard emits one prescribed message with an allowlisted, length-bounded basename; directory errors use the directory basename and environ errors use `unknown`. Dotted or space-containing target strings are not exact matches. No automatic reboot path was added.

Tests: `bash testing/offline/autoupdate-guard-test.sh` passed, including single- and double-quoted dotted IDs, unquoted IDs, unrelated install, runner, XDG, parse errors, escaped values, safe logging, exact target matching, and a compatibility fixture. `bash testing/offline/autoupdate-noreboot-gate.sh` passed. The Fedora 44 compatibility file is unavailable on this Mac; the fixture reproduces the `group.ls` -> `group.list` entry identified in the supplied dnf5 5.4.9 recheck, alongside representative parser cases. The supplied recheck reports that all three shipped alias files parse and do not trigger the guard; full stock-file testing remains a Fedora verification gap.

`bash testing/offline/run-gates.sh --repo "$PWD" --allow-parse-only` was attempted on the Mac. It cannot pass here: the suite reports missing Fedora tools including oscap, rpm and gitleaks, and requires a disposable Fedora container for other gates. The run was interrupted after it stalled in the next test following the gitleaks failure; it did not complete. Cargo and podman were not invoked.

| CERT rule | Where | Result |
| --- | --- | --- |
| ENV03-C | guard fixed PATH/locale and absolute logger | Pass |
| ERR33-C | scan and parser failures classify as automatic | Pass |
| FIO45-C | shell alias file reads | Deviation: existing shell path checks and reads are subject to races against dnf's parse; descriptor-based secure opening is not available in this shell implementation. |
| INT31-C | existing 1 MiB, 1024 file, depth and record caps; bounded log name | Pass |
| STR02-C | basename allowlist and truncation before logging | Pass |
| MSC41-C | refusal logs no argv, environment, or file content | Pass |

SP 800-193: Protect is strengthened by refusing all untrusted transactions when an automatic alias or scan error is present; Detect logs the refusal. Recover remains the existing package reinstall / dnf history undo and boot-baseline procedure. Alias scans remain subject to the existing shell race described above. An automatic-targeting alias blocks all manual dnf transactions until removed; this is intended fail-closed behavior.
