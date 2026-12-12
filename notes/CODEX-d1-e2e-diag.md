# Email Alerts E2E diagnostics

The failing check now reports the last available helper results, relevant Postfix configuration, the last 25 mail-log lines, relay marker and credential-file presence and sizes, queue contents, and SMTP process start times. Related output is compressed onto single lines to keep the report near 40 lines; credential files are only checked for an exact fake-login match, never printed. The EXIT trap tracks and reaps polkitd and all four relay processes, stops Postfix, then removes the temporary directory. Assertions and the product helper are unchanged.

## Flake assessment

Both supplied runs report 83 passes and the same single failure, but neither records the value of `t`, the queue, or the relay files at that point (`evid/e2e-run2.out:138-150`, `evid/e2e-run3.out:138-150`). The assertion combines all three (`testing/e2e/email-alerts/e2e.sh:303-304`), so the observed failure does not identify its cause.

A missing reset is not the explanation: the harness removes both auth files immediately before setting the wrong CA (`e2e.sh:299-301`), and the ready file is only used for initial startup (`e2e.sh:33`, `:134`). The previous successful pin test already waits for its auth file (`:290-293`). The fake server writes auth before acknowledging it, and connection cleanup only closes the socket (`testing/e2e/email-alerts/fake-smtp.py:58-62,88-97`); a delayed new AUTH write remains theoretically possible but ordinary cleanup cannot recreate the file. The helper invokes `postsuper -d` synchronously before returning on a failed delivery (`overlay/usr/libexec/avalonos/email-alerts-helper:619-622`), and the assertion polls the queue (`e2e.sh:142-143`), so a concurrent helper deletion is not a convincing explanation. Deletion errors are ignored, however, and another queued message remains possible.

A product or environment timing issue is plausible, not established: `cmd_test` reapplies policy and reloads immediately before submitting (`email-alerts-helper:562-595`), while the harness shim uses reload or start (`e2e.sh:135-138`). A surviving SMTP process or connection retaining earlier TLS state could produce an unexpected outcome; no process or log evidence here proves that it does. Classification also depends on the exact deferred/bounced reason (`email-alerts-helper:548-558,605-612`), and the helper returns a generic failure if it never finds a recognized result (`:596-625`). The new output should distinguish these possibilities on the next actual run. No speculative harness timing change or assertion relaxation was made.

## Verification and CERT self-check

- `bash -n` passed for both harness scripts; `git diff --check` passed.
- A local mocked failure exercised helper values, file sizes and fake-login matching, queue and process reporting, and password redaction. A mocked EXIT run started a background child, printed `E2E_DONE`, exited within five seconds, reaped the child, and removed its work directory.
- ERR33-C: teardown attempts all kills, Postfix stop and waits even if a process is already gone; diagnostics tolerate missing files and commands. Existing helper deletion errors remain a diagnostic limitation.
- FIO45-C: relay status is observational and can change between existence, size and match checks; no security decision or file mutation relies on that snapshot. The temporary directory is created by `mktemp` with a restrictive umask.
- ENV33-C: no new external input is evaluated as shell code; the existing `ck` evaluates only literal harness assertions. Commands use the existing container PATH.
- MSC41-C: only fake credentials are used; diagnostic output never reads out auth files and redacts the configured fake password in other lines. Existing harness input sends the fake password on stdin.

Gap: the Fedora container and built RPMs are unavailable here (no Docker or Podman executable), so the full end-to-end run and actual container exit after its summary could not be verified. The mocked teardown is not a substitute for that integration check.
