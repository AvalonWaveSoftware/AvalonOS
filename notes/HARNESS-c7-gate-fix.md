# c7-gate-fix

- Restrict Rust no-reboot scanning to lines before the first `#[cfg(test)]` line. The existing checks still apply to production lines and all other file types. The good fixture includes forbidden examples in a test module; separate bad fixtures put each reported assignment before the module.
- Omit `packages` from automatic-update history and status instead of reporting a fabricated zero. The automatic stdio emitter does not guarantee a parseable transaction table or an unambiguous count of installed packages; no count is inferred from potentially incomplete or changed output. Added a unit test checking both outputs.
- Verification: `bash testing/offline/autoupdate-noreboot-gate.sh` passed all self-tests and the repository gate; `git diff --check` passed. Rust unit tests were not run because the common rules prohibit cargo on the Mac.

| CERT rule | Where | Self-check |
| --- | --- | --- |
| ERR33-C | Gate and history/status construction | Pass: existing error handling is retained; no new unchecked runtime result. |
| STR02-C | Rust scan and automatic output | Pass: scan uses a fixed regular expression; no external output is parsed or logged for the count. |
| INT30-C | Package count | Pass: no arithmetic or count derived from untrusted output. |

Gaps: The package count remains unavailable until the automatic emitter offers output that can reliably establish it. Consumers must tolerate the omitted field. The new Rust test requires execution in an appropriate non-Mac Rust test environment. No boot or baseline paths were changed.
