# n4 core verbs — P-L48

Changed the CoreSource client allowlist to `core-on` and `core-off`, matching
the GUI and the privileged helper. Added unit tests directly after `impl Wrapper`
that inspect the helper's accept check and literal GUI wrapper/verb pairs, check
the two permitted core verbs and representative rejected verbs including the old
names, and exercise the literal extractor. The old allowlist rejects both GUI
core literals, so the new GUI and core allowlist tests would fail before the fix.

## CERT self-check

- **STR02-C:** The runtime allowlist remains fixed and accepts only the two
  intended CoreSource strings; other wrapper allowlists are unchanged.
- **ERR33-C:** No new runtime error handling, unwrap, expect, or panic was added;
  the test-only helper uses `expect` to identify a missing helper check.
- **MEM:** No new runtime allocation or memory handling; Rust safe code only.
- **INT30-C / INT32-C:** No new runtime arithmetic or size handling. Extraction
  arithmetic is test-only and works with offsets into included source strings.
- **ENV33-C / ENV03-C:** No new process invocation or environment handling.
- **POS/CON:** No change to privilege, authorization, concurrency, or process
  control; existing helper authorization continues to apply.
- **FIO:** No new runtime file I/O or file mutation; `include_str!` reads source
  at compile time for tests only.

SP 800-193 Protect/Detect/Recover is not applicable to this client allowlist
change; it does not change platform firmware or integrity recovery.

## Verification and gaps

`git diff --check` passed. An independent source scan found literal calls for
all five wrapper types and confirmed they are in their respective allowlists;
the prior CoreSource allowlist fails that comparison. Cargo and rustc are not
available on this machine, so the Rust unit tests were not compiled or run.
Run the software-center tests on a Rust build host and exercise core source
on/off with polkit in a real session. The source scan intentionally covers
direct string literals only, not dynamic expressions such as conditional or
variable verbs; those paths require separate behavioral coverage.
