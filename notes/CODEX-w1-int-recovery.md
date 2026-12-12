# w1-int-recovery notes

## Status

Partial; recovery is not implemented or deployable. Updated the PAM stack to use faillock authsucc with the requested persistent lockout options, and added the recovery documentation and standalone diff-display helpers with unit tests. The requested `hardening-recovery` binary, PAM conversation and root/wheel authorization, package verification, repair flow, locked rebaseline, audit logging, and wheel tests remain undone. The display helpers are not yet included in a binary and their tests have not been run.

The existing boot-integrity library only parses records, hashes selected files, and writes state atomically; it has no trusted inventory discovery, selected-entry validation, lock protocol, verifier, or baseline executable. The previous integrity notes also identify these gaps. A recovery implementation cannot safely accept the current state by simply rehashing the old record's paths: that would miss unexpected/new boot files and could bless an incomplete baseline. The format and producer for `hardening.failed` are also absent. Completing recovery requires implementing and integrating those dependencies, and testing against the actual target system. The ISO rescue route described in the new document is the intended route, not a verified working route in this checkout.

## Validation

- `python3 testing/offline/integrity-packaging-test.py`: 4 tests passed. This only checks static packaging layout, not PAM behavior or recovery.
- Cargo and rustc are unavailable here. Rust build and unit tests, PAM lockout tests, and rescue/VM tests were not run.

## CERT self-check and gaps

The display helper removes control and bidi formatting characters from external strings, formats without a pager, and has tests for those cases. The PAM configuration includes preauth, authfail and authsucc with persistent faillock parameters. No password handling, subprocess execution, state mutation or authorization has been implemented in this change, so their required CERT properties have not been demonstrated. The current library's atomic writer requires a trusted directory and an externally held lock; its hashing helper only prevents a symlink at the leaf. The staged gate must not be enabled until the missing functionality and end-to-end security checks are complete.
