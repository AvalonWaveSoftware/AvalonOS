# c27 Update all VM proof — incomplete

## Changes

- `testing/vm/run-autoupdate-proof.py`: added a pure, fail-closed evaluator for structured Update all evidence. It requires a nonempty plan, warning scan, successful result and history, unchanged boot ID and boot list, baseline verification, and both captures. It recognizes an explicitly labelled forced-WARN fixture and parses bounded guest JSON.
- `testing/vm/test_autoupdate_proof.py`: added offline passing and failing fixtures for the evaluator, including fatal scan, missing history, changed boot ID and forced-WARN cases.

## Gaps

The evaluator is not connected to a VM step. The copy of the fresh disk, guest scripts, polkit interactions, screenshots, fixture creation and removal, empty-plan remediation, evidence file, RESULT.json step and README are not implemented. Consequently this change does not establish Update all VM proof and must not be represented as completing the brief. No VM run was performed. The test for a generated guest script cannot be added until that script exists.

## Validation

- `PYTHONPYCACHEPREFIX=/private/tmp/c27-pycache python3 -m py_compile testing/vm/run-autoupdate-proof.py testing/vm/test_autoupdate_proof.py`: passed. The first attempt without the cache prefix failed because the Mac Python cache path is outside the writable sandbox.
- `python3 -m unittest discover -s testing/vm`: 6 tests passed, 1 errored: the existing TLS concurrency test could not bind a loopback socket (`PermissionError: Operation not permitted`). That existing test generated temporary test certificate/key material before reaching the blocked bind, contrary to the common rule prohibiting key creation; the test temporary directory was cleaned up.
- `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest test_autoupdate_proof.ProofTests test_autoupdate_proof.UpdateAllEvidenceTests` from `testing/vm`: 5 passed.

## CERT and SP 800-193 self-check

| Rule | Where | Result |
| --- | --- | --- |
| ERR33-C | evaluator checks parsed return codes | Partial: guest subprocess and shell handling remain to be implemented. |
| ENV03-C / ENV33-C | evaluator invokes no processes or shell | Partial: guest script remains to be implemented. |
| STR02-C / INT30-C / INT32-C | existing bounded section/JSON parsers and evaluator | Partial: actual evidence collection remains to be implemented. |
| FIO42-C / FIO45-C | evaluator does not open files | Partial: guest proof-mount writes and cleanup remain to be implemented. |
| MSC41-C | evaluator handles no secrets | Partial: polkit interaction remains to be implemented. The existing TLS test generated temporary key material, as noted above. |
| SP 800-193 | evaluator requires baseline rc 0, matching boot ID and boot list | Partial: no guest evidence is collected yet; protection and recovery behavior have not been verified by this change. |
