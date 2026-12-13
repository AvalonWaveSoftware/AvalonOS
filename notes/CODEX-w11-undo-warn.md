# w11-undo-warn

No production code was changed. The requested warning and TestBackend test are not implemented: the named UI files contain no undo review to amend. `History` always reports undo unavailable and does not handle `z`; its per-user history file has no writer in the Software Center tree. The install and Update all flows do not add entries to that file.

The apps helper can execute an undo by privileged history ID, but it exposes no inverse-plan or eligibility review. The Update all helper records a different history format and exposes neither an undo nor an inverse-plan operation. An unprivileged history entry alone cannot establish that the last change has a safe inverse or describe its effects. The design requires recalculating and displaying that inverse before authentication and disabling undo if it cannot safely be performed. Implementing a real review for both paths requires changes outside the files authorized by this brief. A test of an isolated, unreachable review would not verify the requested behavior.

CERT self-check: no production code, process invocation, input handling, filesystem operation, or secret handling was added or altered. Existing fail-closed undo behavior remains in place.

Verification: inspected the History and Update all UI, helper client, apps and Update all helper dispatch, and the undo wireframe. Cargo is unavailable on this machine, so tests were not run.

Gap: implement trusted history integration and a pre-authorization inverse/eligibility plan for single updates and Update all, then add the warning and default-Cancel review and the requested rendering tests. This requires authorization to edit the relevant helper and UI integration files beyond the brief's allowed files.
