# Helper exit transaction test

- Updated the transaction helper to press Tab before Enter on the preview, moving focus from the default Cancel selection to Continue. The existing transaction and shutdown ordering assertions remain intact; the UI's default behavior is unchanged. The separate helper exit script does not interact with a preview and needed no change.
- CERT self-check: the change only sends a fixed terminal key sequence to the test process. It introduces no external input, shell invocation, filesystem operations, arithmetic, or secret handling.
- Validation: Python syntax compilation and `git diff --check` passed. The integration test could not be run here: Cargo and `dbus-daemon` are unavailable, and Python's `gi` module is absent. It still needs execution in the supported integration-test environment.
