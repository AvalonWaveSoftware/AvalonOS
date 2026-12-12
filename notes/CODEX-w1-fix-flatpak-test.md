# w1-fix-flatpak-test

The integration test's fake Flatpak used an inherited `UC_TEST_ARGV` to find its log. `process::run` clears the child environment, so the fake could not create the log. The fake now derives the log location from its explicitly supplied absolute executable path. It checks that the inherited sentinel is absent and that PATH and LC_ALL have the runner's fixed values. The test also asserts that exactly five calls were logged. Production executable selection and the process runner are unchanged.

CERT self-check: The test executes the fake via an absolute path and verifies the cleared environment and fixed PATH/locale (ENV33-C/ENV03-C). The shell is a test fixture, not a production invocation. The fixture quotes its derived path and fails if logging fails (ERR33-C); no secrets are involved. No production file operations, string handling, arithmetic, or logging were changed.

Validation: extracted and executed the actual fixture with the restricted environment for all five expected calls, checked the output and log, checked rejection of an inherited sentinel, and used a temporary path containing spaces. `git diff --check` passed. Gap: Cargo and rustc are unavailable on this machine, so the Rust integration test and full suite could not be run.
