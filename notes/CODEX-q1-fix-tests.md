# q1 test fixes

- Updated the agent environment test to use a valid alphanumeric session ID and a valid D-Bus address under a fixed runtime directory. Extracted the existing D-Bus path validation into a private helper so the positive assertion does not depend on, or mutate, the process environment. The existing length and newline rejection assertions and n2 validation tests remain in place.
- Set the history fixture's `avalonos` and `software-center` directory modes to 0755 and 0700. Checked the other n6 tests: they let `history_append` create the private directory or deliberately block its creation; their parent fixture now has an explicit 0755 mode.
- CERT self-check: ERR33-C: new `unwrap` calls are confined to tests. FIO: the production secure-directory checks are unchanged. ENV33-C: the existing D-Bus validation logic and environment handling remain strict; no global environment changes were added.
- Verification: `git diff --check` passes; reviewed the extracted logic and fixture paths against `history_append`. Cargo and rustc are unavailable on this machine, so the workspace tests could not be run here. Run `cargo test --workspace` in the Rust build environment.
