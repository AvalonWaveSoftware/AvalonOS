# Software Center test fixes

- Run the helper-exit integration scripts with `/usr/bin/python3`, so a Python earlier on the inherited PATH does not hide the system GI bindings. The script paths already use `CARGO_MANIFEST_DIR` and are absolute.
- Make the restart test's fake dnf5 write its argument log beside its absolute executable path. The fake checks that the runner clears the test sentinel and supplies the restricted PATH and locale; the existing test still checks the exact arguments and parses the rc 1 JSON response.
- Production process environment handling remains unchanged.

## CERT self-check

- ENV33-C/ENV03-C: the test uses an absolute Python interpreter and verifies the production runner's cleared environment, fixed PATH and locale. The shell fixture is a deliberately created test executable; no production shell invocation was added.
- ERR33-C: fixture writes and environment checks fail explicitly; test assertions report failures. Runtime production paths were not changed.
- STR02-C, INT30-C/INT32-C, FIO and MSC41-C: no production input handling, arithmetic, file operations or secret handling changed. Test files are disposable and contain no secrets.

## Verification and gaps

- Parsed all support Python scripts successfully.
- Executed the restart fixture under the restricted environment, including a path containing spaces; checked exit code, exact argv, JSON, and rejection of an inherited sentinel.
- `git diff --check` passed.
- Cargo is unavailable on this machine, so the Rust suite was not run. The helper integration tests also require a Linux environment with `dbus-daemon` and system Python GI bindings, which are unavailable here. Run `cargo test -p software-center` in the project's supported Linux environment.
