# cx40-fix-r3

- Fixed the software-center environment test to pass a mutable command, preserving the existing environment and output restrictions.
- Added boot-integrity to the workspace and pass the SHA-256 result to hex as a byte slice for compatibility with sha2 0.11.
- Cargo is unavailable in this environment, so the workspace tests could not be run and Cargo.lock could not be regenerated. Run `cargo test --workspace` in the Fedora offline build environment; Cargo will update the lockfile for the new workspace member and its dependencies.
