# w3b prompt compilation fix

- Removed the `Read` trait import and fully qualified the bounded palette reads, leaving `Write` as the only trait supplying `by_ref` to crossterm's `execute!` calls.
- Converted Ratatui terminal construction and drawing errors to `io::Error::other` where needed, including the test backend. Reviewed the other terminal and I/O calls in the file; cleanup remains best effort as before.
- CERT self-check: no new runtime unwraps, shell commands, external inputs, arithmetic, filesystem writes, or secret exposure. Existing password zeroization and bounded palette read are unchanged. Terminal cleanup errors in failure paths and `Drop` remain best effort and cannot be propagated there.
- Validation: `git diff --check` passed; reviewed all `execute!`, terminal construction/drawing, and read/write calls. Cargo is not installed in this environment, so compilation and tests must be run on a Rust-capable system (including `cargo test` in `rust/`).
