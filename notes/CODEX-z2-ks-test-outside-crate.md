# z2-ks-test-outside-crate

Removed the kickstart-dependent Rust test while retaining the marker format test. Added an offline kickstart gate to check the final %post marker setup and reject legacy marker writers in all %post sections, and registered it with the offline gate runner.

CERT self-check: ERR33-C: input and awk failures are checked and fail the gate. STR02-C: the optional root is quoted, limited to one argument, and the input file must be readable. ENV03-C: the gate sets a fixed PATH and locale.

Gaps: Cargo is unavailable on this machine; the full offline suite requires its external repository and platform dependencies.
