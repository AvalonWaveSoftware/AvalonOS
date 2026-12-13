# n8-next-entry

- Validate `next_entry` alongside `saved_entry` in grubenv: each present value must be unique, nonempty, at most 512 bytes, and use the existing ASCII allowlist. Absent values are represented as empty. Baselines append a hex-encoded `next_entry` line; old records decode with an empty next entry. Verification accepts a next entry naming a recorded BLS file, and fails for any nonempty unknown next entry, even if it was already recorded.
- Inspect each selected BLS entry using a bounded 1 MiB no-follow read, and hash those same bytes. On `options`, `linux`, `initrd`, and `devicetree` lines, reject expansions of `kernelopts`, `tuned_params`, `tuned_initrd`, `next_entry`, `saved_entry`, `boot_indeterminate`, `boot_success`, and `boot_counter`. Comments are ignored. Other variable names are allowed as explicitly directed, as are literal dollar signs. Entries using tuned's grubenv expansions will therefore fail verification and require administrator remediation; ordinary literal Fedora options are accepted. Verify reports the snapshot error and fails closed.
- Added unit coverage for absent, valid, duplicate, empty, invalid and oversized next entries, known and unknown selection, legacy and new baseline encoding, all eight blocked variables, literal Fedora options, comments and unrelated variables.

## CERT self-check and gaps

- MEM: grubenv and baseline reads retain their existing caps; BLS reads are capped at 1 MiB and entry names at 512 bytes. The cap and UTF-8 requirement may reject unusually large or non-UTF-8 BLS files.
- ERR33-C: new runtime errors propagate or cause verification to fail; no runtime unwrap, expect, or panic was added. Tests use expect for assertions.
- STR02-C: both grubenv selectors and decoded selector fields use a byte-length bound and the ASCII allowlist. BLS variable names are identified using ASCII rules.
- INT30-C/INT32-C: input limits bound new indexing and conversions; scanning advances within the bounded buffer. Existing `open_read` uses `limit + 1` with fixed small call-site limits.
- ENV33-C/ENV03-C: no new command or environment use; existing grubby invocation uses an absolute path, clears the environment and sets the fixed PATH and locale.
- POS/CON: the existing baseline lock serializes cooperating operations; no new concurrency primitive is introduced. Boot files can still be changed by an independent writer during or after a snapshot.
- FIO: BLS reads reuse the existing regular-file and O_NOFOLLOW checks, and state writes retain existing atomic-write behavior. Existing path-component checks and later opens are not descriptor-relative, so concurrent replacement of parent directories remains a race; this change does not solve that pre-existing limitation.

## SP 800-193 and verification

Detect now covers the specified grubenv selectors and listed variable expansions without hashing the mutable grubenv. Protect and Recover are unchanged; this check is not a substitute for boot-chain protection or recovery. Other variable names are intentionally allowed by the brief, so an environment-dependent variable outside the explicit set is a residual risk; GRUB configuration outside the inspected BLS directives is also outside this specific check.

`git diff --check` passed. Cargo and rustc are unavailable on this machine, so the Rust tests could not be compiled or run; run the boot-integrity binary unit tests in a Rust 1.100 environment before deployment. The existing fixture did not contain a real Fedora BLS entry, so the added fixture follows the literal Fedora format described in the brief.
