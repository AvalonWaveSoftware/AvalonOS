# Recovery without a baseline

Recovery now displays every current boot file, its digest, size and RPM owner, and the current boot selections when no baseline exists. It then uses the existing confirmation, authorization and snapshot recheck before writing the baseline. A previous baseline is saved only when one exists.

After acceptance, an absent or invalid hardening marker can be restored when a regular migration stamp exists and the fixed DNF configuration scanner returns 0 or 1. The stamp is removed after the marker is written. Scan failure leaves the marker unwritten and returns an error.

CERT self-check: paths and owner output use the existing terminal-safe formatter (STR02-C); marker reads are bounded, no-follow and descriptor-checked, and the stamp is checked with lstat (POS35-C, FIO45-C, FIO01-C). Errors propagate and scan failure is closed (ERR33-C); the existing fixed-path, cleared-environment runner is used (ENV33-C), and no authentication secrets are logged (MSC41-C). The state directory is checked and locked by the existing recovery flow before these operations.

Tests cover listing all snapshot paths, refusing a symlink stamp, scan exit 2, and successful scan exits 0 and 1. Cargo is unavailable on this machine, so tests could not be executed; compilation and runtime verification remain for a Rust-capable environment.
