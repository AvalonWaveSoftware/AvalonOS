# Offline cargo-deny advisory gate

The required gate checks both Rust workspaces against the dated, trimmed RustSec
snapshot in `advisory-db/`. It creates a temporary Git database and generates the
autotyper lock offline using Fedora's directory registry. Refresh from a clean,
full local advisory-db clone using `scripts/update-advisory-snapshot.sh CLONE
AUTOTYPER_CARGO_LOCK`; generate that lock with `cargo generate-lockfile --offline`
in a temporary copy after sourcing `scripts/rust-offline-env.sh`. Review the
resulting snapshot and both policies before committing. The script never fetches.

The three unmaintained zbus 5 compatibility crates (RUSTSEC-2026-0370, -0371,
-0372) are ignored until update-center is ported to zbus 6 and the compatibility
crates are dropped in 0.3.1. RUSTSEC-2026-0253 is ignored because the lru
failure requires a panicking key Drop and catch_unwind, neither used, and
ratatui-core pins the Fedora lru 0.16 compatibility package. Fedora's newer lru
cannot satisfy that pin. The yanked pin-project-lite 0.2.18 is recorded as an
exception because Fedora lacks a newer version and directory registries cannot
check yanks offline. Re-review it when Fedora supplies a non-yanked version.

The gate pins cargo-deny to `0.21.0`, recorded in `cargo-deny-version.txt`.
SEC can test another version with `AVALONOS_CARGO_DENY_ANY_VERSION=1`; the
gate warns when it differs. Both policies explicitly check all unmaintained
and unsound advisories, including transitive dependencies.

`advisory-db-coverage.txt` records the sorted crate names covered at the last
refresh. The gate compares both resolved lockfiles against it and fails for a
new name, requiring a deliberate refresh from the full database. A listed name
need not have an advisory directory: many crates have no advisories. The refresh
script regenerates the manifest together with the snapshot; review both.
Re-review the lru exception by 2027-03-04 (90 days) or when ratatui-core moves
off rust-lru0.16.
