# Offline RustSec advisory snapshot

- Commit: 7a3b44c6877a878e00632e8177af5636e07403ee
- Date: 2026-12-03T18:26:00+01:00
- Trimmed: only crates named in rust/Cargo.lock and the offline-generated autotyper lock; upstream license files retained.

Refresh from a full, locally cloned advisory-db with
`scripts/update-advisory-snapshot.sh /path/to/advisory-db /path/to/autotyper-Cargo.lock`.
Generate the latter offline against the Fedora registry in a temporary autotyper copy.
The refresh script does not clone or access the network.
