# Y2 offline gate fixes

- Update Center: the spec renamed the subpackage to `software-center` but
  retained the Update Center file names. Updated the spec section lookups and
  limited the files assertion to that subpackage. The rule still denies the
  two actions for non-root, and the drop-in still adds `other` in the vendor
  directory. Other `update-center` references in these Python tests name
  existing legacy files, executable paths, classes, or screenshot output.
- Advisory coverage: added the 20 names reported in the excerpt in sorted
  order. None has an advisory directory or advisory in the supplied snapshot.
  **This is not a full RustSec review**: `SNAPSHOT.md` explicitly says this
  database was trimmed to the earlier dependency graphs. The checked-in
  `rust/Cargo.lock` contains none of the 20 names, so it does not supply their
  pinned versions. We cannot determine whether any new crate has an advisory
  affecting its actual resolved version from these files. Refresh the lock in
  the intended Fedora offline environment, obtain a full local RustSec clone,
  and run `scripts/update-advisory-snapshot.sh` with the generated autotyper
  lock, then review all new advisories and pinned versions and rerun the gate.
  The coverage entries reflect absence in the supplied snapshot only; they
  must not be treated as evidence of absence in the full database.
- Session teardown: the spec still includes `rofi-config-migrate` in a files
  section, while the session uses its installed absolute path. The test now
  substitutes an environment variable pointing to the tree copy in its
  temporary session script, checks that it was invoked, and isolates the
  migrator's config directory. The requested historical spec comparison could
  not be made: commit `62b3bf3` is not present in this checkout. No packaging
  change was needed for the current spec.
- Banner cleanup: the RPM install succeeded, but `/prev` was 0.3.2 and had
  already removed the legacy banner. The gate now requires exactly one
  `avalonos-cis-0.2.0-4*.rpm` in the old-banner repository and installs that
  specific RPM, instead of letting dnf select a newer version. Supply a
  coherent 0.2.0-4 repository via `--banner-from-repo`; `/prev` alone cannot
  exercise the upgrade if it contains only 0.3.2.

Verification: the session teardown gate passed, including archived-guard
negative controls. All three polkit/drop-in test functions passed when called
directly; pytest is not installed here. Shell syntax, diff whitespace, sorted
coverage, and coverage of the checked-in Rust lock passed. The complete
cargo-deny and RPM/container gates could not be run here: cargo/cargo-deny,
Fedora 44 container tooling and the old RPM repository are unavailable. The
full Update Center pytest suite also remains to be run in its Fedora test
environment.

CERT self-check: no secrets are logged or passed; shell scripts retain
`set -euo pipefail`, quote paths and check the selected RPM count. Temporary
session and config files remain under the existing `mktemp -d` directory;
no new shared-path writes or product behavior changes were introduced.
