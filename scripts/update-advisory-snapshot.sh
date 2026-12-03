#!/usr/bin/env bash
# Refresh the snapshot and coverage manifest from a local full advisory-db clone
# and an offline-generated autotyper lock.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
if (( $# != 2 )) || [[ ! -d $1/crates || ! -f $2 ]]; then
    echo "usage: $0 FULL_ADVISORY_DB AUTOTYPER_CARGO_LOCK" >&2
    exit 2
fi
source_db="$(cd "$1" && pwd)"
auto_lock="$(cd "$(dirname "$2")" && pwd)/$(basename "$2")"
commit="$(git -C "$source_db" rev-parse HEAD)"
date="$(git -C "$source_db" show -s --format=%cI HEAD)"
if [[ -n $(git -C "$source_db" status --porcelain) ]]; then
    echo 'Full advisory-db clone must be clean.' >&2
    exit 1
fi
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/db/crates"
python3 - "$root/rust/Cargo.lock" "$auto_lock" "$source_db" "$tmp/db" "$tmp/coverage.txt" <<'PY'
import pathlib, shutil, sys, tomllib
names = set()
for lock in sys.argv[1:3]:
    with open(lock, 'rb') as f:
        names.update(p['name'] for p in tomllib.load(f)['package'])
src, dest, coverage = map(pathlib.Path, sys.argv[3:])
coverage.write_text(''.join(name + "\n" for name in sorted(names)))
for name in sorted(names):
    if (src / 'crates' / name).is_dir():
        shutil.copytree(src / 'crates' / name, dest / 'crates' / name)
for name in ('LICENSE.txt', 'LICENSES'):
    path = src / name
    if path.is_dir():
        shutil.copytree(path, dest / name)
    elif path.is_file():
        shutil.copy2(path, dest / name)
PY
cat > "$tmp/db/SNAPSHOT.md" <<SNAPSHOT
# Offline RustSec advisory snapshot

- Commit: $commit
- Date: $date
- Trimmed: only crates named in rust/Cargo.lock and the offline-generated autotyper lock; upstream license files retained.

Refresh from a full, locally cloned advisory-db with
\`scripts/update-advisory-snapshot.sh /path/to/advisory-db /path/to/autotyper-Cargo.lock\`.
Generate the latter offline against the Fedora registry in a temporary autotyper copy.
The refresh script does not clone or access the network.
SNAPSHOT
rm -rf "$root/testing/offline/advisory-db"
mv "$tmp/db" "$root/testing/offline/advisory-db"
mv "$tmp/coverage.txt" "$root/testing/offline/advisory-db-coverage.txt"
