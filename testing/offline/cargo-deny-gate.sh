#!/usr/bin/env bash
# Required offline advisory and policy checks; see cargo-deny-snapshot.md.
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
command -v cargo-deny >/dev/null || { echo 'ERROR: cargo-deny is required' >&2; exit 1; }
command -v cargo >/dev/null || { echo 'ERROR: cargo is required' >&2; exit 1; }
# The same check is exercised below with a fake cargo command.
check_version() {
    local reported version pinned
    reported="$(cargo deny --version)" || return 1
    version="$(printf '%s\n' "$reported" | sed -nE 's/^cargo-deny ([0-9]+\.[0-9]+\.[0-9]+).*$/\1/p')"
    pinned="$(cat "$root/testing/offline/cargo-deny-version.txt")"
    echo "cargo-deny version: $reported (pinned: $pinned)"
    if [[ -z $version ]]; then
        echo "FAIL: cannot parse cargo-deny version: $reported" >&2
        return 1
    fi
    if [[ ${AVALONOS_CARGO_DENY_ANY_VERSION:-0} == 1 ]]; then
        echo "WARNING: cargo-deny version pin enforcement disabled (using $version; pinned $pinned)" >&2
    elif [[ $version != "$pinned" ]]; then
        echo "FAIL: cargo-deny $version differs from pinned $pinned" >&2
        return 1
    fi
}
check_version
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/fake-bin"
cat > "$tmp/fake-bin/cargo" <<'FAKE'
#!/usr/bin/env bash
printf 'cargo-deny %s\n' "$FAKE_CARGO_DENY_VERSION"
FAKE
chmod +x "$tmp/fake-bin/cargo"
echo 'Negative control: mismatched cargo-deny version'
if (export PATH="$tmp/fake-bin:$PATH" FAKE_CARGO_DENY_VERSION=0.19.0 AVALONOS_CARGO_DENY_ANY_VERSION=0; check_version); then
    echo 'FAIL: version negative control accepted 0.19.0' >&2
    exit 1
fi
echo 'PASS: version negative control rejected 0.19.0'
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE
export CARGO_HOME="$tmp/cargo-home"
# shellcheck source=scripts/rust-offline-env.sh
. "$root/scripts/rust-offline-env.sh"
# cargo-deny keeps each advisory database in <db-path>/advisory-db-<hash of the
# database URL>; with db-urls = [] it uses the default RustSec URL, whose
# directory name in cargo-deny 0.21 is the one below. It never fetches (--offline).
dbname=advisory-db-3157b0e258782691
mkdir -p "$tmp/dbroot"
cp -R "$root/testing/offline/advisory-db" "$tmp/dbroot/$dbname"
db="$tmp/dbroot/$dbname"
commit="$(sed -n 's/^- Commit: //p' "$db/SNAPSHOT.md")"
date="$(sed -n 's/^- Date: //p' "$db/SNAPSHOT.md")"
[[ $commit =~ ^[0-9a-f]{40}$ && -n $date ]] || { echo 'ERROR: invalid snapshot metadata' >&2; exit 1; }
echo "Advisory snapshot: $commit ($date)"
snapshot_epoch="$(date -d "$date" +%s)"
now_epoch="$(date +%s)"
if (( now_epoch - snapshot_epoch > 45 * 86400 )); then
    echo 'WARNING: advisory snapshot is older than 45 days' >&2
fi
echo 'NOTE: pin-project-lite@0.2.18 is a known-yanked exception; offline directory registries cannot check yanks.'
git -C "$db" init -q
git -C "$db" add .
GIT_AUTHOR_DATE="$date" GIT_COMMITTER_DATE="$date" git -C "$db" -c user.name='AvalonOS offline gate' -c user.email='offline@example.invalid' commit -q -m 'Offline advisory snapshot'
cp -R "$root/autotyper" "$tmp/autotyper"
rm -f "$tmp/autotyper/Cargo.lock"
printf '+ cargo generate-lockfile --offline --manifest-path %q\n' "$tmp/autotyper/Cargo.toml"
cargo generate-lockfile --offline --manifest-path "$tmp/autotyper/Cargo.toml"
# Both lockfiles describe the graphs used by the checks below.
coverage_check() {
    local manifest=$1
    python3 - "$manifest" "$root/rust/Cargo.lock" "$tmp/autotyper/Cargo.lock" <<'PYCODE'
import pathlib, re, sys
coverage = set(pathlib.Path(sys.argv[1]).read_text().splitlines())
names = set()
for lock in sys.argv[2:]:
    names.update(re.findall(r'^name = "([^"]+)"$', pathlib.Path(lock).read_text(), re.MULTILINE))
missing = sorted(names - coverage)
if missing:
    print('FAIL: advisory snapshot coverage missing crates: ' + ', '.join(missing), file=sys.stderr)
    sys.exit(1)
print('PASS: advisory snapshot coverage includes both dependency graphs')
PYCODE
}
coverage_check "$root/testing/offline/advisory-db-coverage.txt"
sed '1d' "$root/testing/offline/advisory-db-coverage.txt" > "$tmp/coverage-negative.txt"
echo 'Negative control: removed coverage entry'
if coverage_check "$tmp/coverage-negative.txt"; then
    echo 'FAIL: coverage negative control accepted missing crate' >&2
    exit 1
fi
echo 'PASS: coverage negative control rejected missing crate'
# TOML strings are encoded by Python, including unusual temporary path characters.
python3 - "$root" "$tmp" <<'PY'
import json, pathlib, sys
root, tmp = map(pathlib.Path, sys.argv[1:])
for workspace in ('rust', 'autotyper'):
    config = (root / workspace / 'deny.toml').read_text()
    config = config.replace('db-path = ".advisory-db"', 'db-path = ' + json.dumps(str(tmp / 'dbroot')))
    (tmp / (workspace + '-deny.toml')).write_text(config)
config = (tmp / 'rust-deny.toml').read_text().splitlines(keepends=True)
(tmp / 'negative-deny.toml').write_text(''.join(line for line in config if 'id = "RUSTSEC-2026-0372"' not in line))
PY
run_check() {
    local manifest=$1 config=$2
    shift 2
    printf '+ cargo deny --manifest-path %q --config %q --offline check --hide-inclusion-graph -A index-failure' "$manifest" "$config"
    printf ' %q' "$@"
    printf '\n'
    cargo deny --manifest-path "$manifest" --config "$config" --offline check --hide-inclusion-graph -A index-failure "$@"
}
status=0
run_check "$root/rust/Cargo.toml" "$tmp/rust-deny.toml" advisories licenses bans sources || status=1
run_check "$tmp/autotyper/Cargo.toml" "$tmp/autotyper-deny.toml" advisories licenses bans sources || status=1
# Require the expected ID in addition to failure, so unrelated errors cannot pass.
negative_check() {
    local label=$1 id=$2 config=$3 output="$tmp/negative-output" rc=0
    echo "Negative control: $label"
    run_check "$root/rust/Cargo.toml" "$config" advisories >"$output" 2>&1 || rc=$?
    cat "$output"
    if (( rc == 0 )) || ! grep -Fq "$id" "$output"; then
        echo "FAIL: negative control did not detect $id" >&2
        return 1
    fi
    echo "PASS: negative control detected $id"
}
negative_check 'removed ignore' RUSTSEC-2026-0372 "$tmp/negative-deny.toml" || status=1
mkdir -p "$db/crates/zvariant_derive"
cat > "$db/crates/zvariant_derive/RUSTSEC-2099-0001.md" <<'ADVISORY'
```toml
[advisory]
id = "RUSTSEC-2099-0001"
package = "zvariant_derive"
date = "2026-12-04"

[versions]
patched = [">= 9999.0.0"]
```

# Synthetic advisory for the offline gate

This advisory verifies that new vulnerabilities fail the gate.
ADVISORY
git -C "$db" add .
GIT_AUTHOR_DATE="$date" GIT_COMMITTER_DATE="$date" git -C "$db" -c user.name='AvalonOS offline gate' -c user.email='offline@example.invalid' commit -q -m 'Synthetic negative control'
negative_check 'planted advisory' RUSTSEC-2099-0001 "$tmp/rust-deny.toml" || status=1
exit "$status"
