#!/usr/bin/env bash
set -euo pipefail
base=$(cd -- "$(dirname -- "$0")/../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
cat > "$tmp/one.repo" <<'DATA'
[fedora]
name=Fedora
priority=10
skip_if_unavailable=False
[updates]
skip_if_unavailable=True
[other]
priority=2
DATA
cat > "$tmp/two.repo" <<'DATA'
[avalonos]
cost = 42
[rpmfusion-free]
priority=20
skip_if_unavailable=0
DATA
cat > "$tmp/expected" <<'DATA'
avalonos.cost=42
avalonos.priority=99
avalonos.skip_if_unavailable=1
fedora.cost=1000
fedora.priority=10
fedora.skip_if_unavailable=0
rpmfusion-free.cost=1000
rpmfusion-free.priority=20
rpmfusion-free.skip_if_unavailable=0
updates.cost=1000
updates.priority=99
updates.skip_if_unavailable=1
DATA
bash "$base/packaging/dnf-config-scan/gen-dnf-policy.sh" "$tmp/one.repo" "$tmp/two.repo" > "$tmp/actual"
diff -u "$tmp/expected" "$tmp/actual"
if bash "$base/packaging/dnf-config-scan/gen-dnf-policy.sh" "$tmp/one.repo" "$tmp/one.repo" > /dev/null 2>&1; then
    printf '%s\n' 'duplicate repository accepted' >&2; exit 1
fi
if bash "$base/packaging/dnf-config-scan/gen-dnf-policy.sh" "$tmp/missing" > /dev/null 2>&1; then
    printf '%s\n' 'missing input accepted' >&2; exit 1
fi
# Default-only repositories are emitted even when no release package is installed.
cat > "$tmp/avalonos.repo" <<'DATA'
[avalonos]
cost=42
DATA
sed '/^rpmfusion-free\./d' "$tmp/expected" > "$tmp/default-expected"
for id in rpmfusion-free rpmfusion-free-updates rpmfusion-nonfree rpmfusion-nonfree-updates; do
    printf '%s.cost=1000\n%s.priority=99\n%s.skip_if_unavailable=1\n' "$id" "$id" "$id" >> "$tmp/default-expected"
done
sort -o "$tmp/default-expected" "$tmp/default-expected"
defaults=rpmfusion-free,rpmfusion-free-updates,rpmfusion-nonfree,rpmfusion-nonfree-updates
bash "$base/packaging/dnf-config-scan/gen-dnf-policy.sh" --default-ids "$defaults" \
    "$tmp/one.repo" "$tmp/avalonos.repo" > "$tmp/actual"
diff -u "$tmp/default-expected" "$tmp/actual"
# Reject malformed and duplicate IDs, including collisions with repository files.
for ids in 'rpmfusion-free,' 'rpmfusion-free,,updates' 'bad/id' 'rpmfusion-free,rpmfusion-free'; do
    if bash "$base/packaging/dnf-config-scan/gen-dnf-policy.sh" --default-ids "$ids" "$tmp/one.repo" > /dev/null 2>&1; then
        printf 'invalid default IDs accepted: %s\n' "$ids" >&2; exit 1
    fi
done
if bash "$base/packaging/dnf-config-scan/gen-dnf-policy.sh" --default-ids rpmfusion-free "$tmp/two.repo" > /dev/null 2>&1; then
    printf '%s\n' 'default ID collision accepted' >&2; exit 1
fi
if bash "$base/packaging/dnf-config-scan/gen-dnf-policy.sh" --default-ids rpmfusion-free > /dev/null 2>&1; then
    printf '%s\n' 'missing repository input accepted' >&2; exit 1
fi
# The shipped template supplies the AvalonOS override independently of substitution.
bash "$base/packaging/dnf-config-scan/gen-dnf-policy.sh" "$base/packaging/rpm/avalonos.repo.in" > "$tmp/actual"
grep -Fxq 'avalonos.skip_if_unavailable=1' "$tmp/actual"
printf '%s\n' 'dnf policy generator tests passed'
