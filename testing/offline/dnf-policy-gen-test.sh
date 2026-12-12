#!/usr/bin/env bash
set -euo pipefail
base=$(cd -- "$(dirname -- "$0")/../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
cat > "$tmp/one.repo" <<'DATA'
[fedora]
name=Fedora
priority=10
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
avalonos.skip_if_unavailable=0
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
printf '%s\n' 'dnf policy generator tests passed'
