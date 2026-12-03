#!/usr/bin/env bash
# QA H-1 gate: the GTK4 menus (avalonos-net-menu, avalonos-monitor-menu) dlopen
# libGLESv2.so.2 through libepoxy, which rpm cannot see. Without a Requires the
# binaries abort at launch ("Couldn't open libGLESv2.so.2") on a system with
# weak deps off. avalonos-rs must therefore Require libglvnd-gles%{?_isa}.
#   rs-runtime-deps-gate.sh --repo DIR   checks the spec AND the built RPM
#   rs-runtime-deps-gate.sh              checks the spec only
# Negative controls (always run): a spec copy without the Requires line must
# fail the spec check; a RPM dependency list without it must fail the rpm check.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
repo=
case ${1:-} in --repo) [[ -d ${2:-} ]] || { echo 'usage: rs-runtime-deps-gate.sh [--repo DIR]' >&2; exit 2; }; repo=$2 ;; '') ;; *) echo 'usage: rs-runtime-deps-gate.sh [--repo DIR]' >&2; exit 2 ;; esac
ok=0 fail=0
pass() { echo "ok    $*"; ok=$((ok+1)); }
nok() { echo "FAIL  $*"; fail=$((fail+1)); }
spec_has() { grep -Eq '^Requires:[[:space:]]+libglvnd-gles%\{\?_isa\}[[:space:]]*$' "$1"; }
deps_have() { grep -Eq '^libglvnd-gles(\(x86-64\))?( |$)' "$1"; }
spec=$root/packaging/rpm/avalonos-rs.spec
if spec_has "$spec"; then pass 'avalonos-rs.spec Requires libglvnd-gles%{?_isa}'; else nok 'avalonos-rs.spec lacks Requires: libglvnd-gles%{?_isa}'; fi
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
grep -v '^Requires:[[:space:]]*libglvnd-gles' "$spec" > "$tmp/no-gles.spec"
if spec_has "$tmp/no-gles.spec"; then nok 'NEGATIVE CONTROL: spec without the Requires still passes'; else pass 'negative control: spec without the Requires fails the check'; fi
# The binaries that need GL must be the ones this package ships.
grep -q 'avalonos-net-menu' "$spec" && grep -q 'avalonos-monitor-menu' "$spec" \
    && pass 'avalonos-rs ships both GTK4 menus' || nok 'avalonos-rs no longer ships both GTK4 menus; revisit this gate'
if [[ -n $repo ]]; then
    shopt -s nullglob; rpms=("$repo"/avalonos-rs-[0-9]*.x86_64.rpm); shopt -u nullglob
    if (( ${#rpms[@]} != 1 )); then nok "expected exactly one avalonos-rs RPM in $repo, found ${#rpms[@]}"
    else
        rpm -qpR "${rpms[0]}" > "$tmp/deps.txt"
        if deps_have "$tmp/deps.txt"; then pass "built $(basename "${rpms[0]}") requires libglvnd-gles ($(grep '^libglvnd-gles' "$tmp/deps.txt" | head -n1))"; else nok "built RPM does not require libglvnd-gles"; fi
        grep -v '^libglvnd-gles' "$tmp/deps.txt" > "$tmp/deps-no.txt" || :
        if deps_have "$tmp/deps-no.txt"; then nok 'NEGATIVE CONTROL: deps without libglvnd-gles still pass'; else pass 'negative control: rpm deps without libglvnd-gles fail the check'; fi
    fi
fi
echo "$ok pass / $fail fail"
(( fail == 0 ))
