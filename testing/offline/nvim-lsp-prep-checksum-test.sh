#!/usr/bin/env bash
# P-I116 offline test: verify avalonos-nvim-lsp.spec ships nvim-lsp.sha256 as a
# Source and verifies all pinned sources in %prep before extracting or copying,
# and scripts/build-rpms.sh both verifies in fetch_pinned and stages the list.
# When rpmbuild is available, runs real `rpmbuild -bp` positive and negative
# controls (tampered Source0/Source1/Source2 or missing sum entry must fail).
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SPEC="$ROOT/packaging/rpm/avalonos-nvim-lsp.spec"
SUMS="$ROOT/packaging/rpm/nvim-lsp.sha256"
BUILD="$ROOT/scripts/build-rpms.sh"

pass=0
fails=0
ok()  { echo "ok    $*"; pass=$((pass + 1)); }
nok() { echo "FAIL  $*" >&2; fails=$((fails + 1)); }

# 1. Static spec, checksum list, and wrapper checks.
if grep -qE '^Source3:[[:space:]]+nvim-lsp\.sha256$' "$SPEC"; then
    ok "spec declares Source3: nvim-lsp.sha256"
else
    nok "spec missing Source3: nvim-lsp.sha256"
fi

prep="$(awk '/^%prep/{f=1;next} /^%(build|install|check|files|changelog)/{f=0} f' "$SPEC")"
if printf '%s\n' "$prep" | grep -q 'sha256sum -c --strict nvim-lsp\.sha256'; then
    ok "spec %prep runs sha256sum -c --strict nvim-lsp.sha256"
else
    nok "spec %prep missing sha256sum -c --strict nvim-lsp.sha256"
fi

check_line="$(printf '%s\n' "$prep" | grep -n 'sha256sum -c --strict nvim-lsp\.sha256' | head -n1 | cut -d: -f1 || true)"
tar_line="$(printf '%s\n' "$prep" | grep -n 'tar -C luals' | head -n1 | cut -d: -f1 || true)"
cp_line="$(printf '%s\n' "$prep" | grep -n 'cp -p .*marksman' | head -n1 | cut -d: -f1 || true)"
if [[ -n $check_line && -n $tar_line && -n $cp_line ]] && (( check_line < tar_line && check_line < cp_line )); then
    ok "spec %prep verifies sha256 before tar/cp extraction"
else
    nok "spec %prep does not verify sha256 before tar/cp extraction"
fi

if printf '%s\n' "$prep" | grep -q '%{_sourcedir}'; then
    nok "spec %prep references %{_sourcedir} directly (rpmlint violation)"
else
    ok "spec %prep uses Source macros without %{_sourcedir}"
fi

luals_ver="$(awk '/^%global[[:space:]]+luals_version[[:space:]]+/ {print $3; exit}' "$SPEC")"
expected_files=(
    "lua-language-server-${luals_ver}-linux-x64.tar.gz"
    "marksman-linux-x64"
    "LICENSE-marksman"
)
sum_count="$(awk 'NF {c++} END {print c+0}' "$SUMS")"
if [[ "$sum_count" == "${#expected_files[@]}" ]]; then
    ok "nvim-lsp.sha256 has ${#expected_files[@]} pinned entries"
else
    nok "nvim-lsp.sha256 entry count is $sum_count (expected ${#expected_files[@]})"
fi

for f in "${expected_files[@]}"; do
    if awk -v f="$f" '$1 ~ /^[0-9a-f]{64}$/ && $2 == f { found = 1 } END { exit !found }' "$SUMS"; then
        ok "nvim-lsp.sha256 pins $f"
    else
        nok "nvim-lsp.sha256 missing valid sha256 for $f"
    fi
done

if grep -qE 'fetch_pinned[[:space:]]+avalonos-nvim-lsp\.spec[[:space:]]+nvim-lsp\.sha256' "$BUILD"; then
    ok "build-rpms.sh retains fetch_pinned check for avalonos-nvim-lsp"
else
    nok "build-rpms.sh missing fetch_pinned check for avalonos-nvim-lsp"
fi

if grep -qE 'cp -p "\$ROOT/packaging/rpm/nvim-lsp\.sha256" "\$TOP/SOURCES/"' "$BUILD"; then
    ok "build-rpms.sh stages nvim-lsp.sha256 into TOP/SOURCES"
else
    nok "build-rpms.sh does not stage nvim-lsp.sha256 into TOP/SOURCES"
fi

# 2. Live offline rpmbuild -bp verification with synthetic sources + negative controls.
if command -v rpmbuild >/dev/null 2>&1; then
    T="$(mktemp -d)"
    trap 'rm -rf "$T"' EXIT

    make_fixture() {
        local top="$1"
        rm -rf "$top"
        mkdir -p "$top"/{SOURCES,SPECS,BUILD,RPMS,SRPMS,stage}
        printf 'MIT License\n' > "$top/stage/LICENSE"
        tar -C "$top/stage" -czf "$top/SOURCES/lua-language-server-${luals_ver}-linux-x64.tar.gz" LICENSE
        printf '#!/bin/sh\necho synthetic-marksman\n' > "$top/SOURCES/marksman-linux-x64"
        printf 'MIT License Marksman\n' > "$top/SOURCES/LICENSE-marksman"
        (
            cd "$top/SOURCES"
            sha256sum \
                "lua-language-server-${luals_ver}-linux-x64.tar.gz" \
                "marksman-linux-x64" \
                "LICENSE-marksman" > nvim-lsp.sha256
        )
        cp "$SPEC" "$top/SPECS/avalonos-nvim-lsp.spec"
    }

    # Positive control: matching sums pass %prep and extract verified files.
    make_fixture "$T/pos"
    if rpmbuild -bp "$T/pos/SPECS/avalonos-nvim-lsp.spec" --define "_topdir $T/pos" >"$T/pos.log" 2>&1; then
        ok "rpmbuild -bp passes with matching synthetic sources"
    else
        nok "rpmbuild -bp failed on valid synthetic fixture"
        tail -n 20 "$T/pos.log" >&2 || true
    fi

    # Negative controls: tampering any pinned source must fail %prep before extraction.
    for target in "${expected_files[@]}"; do
        top="$T/neg-${target}"
        make_fixture "$top"
        printf 'tampered' >> "$top/SOURCES/$target"
        if rpmbuild -bp "$top/SPECS/avalonos-nvim-lsp.spec" --define "_topdir $top" >"$top.log" 2>&1; then
            nok "rpmbuild -bp unexpectedly passed with tampered $target"
        else
            if find "$top/BUILD" -name 'LICENSE-lua-language-server' 2>/dev/null | grep -q .; then
                nok "rpmbuild -bp extracted payload despite tampered $target"
            else
                ok "rpmbuild -bp fails closed on tampered $target before extraction"
            fi
        fi
    done

    # Negative control: omitting a source from nvim-lsp.sha256 must fail %prep.
    top="$T/neg-omit"
    make_fixture "$top"
    grep -v 'marksman-linux-x64' "$top/SOURCES/nvim-lsp.sha256" > "$top/SOURCES/nvim-lsp.sha256.tmp"
    mv "$top/SOURCES/nvim-lsp.sha256.tmp" "$top/SOURCES/nvim-lsp.sha256"
    if rpmbuild -bp "$top/SPECS/avalonos-nvim-lsp.spec" --define "_topdir $top" >"$top.log" 2>&1; then
        nok "rpmbuild -bp unexpectedly passed when marksman-linux-x64 was omitted from nvim-lsp.sha256"
    else
        ok "rpmbuild -bp fails closed when a required source is omitted from nvim-lsp.sha256"
    fi
else
    echo "skip  live rpmbuild -bp checks (rpmbuild unavailable)"
fi

echo "nvim-lsp-prep-checksum-test: $pass ok, $fails failed"
(( fails == 0 ))
