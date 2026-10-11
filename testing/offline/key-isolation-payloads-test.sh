#!/usr/bin/env bash
# R9-B1: run check-key-isolation over extracted RPM payloads (same K3
# logic as the ISO build). Release kind against a release RPM set, TEST
# kind against a TEST RPM set. Optionally prove that the r9 avalonos-docs
# RPM still fails (both kinds).
#   AVALONOS_R9_DOCS_RPM   path to r9 avalonos-docs-*.rpm (proof of fail)
#   AVALONOS_RELEASE_RPMS  directory of release (or unsigned release) RPMs
#   AVALONOS_TEST_RPMS     directory of TEST-kind RPMs
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
KI="$ROOT/scripts/check-key-isolation.sh"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
pass=0; fails=0
ok()  { echo "ok    $*"; pass=$((pass+1)); }
nok() { echo "FAIL  $*"; fails=$((fails+1)); }

missing=
for t in python3 rpm rpmkeys rpm2cpio cpio gpg gpgv zstd; do
    command -v "$t" >/dev/null || missing="$missing $t"
done
if [[ -n $missing ]]; then
    echo "SKIP: key-isolation payload test needs:$missing"
    exit 0
fi
[[ -x $KI && -s $ROOT/upstream-netinst.sha256 ]] || { echo "FAIL  missing check-key-isolation.sh or upstream-netinst.sha256" >&2; exit 1; }

extract_rpm() {
    local dest="$1" rpm="$2"
    rm -rf "$dest"
    mkdir -p "$dest"
    rpm2cpio "$rpm" | (cd "$dest" && cpio -id --quiet --no-absolute-filenames)
}

scan_kind() {
    local kind="$1" dir="$2"
    local build=0
    [[ $kind == test ]] && build=1
    AVALONOS_TEST_BUILD="$build" "$KI" "$dir"
}

# --- r9 avalonos-docs must fail (both kinds name the other key in Updates.md)
if [[ -n ${AVALONOS_R9_DOCS_RPM:-} ]]; then
    if [[ ! -f $AVALONOS_R9_DOCS_RPM ]]; then
        nok "AVALONOS_R9_DOCS_RPM is not a file: $AVALONOS_R9_DOCS_RPM"
    else
        extract_rpm "$T/r9-docs" "$AVALONOS_R9_DOCS_RPM"
        if [[ ! -f $T/r9-docs/usr/share/avalonos/docs/Updates.md ]]; then
            nok "r9 avalonos-docs payload has no Updates.md"
        else
            r9fail=0
            for kind in release test; do
                if scan_kind "$kind" "$T/r9-docs" >"$T/r9-$kind.out" 2>"$T/r9-$kind.err"; then
                    nok "r9 avalonos-docs payload should fail key-isolation ($kind)"
                    sed 's/^/      /' "$T/r9-$kind.err" | head -8
                else
                    if grep -q 'Updates.md: foreign key name' "$T/r9-$kind.err"; then
                        ok "r9 avalonos-docs payload fails key-isolation ($kind) on Updates.md"
                        r9fail=$((r9fail+1))
                    else
                        nok "r9 avalonos-docs failed $kind but not on Updates.md"
                        sed 's/^/      /' "$T/r9-$kind.err" | head -8
                    fi
                fi
            done
        fi
    fi
else
    echo "SKIP: r9 avalonos-docs proof (set AVALONOS_R9_DOCS_RPM)"
fi

scan_repo() {
    local kind="$1" rpmdir="$2" label="$3"
    local n=0 bad=0
    local f dest
    shopt -s nullglob
    local rpms=("$rpmdir"/avalonos-*.rpm)
    shopt -u nullglob
    if ((${#rpms[@]}==0)); then
        nok "$label: no avalonos-*.rpm in $rpmdir"
        return
    fi
    for f in "${rpms[@]}"; do
        case "$(basename "$f")" in
            *-debuginfo-*|*-debugsource-*|*.src.rpm) continue ;;
        esac
        dest="$T/payload-$kind-$(basename "$f")"
        extract_rpm "$dest" "$f"
        n=$((n+1))
        if scan_kind "$kind" "$dest" >"$dest.out" 2>"$dest.err"; then
            :
        else
            bad=$((bad+1))
            echo "      FAIL $kind $(basename "$f")"
            sed 's/^/      /' "$dest.err" | head -6
        fi
    done
    if [[ $n -eq 0 ]]; then
        nok "$label: no binary RPMs scanned"
    elif [[ $bad -eq 0 ]]; then
        ok "$label: $n RPM payloads pass key-isolation ($kind)"
    else
        nok "$label: $bad/$n RPM payloads failed key-isolation ($kind)"
    fi
}

if [[ -n ${AVALONOS_RELEASE_RPMS:-} ]]; then
    if [[ ! -d $AVALONOS_RELEASE_RPMS ]]; then
        nok "AVALONOS_RELEASE_RPMS is not a directory"
    else
        scan_repo release "$AVALONOS_RELEASE_RPMS" "release repo"
    fi
else
    echo "SKIP: release RPM payload scan (set AVALONOS_RELEASE_RPMS)"
fi

if [[ -n ${AVALONOS_TEST_RPMS:-} ]]; then
    if [[ ! -d $AVALONOS_TEST_RPMS ]]; then
        nok "AVALONOS_TEST_RPMS is not a directory"
    else
        scan_repo test "$AVALONOS_TEST_RPMS" "TEST repo"
    fi
else
    echo "SKIP: TEST RPM payload scan (set AVALONOS_TEST_RPMS)"
fi

# Always: the current tree's vault (what avalonos-docs will ship) must pass
# both kinds — this catches a docs regression without a rebuilt RPM.
mkdir -p "$T/vault/usr/share/avalonos/docs"
cp -a "$ROOT/docs/avalonos-docs-vault/." "$T/vault/usr/share/avalonos/docs/"
for kind in release test; do
    if scan_kind "$kind" "$T/vault" >"$T/vault-$kind.out" 2>"$T/vault-$kind.err"; then
        ok "current vault tree passes key-isolation ($kind)"
    else
        nok "current vault tree failed key-isolation ($kind)"
        sed 's/^/      /' "$T/vault-$kind.err" | head -8
    fi
done

echo "key-isolation-payloads-test: $pass passed, $fails failed"
[ "$fails" -eq 0 ]
