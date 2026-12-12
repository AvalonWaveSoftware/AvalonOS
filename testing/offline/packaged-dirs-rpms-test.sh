#!/usr/bin/env bash
# R10-B1: run check-packaged-dirs.sh over built RPM sets (the same
# per-RPM check check-iso-unowned.sh uses via --iso-repo). --tree can
# pass when a %dir lives in another subpackage; --rpm cannot.
#   AVALONOS_R10_RELEASE_RPMS  r10 release RPM dir (must FAIL)
#   AVALONOS_R10_TEST_RPMS     r10 TEST RPM dir (must FAIL)
#   AVALONOS_RELEASE_RPMS      current/r11 release RPM dir (must PASS)
#   AVALONOS_TEST_RPMS         current/r11 TEST RPM dir (must PASS)
# Codex (Mac, public pack r11-packaged-dirs) drafted this test; reviewed
# and merged on the box. The checker is not reimplemented or weakened.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
CHK="$ROOT/scripts/check-packaged-dirs.sh"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
pass=0; fails=0
ok()  { echo "ok    $*"; pass=$((pass+1)); }
nok() { echo "FAIL  $*"; fails=$((fails+1)); }

if [[ ! -x $CHK ]]; then
    echo "FAIL  missing check-packaged-dirs.sh" >&2
    exit 1
fi
if ! command -v rpm >/dev/null 2>&1; then
    echo "SKIP: packaged-dirs RPM test requires rpm"
    exit 0
fi

check_set() {
    local label="$1" dir="$2" expected="$3" rc=0
    if [[ -z ${dir:-} ]]; then
        echo "SKIP: $label (env unset)"
        return
    fi
    if [[ ! -d $dir ]]; then
        nok "$label is not a directory: $dir"
        return
    fi
    "$CHK" --iso-repo "$dir" >"$T/out" 2>&1 || rc=$?
    # Empty repos or unrecognized RPMs are SKIPs in the checker; that is
    # not evidence that a built AvalonOS set was checked.
    if grep -Fq 'check-packaged-dirs: SKIP' "$T/out"; then
        nok "$label: checker skipped an RPM or found no RPMs"
        sed 's/^/      /' "$T/out" | head -12
        return
    fi
    if [[ $expected == fail ]]; then
        if [[ $rc -ne 0 ]] && grep -Fq 'check-packaged-dirs: FAIL' "$T/out" &&
           grep -Fq '/etc/xdg/avalonos' "$T/out" &&
           grep -Fq '/usr/share/AvalonOS' "$T/out"; then
            ok "$label fails packaged-dirs and names /etc/xdg/avalonos and /usr/share/AvalonOS"
            return
        fi
        nok "$label: expected failure naming both unowned dirs (rc=$rc)"
        sed 's/^/      /' "$T/out" | head -20
        return
    fi
    if [[ $rc -eq 0 ]] && ! grep -Fq 'check-packaged-dirs: FAIL' "$T/out" &&
       grep -Fq 'check-packaged-dirs: ok' "$T/out"; then
        ok "$label packaged-dirs pass"
        return
    fi
    nok "$label: expected a clean checker pass (rc=$rc)"
    sed 's/^/      /' "$T/out" | head -20
}

any_env=0
[[ -n ${AVALONOS_R10_RELEASE_RPMS:-} || -n ${AVALONOS_R10_TEST_RPMS:-} || -n ${AVALONOS_RELEASE_RPMS:-} || -n ${AVALONOS_TEST_RPMS:-} ]] && any_env=1
if [[ $any_env -eq 0 ]]; then
    echo "SKIP: set AVALONOS_R10_* and/or AVALONOS_RELEASE_RPMS / AVALONOS_TEST_RPMS"
    exit 0
fi

check_set 'r10 release' "${AVALONOS_R10_RELEASE_RPMS:-}" fail
check_set 'r10 TEST' "${AVALONOS_R10_TEST_RPMS:-}" fail
check_set 'r11 release' "${AVALONOS_RELEASE_RPMS:-}" pass
check_set 'r11 TEST' "${AVALONOS_TEST_RPMS:-}" pass

echo "packaged-dirs-rpms-test: $pass passed, $fails failed"
[[ $fails -eq 0 ]]
