#!/usr/bin/env bash
set -euo pipefail
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
root=$(cd -- "$here/../.." && pwd)
arg=${1:-}
if [[ -n "$arg" && "$arg" != --negative-control ]] || (( $# > 1 )); then
    echo "usage: $0 [--negative-control]" >&2
    exit 2
fi
pass=0
fail=0
if (cd "$root" && python3 -m pytest testing/offline/update-center); then
    echo 'PASS Python update-center suite'
    pass=$((pass + 1))
else
    echo 'FAIL Python update-center suite'
    fail=$((fail + 1))
fi
if [[ -n "${AVALONOS_RS_TEST_BIN:-}" ]]; then
    if "$AVALONOS_RS_TEST_BIN"; then
        echo 'PASS Rust test binary'
        pass=$((pass + 1))
    else
        echo 'FAIL Rust test binary'
        fail=$((fail + 1))
    fi
else
    echo 'SKIP Rust test binary: set AVALONOS_RS_TEST_BIN'
fi
run_ui_parity() {
    if [[ "$arg" == --negative-control ]]; then
        python3 "$here/rust-parity-update-center.py" --negative-control
    else
        python3 "$here/rust-parity-update-center.py"
    fi
}
if run_ui_parity; then
    echo 'PASS UI parity'
    pass=$((pass + 1))
else
    echo 'FAIL UI parity'
    fail=$((fail + 1))
fi
if python3 "$here/rust-parity-update-center-backend.py"; then
    echo 'PASS backend parity'
    pass=$((pass + 1))
else
    echo 'FAIL backend parity'
    fail=$((fail + 1))
fi
printf '%s pass / %s fail\n' "$pass" "$fail"
(( fail == 0 ))
