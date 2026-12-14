#!/usr/bin/env bash
set -euo pipefail
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
root=$(cd -- "$here/../.." && pwd)
arg=${1:-}
if [[ -n "$arg" && "$arg" != --negative-control ]] || (( $# > 1 )); then
    echo "usage: $0 [--negative-control]" >&2
    exit 2
fi

tmp_dir=""
cleanup() {
    if [[ -n $tmp_dir ]]; then
        rm -rf -- "$tmp_dir"
    fi
}
trap cleanup EXIT

has_test_hooks() {
    [[ -x $1 ]] && grep -aFq 'AVALONOS_TEST_HOOKS' "$1"
}

if [[ -n ${AVALONOS_RS_BIN_DIR:-} ]]; then
    bin_dir=$AVALONOS_RS_BIN_DIR
    if ! has_test_hooks "$bin_dir/avalonos-software-center"; then
        echo "FAIL: AVALONOS_RS_BIN_DIR binary '$bin_dir/avalonos-software-center' is missing, not executable, or lacks AVALONOS_TEST_HOOKS" >&2
        exit 1
    fi
    if [[ ! -x $bin_dir/uc-parity ]]; then
        echo "FAIL: AVALONOS_RS_BIN_DIR binary '$bin_dir/uc-parity' is missing or not executable" >&2
        exit 1
    fi
else
    if ! command -v cargo >/dev/null 2>&1; then
        echo 'SKIP: cargo is not available; cannot build test-hooks software-center binaries'
        exit 77
    fi
    if [[ ! -d /usr/share/cargo/registry ]]; then
        echo 'SKIP: offline cargo registry (/usr/share/cargo/registry) is absent; cannot build test-hooks software-center binaries'
        exit 77
    fi
    if [[ ! -f $root/rust/Cargo.toml || ! -f $root/scripts/rust-offline-env.sh ]]; then
        echo 'SKIP: rust workspace or offline env script is absent; cannot build test-hooks software-center binaries'
        exit 77
    fi
    tmp_dir=$(mktemp -d "${TMPDIR:-/tmp}/sc-parity.XXXXXX")
    rc=0
    (
        export CARGO_HOME="$tmp_dir/cargo-home"
        export CARGO_TARGET_DIR="$tmp_dir/target"
        # shellcheck disable=SC1090
        . "$root/scripts/rust-offline-env.sh"
        cd "$root/rust"
        if command -v timeout >/dev/null 2>&1; then
            timeout 600 cargo build --frozen --offline -p software-center --bin avalonos-software-center --bin uc-parity --features test-hooks
        else
            cargo build --frozen --offline -p software-center --bin avalonos-software-center --bin uc-parity --features test-hooks
        fi
    ) >&2 || rc=$?
    if (( rc != 0 )); then
        echo "FAIL: cargo build for software-center parity binaries failed (rc=$rc)" >&2
        exit 1
    fi
    bin_dir="$tmp_dir/target/debug"
    if ! has_test_hooks "$bin_dir/avalonos-software-center"; then
        echo "FAIL: built binary '$bin_dir/avalonos-software-center' is missing, not executable, or lacks AVALONOS_TEST_HOOKS" >&2
        exit 1
    fi
    if [[ ! -x $bin_dir/uc-parity ]]; then
        echo "FAIL: built binary '$bin_dir/uc-parity' is missing or not executable" >&2
        exit 1
    fi
fi

pass=0
fail=0
if (cd "$root" && PYTHONDONTWRITEBYTECODE=1 python3 -m pytest -p no:cacheprovider testing/offline/update-center); then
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
        AVALONOS_RS_BIN_DIR="$bin_dir" python3 "$here/rust-parity-update-center.py" --negative-control
    else
        AVALONOS_RS_BIN_DIR="$bin_dir" python3 "$here/rust-parity-update-center.py"
    fi
}
if run_ui_parity; then
    echo 'PASS UI parity'
    pass=$((pass + 1))
else
    echo 'FAIL UI parity'
    fail=$((fail + 1))
fi
run_backend_parity() {
    if [[ "$arg" == --negative-control ]]; then
        if [[ -z $tmp_dir ]]; then
            tmp_dir=$(mktemp -d "${TMPDIR:-/tmp}/sc-parity.XXXXXX")
        fi
        local out="$tmp_dir/backend-nc.out" brc=0
        AVALONOS_RS_BIN_DIR="$bin_dir" python3 "$here/rust-parity-update-center-backend.py" --negative-control >"$out" 2>&1 || brc=$?
        cat "$out"
        if (( brc != 0 )) && grep -q '^FAIL 0:' "$out" \
            && grep -Eq '^[0-9]+ pass / 1 fail$' "$out" && ! grep -q '^ERROR ' "$out"; then
            echo 'PASS: Update Center backend negative control detected the perturbation'
            return 0
        fi
        echo 'FAIL: Update Center backend negative control was not isolated' >&2
        return 1
    else
        AVALONOS_RS_BIN_DIR="$bin_dir" python3 "$here/rust-parity-update-center-backend.py"
    fi
}
if run_backend_parity; then
    echo 'PASS backend parity'
    pass=$((pass + 1))
else
    echo 'FAIL backend parity'
    fail=$((fail + 1))
fi
printf '%s pass / %s fail\n' "$pass" "$fail"
(( fail == 0 ))
