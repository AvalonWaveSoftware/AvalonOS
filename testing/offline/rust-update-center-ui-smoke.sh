#!/usr/bin/env bash
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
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
    bin="$AVALONOS_RS_BIN_DIR/avalonos-software-center"
    if ! has_test_hooks "$bin"; then
        echo "FAIL: AVALONOS_RS_BIN_DIR binary '$bin' is missing, not executable, or lacks AVALONOS_TEST_HOOKS" >&2
        exit 1
    fi
else
    if ! command -v cargo >/dev/null 2>&1; then
        echo 'SKIP: cargo is not available; cannot build test-hooks avalonos-software-center'
        exit 77
    fi
    if [[ ! -d /usr/share/cargo/registry ]]; then
        echo 'SKIP: offline cargo registry (/usr/share/cargo/registry) is absent; cannot build test-hooks avalonos-software-center'
        exit 77
    fi
    if [[ ! -f $root/rust/Cargo.toml || ! -f $root/scripts/rust-offline-env.sh ]]; then
        echo 'SKIP: rust workspace or offline env script is absent; cannot build test-hooks avalonos-software-center'
        exit 77
    fi
    tmp_dir=$(mktemp -d "${TMPDIR:-/tmp}/sc-ui-smoke.XXXXXX")
    rc=0
    (
        export CARGO_HOME="$tmp_dir/cargo-home"
        export CARGO_TARGET_DIR="$tmp_dir/target"
        # shellcheck disable=SC1090
        . "$root/scripts/rust-offline-env.sh"
        cd "$root/rust"
        if command -v timeout >/dev/null 2>&1; then
            timeout 600 cargo build --frozen --offline -p software-center --bin avalonos-software-center --features test-hooks
        else
            cargo build --frozen --offline -p software-center --bin avalonos-software-center --features test-hooks
        fi
    ) >&2 || rc=$?
    if (( rc != 0 )); then
        echo "FAIL: cargo build for test-hooks avalonos-software-center failed (rc=$rc)" >&2
        exit 1
    fi
    bin="$tmp_dir/target/debug/avalonos-software-center"
    if ! has_test_hooks "$bin"; then
        echo "FAIL: built binary '$bin' is missing, not executable, or lacks AVALONOS_TEST_HOOKS" >&2
        exit 1
    fi
fi

python3 "$root/testing/offline/rust-update-center-ui-smoke.py" "$bin"
