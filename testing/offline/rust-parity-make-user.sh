#!/usr/bin/env bash
set -euo pipefail
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
binary=${AVALONOS_MAKE_USER_BIN:-${AVALONOS_RS_BIN_DIR:-$here/../../rust/target/release}/avalonos-make-user}
if [[ ! -x $binary ]]; then
    printf 'FAIL Rust binary missing: %s\n0 pass / 1 fail\n' "$binary" >&2
    exit 1
fi
if [[ ${1:-} == --negative-control ]]; then
    python3 "$here/rust-parity-make-user.py" --negative-control
    exit $?
fi
python3 "$here/rust-parity-make-user.py"
