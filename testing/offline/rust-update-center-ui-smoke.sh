#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
bin_dir=${AVALONOS_RS_BIN_DIR:-"$root/rust/target/release"}
exec python3 "$root/testing/offline/rust-update-center-ui-smoke.py" "$bin_dir/avalonos-software-center"
