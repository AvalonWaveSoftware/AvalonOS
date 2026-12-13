#!/usr/bin/env bash
# B11: the alias end-to-end helper must pass PKEXEC_UID. No container is started.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin
export LC_ALL=C
root=$(cd -- "$(dirname -- "$0")/../.." && pwd)
script=$root/testing/systemd/alias-is-enabled-test.sh
bash -n -- "$script"
bad=$(grep -E '^[^#]*sc-autoupdate' "$script" | grep -v 'PKEXEC_UID=' || true)
if [[ -n $bad ]]; then
    printf '%s\n' 'alias-helper-entry: sc-autoupdate invoked without PKEXEC_UID' >&2
    exit 1
fi
good=$(grep -E '^[^#]*sc-autoupdate' "$script" || true)
if [[ -z $good ]]; then
    printf '%s\n' 'alias-helper-entry: no sc-autoupdate invocation found' >&2
    exit 1
fi
printf '%s\n' 'alias-helper-entry: PASS'
