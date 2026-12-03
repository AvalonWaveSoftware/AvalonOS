#!/usr/bin/env bash
# Run the release rpmlint check on already-built RPMs and all RPM specs.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
rc="$ROOT/packaging/rpm/avalonos.rpmlintrc"

if (( $# > 1 )); then
    echo "Usage: $0 [RPMDIR]" >&2
    echo "rpmlint-all-test: FAIL"
    exit 1
fi

explicit=1
if [[ ${AVALONOS_RPMDIR+x} ]]; then
    RPMDIR="$AVALONOS_RPMDIR"
elif (( $# == 1 )); then
    RPMDIR="$1"
else
    RPMDIR="$ROOT/build/payload/avalonos/repo"
    explicit=0
fi

if [[ ! -d "$RPMDIR" ]]; then
    if (( ! explicit )) && [[ ! -e "$RPMDIR" ]]; then
        echo "Default RPM directory is absent: $RPMDIR"
        echo "rpmlint-all-test: SKIP"
        exit 0
    fi
    echo "RPM directory does not exist or is not a directory: $RPMDIR" >&2
    echo "rpmlint-all-test: FAIL"
    exit 1
fi

shopt -s nullglob
rpms=("$RPMDIR"/*.rpm)
specs=("$ROOT"/packaging/rpm/*.spec)
if (( ${#rpms[@]} == 0 )); then
    echo "No RPMs found in: $RPMDIR" >&2
    echo "rpmlint-all-test: FAIL"
    exit 1
fi
if [[ ! -f "$rc" ]] || (( ${#specs[@]} == 0 )); then
    echo "Missing rpmlintrc or RPM specs under: $ROOT/packaging/rpm" >&2
    echo "rpmlint-all-test: FAIL"
    exit 1
fi

T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
if [[ -n ${AVALONOS_RPMLINT_PUBKEY:-} ]]; then
    if [[ ! -f $AVALONOS_RPMLINT_PUBKEY ]]; then
        echo "Public key file not found: $AVALONOS_RPMLINT_PUBKEY" >&2
        echo "rpmlint-all-test: FAIL"
        exit 1
    fi
    mkdir -p "$T/home" "$T/rpmdb"
    printf '%%_dbpath %s\n' "$T/rpmdb" >"$T/home/.rpmmacros"
    export HOME="$T/home"
    rpm --initdb
    rpm --import "$AVALONOS_RPMLINT_PUBKEY"
fi
status=0
rpmlint -r "$rc" "${rpms[@]}" "${specs[@]}" >"$T/out" 2>&1 || status=$?
cat "$T/out"
if (( status == 0 )) &&
   grep -Eq '^[[:space:]]*[0-9]+ packages? and [0-9]+ specfiles? checked;[[:space:]]*0 errors, 0 warnings([,[:space:]]|$)' "$T/out" &&
   ! grep -Eq ': [EW]:' "$T/out"; then
    echo "rpmlint-all-test: PASS"
else
    if [[ -z ${AVALONOS_RPMLINT_PUBKEY:-} ]] && grep -q 'unknown-key' "$T/out"; then
        echo "Signed RPM key is untrusted; set AVALONOS_RPMLINT_PUBKEY to the public key file and retry." >&2
    fi
    echo "rpmlint-all-test: FAIL"
    exit 1
fi
