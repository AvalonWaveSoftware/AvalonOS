#!/usr/bin/env bash
# Run all offline gates and preserve every failure.
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
# M-2: never mask an individual failure. --allow-parse-only is passed to
# auditd-conf-gate explicitly and is printed, so a container parse-only
# result can never look like a full daemon start.
auditd_args=()
prev=
repo=
usage() { echo "usage: $0 [--allow-parse-only] [--prev-repo DIR] --repo DIR" >&2; exit 2; }
while (( $# )); do
    case $1 in
        --allow-parse-only) auditd_args=(--allow-parse-only); shift ;;
        --prev-repo) (( $# >= 2 )) || usage; [[ -z $prev && -d $2 ]] || usage; prev=$2; shift 2 ;;
        --repo) (( $# >= 2 )) || usage; [[ -z $repo && -d $2 ]] || usage; repo=$2; shift 2 ;;
        *) usage ;;
    esac
done
[[ -n $repo ]] || usage
echo "run-gates: repo=$repo prev-repo=${prev:-(none)} auditd-conf-gate args=${auditd_args[*]:-(strict)}"
banner_args=(--repo "$repo")
if [[ -n $prev ]]; then banner_args+=(--from-repo "$prev"); fi
failures=()
run_gate() {
    local name=$1 rc=0
    shift
    "$@" || rc=$?
    printf '%s rc=%s\n' "$name" "$rc"
    if (( rc != 0 )); then failures+=("$name (rc=$rc)"); fi
}
run_gate rpmlint-all-test.sh "$root/testing/offline/rpmlint-all-test.sh" "$repo"
run_gate check-packaged-dirs "$root/scripts/check-packaged-dirs.sh" --tree
run_gate rpm-install-gate.sh "$root/testing/offline/rpm-install-gate.sh" --repo "$repo"
run_gate pwquality-dict-gate.sh "$root/testing/offline/pwquality-dict-gate.sh" --repo "$repo"
run_gate auditd-conf-gate.sh "$root/testing/offline/auditd-conf-gate.sh" "${auditd_args[@]}"
run_gate scap-cis-test.sh "$root/testing/offline/scap-cis-test.sh"
run_gate greeter-args-gate.sh "$root/testing/offline/greeter-args-gate.sh"
run_gate niri-validate-gate.sh "$root/testing/offline/niri-validate-gate.sh"
run_gate banner-cleanup-gate.sh "$root/testing/offline/banner-cleanup-gate.sh" "${banner_args[@]}"
if (( ${#failures[@]} )); then
    printf 'Failed gates:\n'
    printf '  %s\n' "${failures[@]}"
    exit 1
fi
printf 'All gates passed.\n'
