#!/usr/bin/env bash
# Run all offline gates and preserve every failure.
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
# M-2: never mask an individual failure. --allow-parse-only is passed to
# auditd-conf-gate explicitly and is printed, so a container parse-only
# result can never look like a full daemon start.
auditd_args=()
prev=
banner_from=
repo=
autotyper_bin=
autotyper_hooks_bin=
autotyper_oldffi_bin=
autotyper_prev_bin=
cis_firstscan=0
release=0
usage() { echo "usage: $0 [--release] [--allow-parse-only] [--cis-firstscan] [--prev-repo DIR] [--banner-from-repo DIR] [--autotyper-bin PATH] [--autotyper-hooks-bin PATH] [--autotyper-oldffi-bin PATH] [--autotyper-prev-bin PATH] --repo DIR" >&2; exit 2; }
while (( $# )); do
    case $1 in
        --release) release=1; shift ;;
        --cis-firstscan) cis_firstscan=1; shift ;;
        --allow-parse-only) auditd_args=(--allow-parse-only); shift ;;
        --banner-from-repo) (( $# >= 2 )) || usage; [[ -z $banner_from && -d $2 ]] || usage; banner_from=$2; shift 2 ;;
        --prev-repo) (( $# >= 2 )) || usage; [[ -z $prev && -d $2 ]] || usage; prev=$2; shift 2 ;;
        --autotyper-bin) (( $# >= 2 )) || usage; [[ -z $autotyper_bin && -x $2 ]] || usage; autotyper_bin=$2; shift 2 ;;
        --autotyper-hooks-bin) (( $# >= 2 )) || usage; [[ -z $autotyper_hooks_bin && -x $2 ]] || usage; autotyper_hooks_bin=$2; shift 2 ;;
        --autotyper-oldffi-bin) (( $# >= 2 )) || usage; [[ -z $autotyper_oldffi_bin && -x $2 ]] || usage; autotyper_oldffi_bin=$2; shift 2 ;;
        # M-3/P-L32 negative control: the 0.3.0-combined-c test-hooks build.
        --autotyper-prev-bin) (( $# >= 2 )) || usage; [[ -z $autotyper_prev_bin && -x $2 ]] || usage; autotyper_prev_bin=$2; shift 2 ;;
        --repo) (( $# >= 2 )) || usage; [[ -z $repo && -d $2 ]] || usage; repo=$2; shift 2 ;;
        *) usage ;;
    esac
done
[[ -n $repo ]] || usage
echo "run-gates: repo=$repo prev-repo=${prev:-(none)} auditd-conf-gate args=${auditd_args[*]:-(strict)}"
failures=()
skips=()
skip_count=0
run_gate() {
    local name=$1 rc=0
    shift
    "$@" || rc=$?
    printf '%s rc=%s\n' "$name" "$rc"
    if (( rc == 77 )); then skips+=("$name"); ((skip_count+=1))
    elif (( rc != 0 )); then failures+=("$name (rc=$rc)"); fi
}
run_gate test-key-input-test.sh bash "$root/testing/offline/test-key-input-test.sh"
run_gate key-record-status-test.sh bash "$root/testing/offline/key-record-status-test.sh"
run_gate sign-rpms-path-test.sh bash "$root/testing/offline/sign-rpms-path-test.sh"
run_gate alias-helper-entry-test.sh bash "$root/testing/offline/alias-helper-entry-test.sh"
run_gate rpmlint-all-test.sh "$root/testing/offline/rpmlint-all-test.sh" "$repo"
run_gate check-packaged-dirs "$root/scripts/check-packaged-dirs.sh" --tree
run_gate update-list-policy-test.sh bash "$root/testing/offline/update-list-policy-test.sh" "$repo"
run_gate protected-packaging-test.py python3 "$root/testing/offline/protected-packaging-test.py"
run_gate release-repo-url-gate.sh "$root/testing/offline/release-repo-url-gate.sh" "$repo"
run_gate release-repo-url-gate-reverse.sh "$root/testing/offline/release-repo-url-gate-reverse.sh"
run_gate rpm-install-gate.sh "$root/testing/offline/rpm-install-gate.sh" --repo "$repo"
run_gate pwquality-dict-gate.sh "$root/testing/offline/pwquality-dict-gate.sh" --repo "$repo"
run_gate auditd-conf-gate.sh "$root/testing/offline/auditd-conf-gate.sh" ${auditd_args[@]+"${auditd_args[@]}"}
run_gate audit-rules-gate.sh "$root/testing/offline/audit-rules-gate.sh"
run_gate scap-cis-test.sh "$root/testing/offline/scap-cis-test.sh"
run_gate scap-tailoring-oscap-gate.sh "$root/testing/offline/scap-tailoring-oscap-gate.sh"
run_gate greeter-args-gate.sh "$root/testing/offline/greeter-args-gate.sh"
run_gate niri-validate-gate.sh "$root/testing/offline/niri-validate-gate.sh"
if [[ -n $banner_from ]]; then
    run_gate banner-cleanup-gate.sh "$root/testing/offline/banner-cleanup-gate.sh" --repo "$repo" --from-repo "$banner_from"
else
    echo 'SKIP: banner-cleanup-gate.sh needs --banner-from-repo (rc=77)'
    skips+=(banner-cleanup-gate.sh); ((skip_count+=1))
fi
# P-L23-011: these suites used to run only by hand. gitleaks-allowlist-test
# fails when gitleaks is missing (no silent skip here).
run_gate gitleaks-allowlist-test.py python3 "$root/testing/offline/gitleaks-allowlist-test.py"
run_gate ctrlc-test.py python3 "$root/testing/offline/ctrlc-test.py"
run_gate firstboot-secrets-test.py python3 "$root/testing/offline/firstboot-secrets-test.py"
run_gate lsblk-parse-test.sh bash "$root/testing/offline/lsblk-parse-test.sh"
run_gate firstboot-root-gate.sh "$root/testing/offline/firstboot-root-gate.sh"
run_gate firstboot-root-gate-negative "$root/testing/offline/firstboot-root-gate.sh" --negative
run_gate ipsec-default-gate.sh "$root/testing/offline/ipsec-default-gate.sh"
run_gate ipsec-default-gate-negative "$root/testing/offline/ipsec-default-gate.sh" --negative
run_gate ks-marker-test.sh bash "$root/testing/offline/ks-marker-test.sh" "$root"
run_gate integrity-migrate-test.sh bash "$root/testing/offline/integrity-migrate-test.sh" "$root"
if ! command -v podman >/dev/null 2>&1; then
    echo 'SKIP: install-upgrade-gate.sh needs podman on the host (run it directly: testing/offline/install-upgrade-gate.sh NEW_REPO PREV_REPO ROOT) (rc=77)'
    skips+=(install-upgrade-gate.sh); ((skip_count+=1))
elif [[ -n $prev ]]; then
    run_gate install-upgrade-gate.sh "$root/testing/offline/install-upgrade-gate.sh" "$repo" "$prev" "$root"
else
    echo 'SKIP: install-upgrade-gate.sh needs --prev-repo (rc=77)'
    skips+=(install-upgrade-gate.sh); ((skip_count+=1))
fi
run_gate docs-vault-test.sh bash "$root/testing/offline/docs-vault-test.sh"
# 0.3.2: first-boot Flathub installs (Obsidian, ADR 0021; Zen, ADR 0022) and the Firefox retirement.
run_gate flathub-obsidian-test.sh bash "$root/testing/offline/flathub-obsidian-test.sh"
run_gate flathub-zen-test.sh bash "$root/testing/offline/flathub-zen-test.sh"
# 0.3.2 Email Alerts: root helper, polkit, cis-apply relay rule (fake values only).
run_gate email-alerts-helper-test.sh bash "$root/testing/offline/email-alerts-helper-test.sh"
run_gate email-alerts-helper-test-nc bash "$root/testing/offline/email-alerts-helper-test.sh" --negative-control
# 0.3.0 item 7: helper shutdown + polkit stop rule (with a permissive-rule
# negative control) run inside the full update-center suite.
run_gate polkit-stop-rule-test.sh bash "$root/testing/offline/polkit-stop-rule-test.sh" "$root"
run_gate update-center-pytest env PYTHONPATH="$root/overlay/usr/share/avalonos-update-center" PYTHONDONTWRITEBYTECODE=1 python3 -m pytest -q -p no:cacheprovider "$root/testing/offline/update-center"
# 0.3.0 Phase B: always-on offline tests.
run_gate rofi-config-migrate-test.sh "$root/testing/offline/rofi-config-migrate-test.sh"
run_gate launcher-pane-gate.sh "$root/testing/offline/launcher-pane-gate.sh"
run_gate launcher-pane-gate-nc "$root/testing/offline/launcher-pane-gate.sh" --negative-control
run_gate nightlight-test.sh "$root/testing/offline/nightlight-test.sh"
run_gate nightlight-migrate-test.sh "$root/testing/offline/nightlight-migrate-test.sh"
run_gate firstboot-timezone-test.py python3 "$root/testing/offline/firstboot-timezone-test.py"
run_gate chrony-nist-test.sh "$root/testing/offline/chrony-nist-test.sh"
run_gate autotyper-static-test.sh "$root/testing/offline/autotyper-static-test.sh"
run_gate autoupdate-noreboot-gate.sh "$root/testing/offline/autoupdate-noreboot-gate.sh"
run_gate autoupdate-guard-test.sh "$root/testing/offline/autoupdate-guard-test.sh"
run_gate nvim-lsp-prep-checksum-test.sh "$root/testing/offline/nvim-lsp-prep-checksum-test.sh"
run_gate dnf5-sysimage-umask-gate.sh "$root/testing/offline/dnf5-sysimage-umask-gate.sh"
run_gate 'dnf5-sysimage-umask-gate.sh --negative-control' "$root/testing/offline/dnf5-sysimage-umask-gate.sh" --negative-control
run_gate screen-record-toggle-test.sh "$root/testing/offline/screen-record-toggle-test.sh"
# QA H-1: avalonos-rs must Require libglvnd-gles (GTK4 menus dlopen libGLESv2).
run_gate rs-runtime-deps-gate.sh "$root/testing/offline/rs-runtime-deps-gate.sh" --repo "$repo"
# QA M-2: screen-lock failures must reach the faillock tally (needs a root
# Fedora 44 gate container; uses a private tally directory and users).
run_gate faillock-screenlock-gate.sh "$root/testing/offline/faillock-screenlock-gate.sh"
# L-10/L-1: session teardown (shims only; no root, no systemd).
run_gate session-teardown-test.sh "$root/testing/offline/session-teardown-test.sh"
# Optional: need a built avalonos-autotyper binary / a root container with
# kernel-core installed (the SCAP machine platform) for the scan gate.
# --autotyper-bin is the SHIPPED binary (from the RPM, no test hooks);
# --autotyper-hooks-bin is the test-hooks build (autotyper-build-variants.sh,
# never shipped) for the hook-driven gates; --autotyper-oldffi-bin is the
# hooks build with the P-M6 FFI bug put back (negative control).
if [[ -n $autotyper_bin ]]; then
    if [[ -n $autotyper_hooks_bin ]]; then
        run_gate autotyper-release-hooks-gate.sh "$root/testing/offline/autotyper-release-hooks-gate.sh" --release-bin "$autotyper_bin" --hooks-bin "$autotyper_hooks_bin"
    else
        run_gate autotyper-release-hooks-gate.sh "$root/testing/offline/autotyper-release-hooks-gate.sh" --release-bin "$autotyper_bin"
    fi
fi
if [[ -z $autotyper_bin && -n $autotyper_hooks_bin ]]; then
    echo 'SKIP: autotyper-release-hooks-gate.sh needs --autotyper-bin (rc=77)'
    skips+=(autotyper-release-hooks-gate.sh); ((skip_count+=1))
fi
if [[ -n $autotyper_hooks_bin ]]; then
    run_gate autotyper-inject-gate.py python3 "$root/testing/offline/autotyper-inject-gate.py" --bin "$autotyper_hooks_bin"
    run_gate autotyper-evdev-gate.py python3 -B "$root/testing/offline/autotyper-evdev-gate.py" --bin "$autotyper_hooks_bin"
    run_gate autotyper-inject-negative-control python3 "$root/testing/offline/autotyper-inject-gate.py" --bin "$autotyper_hooks_bin" --negative-control
    run_gate autotyper-gate.sh "$root/testing/offline/autotyper-gate.sh" --bin "$autotyper_hooks_bin"
    run_gate autotyper-negative-control "$root/testing/offline/autotyper-gate.sh" --bin "$autotyper_hooks_bin" --negative-control
    # P-M6: production authorization against the REAL libsystemd (needs root in a container).
    logind_extra=()
    if [[ -n $autotyper_oldffi_bin ]]; then logind_extra=(--negative-bin "$autotyper_oldffi_bin"); fi
    if [[ -n $autotyper_prev_bin ]]; then logind_extra+=(--prev-bin "$autotyper_prev_bin"); fi
    run_gate autotyper-logind-gate.py python3 -B "$root/testing/offline/autotyper-logind-gate.py" --bin "$autotyper_hooks_bin" ${logind_extra[@]+"${logind_extra[@]}"}
    run_gate autotyper-logind-negative-control python3 -B "$root/testing/offline/autotyper-logind-gate.py" --bin "$autotyper_hooks_bin" --negative-control
elif [[ -n $autotyper_bin ]]; then
    failures+=("autotyper hook gates need --autotyper-hooks-bin")
else
    echo 'SKIP: autotyper gates need --autotyper-bin and --autotyper-hooks-bin (rc=77)'
    skips+=("autotyper gates (missing binaries)"); ((skip_count+=1))
fi
if (( cis_firstscan )); then
    run_gate cis-firstscan-gate.sh "$root/testing/offline/cis-firstscan-gate.sh"
    run_gate cis-firstscan-negative-control "$root/testing/offline/cis-firstscan-gate.sh" --negative-control
fi
# Every present parity gate runs with its negative control. Keep the four
# required component gates explicit so a missing integration never passes.
for gate in rust-parity-monitor-layout rust-parity-monitor-menu rust-parity-net-menu rust-parity-make-user rust-parity-update-center; do
    if [[ ! -f $root/testing/offline/$gate.sh ]]; then
        failures+=("$gate.sh missing")
    fi
done
shopt -s nullglob
parity_gates=("$root"/testing/offline/rust-parity-*.sh)
shopt -u nullglob
# The Update Center shell wrapper currently exits nonzero unconditionally in
# negative-control mode. Check its UI and backend controls individually until
# the component job fixes the wrapper; require the specific fixture failure.
update_center_negative_control() {
    local output rc=0
    python3 "$root/testing/offline/rust-parity-update-center.py" --negative-control || return 1
    output="$(mktemp)" || return 1
    python3 "$root/testing/offline/rust-parity-update-center-backend.py" --negative-control >"$output" 2>&1 || rc=$?
    cat "$output"
    if (( rc != 0 )) && grep -q '^FAIL 0:' "$output" && \
        grep -Eq '^[0-9]+ pass / 1 fail$' "$output" && ! grep -q '^ERROR ' "$output"; then
        rm -f "$output"
        echo 'PASS: Update Center backend negative control detected the perturbation'
        return 0
    fi
    rm -f "$output"
    echo 'FAIL: Update Center backend negative control was not isolated' >&2
    return 1
}
for gate in ${parity_gates[@]+"${parity_gates[@]}"}; do
    name="$(basename "$gate")"
    run_gate "$name" "$gate"
    if [[ $name == rust-parity-update-center.sh ]]; then
        run_gate "$name --negative-control" update_center_negative_control
    else
        run_gate "$name --negative-control" "$gate" --negative-control
    fi
done
run_gate pwquality-check-test.py python3 "$root/testing/offline/pwquality-check-test.py"
# This Python test deliberately exits nonzero after corrupting the policy.
# Require its specific assertion to fail, with no additional failures/errors.
pwquality_negative_control() {
    local output rc=0
    output="$(mktemp)" || return 1
    python3 "$root/testing/offline/pwquality-check-test.py" --negative-control HelperTests.test_minimum_above_eight >"$output" 2>&1 || rc=$?
    cat "$output"
    if (( rc != 0 )) && grep -q '^FAIL: test_minimum_above_eight ' "$output" && grep -q '^FAILED (failures=1)$' "$output"; then
        rm -f "$output"
        echo 'PASS: pwquality negative control detected the weakened policy'
        return 0
    fi
    rm -f "$output"
    echo 'FAIL: pwquality negative control did not isolate the expected failure' >&2
    return 1
}
run_gate 'pwquality-check-test.py --negative-control' pwquality_negative_control
# rust-net-menu-{lists,secrets,vpn}.py were retired at integration (Phase C):
# they spoke an early {"op": ...} protocol that the integrated net-menu-parity
# binary never had. Their cases are covered by rust-parity-net-menu (scripted
# nmcli/iwctl argv, 0600 passwd-file content, injection/EAP refusal) and by
# rust-net-menu-smoke (real binary, fake nmcli/iwctl/systemctl on PATH).
# The UI-decision driver explicitly skips when Cargo is unavailable; it builds
# offline against the Fedora registry (scripts/rust-offline-env.sh).
rc=0
( # shellcheck source=scripts/rust-offline-env.sh
  . "$root/scripts/rust-offline-env.sh" || exit $?
  python3 "$root/testing/offline/rust-net-menu-ui-decisions.py" ) || rc=$?
printf 'rust-net-menu-ui-decisions.py rc=%s\n' "$rc"
if (( rc == 77 )); then
    skips+=(rust-net-menu-ui-decisions.py); ((skip_count+=1))
elif (( rc != 0 )); then
    failures+=("rust-net-menu-ui-decisions.py (rc=$rc)")
fi
run_gate rust-no-unsafe "$root/testing/offline/rust-no-unsafe-gate.sh"
run_gate 'rust-no-unsafe --negative-control' "$root/testing/offline/rust-no-unsafe-gate.sh" --negative-control
run_gate cargo-deny-gate.sh "$root/testing/offline/cargo-deny-gate.sh"
run_gate rust-offline-build "$root/testing/offline/rust-offline-build-gate.sh"
# Smoke scripts may skip when their compositor/session is unavailable.
shopt -s nullglob
smokes=("$root"/testing/offline/rust-*-smoke.sh)
shopt -u nullglob
for smoke in rust-monitor-menu-smoke rust-net-menu-smoke rust-update-center-ui-smoke; do
    [[ -f $root/testing/offline/$smoke.sh ]] || failures+=("$smoke.sh missing")
done
if [[ -z ${smokes[*]-} ]]; then
    failures+=("Rust smoke scripts missing")
else
    for smoke in "${smokes[@]}"; do
        rc=0
        "$smoke" || rc=$?
        printf '%s rc=%s\n' "$(basename "$smoke")" "$rc"
        if (( rc == 77 )); then skips+=("$(basename "$smoke")"); ((skip_count+=1))
        elif (( rc != 0 )); then failures+=("$(basename "$smoke") (rc=$rc)")
        fi
    done
fi
printf 'Environment notes:\n'
printf '  audit-rules and autotyper-gate: unshare required; non-privileged containers may deny it (EPERM).\n'
printf '  autotyper-evdev and release-hooks: privileged container required; evdev needs a dev-mounted temp dir and /dev/uinput.\n'
printf '  autotyper-gate and its negative control: SYS_PTRACE (readable /proc/<pid>/mem); unprivileged containers typically skip.\n'
printf '  auditd-conf: full daemon gate passes on a VM with auditd.\n'
if (( skip_count )); then
    printf 'Skipped gates:\n'
    if (( release )); then
        printf '  %s: SKIP (fatal in --release)\n' "${skips[@]}"
    else
        printf '  %s\n' "${skips[@]}"
    fi
fi
if (( release && skip_count )); then
    failures+=("$skip_count skipped gate(s) fatal in --release")
fi
if [[ -n ${failures[*]-} ]]; then
    printf 'Failed gates:\n'
    printf '  %s\n' "${failures[@]}"
    exit 1
fi
# P-I50-011 / P-I55-011: the summary itself says what was not fully exercised.
notes=()
if (( ${#auditd_args[@]} )); then notes+=("auditd parse-only"); fi
if (( skip_count )); then notes+=("$skip_count gate(s) skipped"); fi
if [[ -z $autotyper_bin ]]; then notes+=("autotyper gate and negative control not run: no --autotyper-bin"); fi
if (( ! cis_firstscan )); then notes+=("CIS first scan and negative control not run: no --cis-firstscan"); fi
if (( ${#notes[@]} )); then
    printf 'All gates passed (%s).\n' "$(IFS=';'; printf '%s' "${notes[*]}" | sed 's/;/; /g')"
else
    printf 'All gates passed.\n'
fi
