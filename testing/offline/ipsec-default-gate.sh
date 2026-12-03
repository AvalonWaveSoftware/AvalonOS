#!/usr/bin/env bash
# 0.3.0-a2: ipsec.service must not be enabled by default. Packages stay.
# --negative plants an enable in a copy of the preset and must fail.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
mode=
case ${1:-} in
    --negative) mode=negative ;;
    '') ;;
    *) echo "usage: $0 [--negative]" >&2; exit 2 ;;
esac

work=
cleanup() { if [[ -n ${work:-} ]]; then rm -rf -- "$work"; fi; }
trap cleanup EXIT

preset="$ROOT/packaging/rpm/80-avalonos.preset"
ks="$ROOT/kickstart/AvalonOS.ks"
spec="$ROOT/packaging/rpm/avalonos.spec"
inc="$ROOT/kickstart/packages.inc"

if [[ $mode == negative ]]; then
    work=$(mktemp -d)
    cp -- "$preset" "$work/80-avalonos.preset"
    # Plant the old policy: fail the gate if it would accept "enable".
    if grep -qx 'disable ipsec.service' "$work/80-avalonos.preset"; then
        sed -i 's/^disable ipsec.service$/enable ipsec.service/' "$work/80-avalonos.preset"
    else
        printf 'enable ipsec.service\n' >> "$work/80-avalonos.preset"
    fi
    preset="$work/80-avalonos.preset"
fi

ok=0; fail=0
check() {
    local d="$1"; shift
    if "$@"; then echo "ok    $d"; ok=$((ok+1))
    else echo "FAIL  $d"; fail=$((fail+1)); fi
}

check "preset disables ipsec.service" grep -qx 'disable ipsec.service' "$preset"
check "preset does not enable ipsec.service" sh -c '! grep -qx "enable ipsec.service" "$0"' "$preset"
check "kickstart does not enable ipsec.service" sh -c '! grep -Eq "^[[:space:]]*systemctl[[:space:]]+enable[[:space:]]+ipsec([.]service)?([[:space:]]|$)" "$0"' "$ks"
check "spec does not %systemd_post ipsec.service" sh -c '! grep -q "%systemd_post ipsec.service" "$0"' "$spec"
check "spec does not systemctl enable ipsec" sh -c '! grep -q "systemctl enable ipsec" "$0"' "$spec"
check "firstboot %pre records old preset enable" grep -q 'ipsec-preset-was-enabled' "$spec"
check "firstboot %post disables only when stamp and enabled" grep -q 'systemctl disable ipsec.service' "$spec"
check "packages.inc keeps libreswan" grep -qx 'libreswan' "$inc"
check "packages.inc keeps NetworkManager-libreswan" grep -qx 'NetworkManager-libreswan' "$inc"
check "spec Requires libreswan" grep -q '^Requires:[[:space:]]*libreswan$' "$spec"
check "spec Requires NetworkManager-libreswan" grep -q '^Requires:[[:space:]]*NetworkManager-libreswan$' "$spec"
check "spec %files network does not list tmpfiles" sh -c '! grep -q tmpfilesdir/avalonos-ipsec "$0"' "$spec"
if [ -e "$ROOT/overlay/usr/lib/tmpfiles.d/avalonos-ipsec.conf" ]; then
    echo "FAIL  tmpfiles.d/avalonos-ipsec.conf must not ship"; fail=$((fail+1))
else
    echo "ok    no ipsec tmpfiles.d link"; ok=$((ok+1))
fi
if find "$ROOT/overlay" -type l | grep -E 'ipsec|tmpfiles' >/dev/null; then
    echo "FAIL  overlay has an ipsec or tmpfiles symlink"; fail=$((fail+1))
    find "$ROOT/overlay" -type l | grep -E 'ipsec|tmpfiles' || true
else
    echo "ok    no ipsec tmpfiles/wants symlink"; ok=$((ok+1))
fi

echo "ipsec-default-gate: $ok ok, $fail failed"
if [[ $mode == negative ]]; then
    if (( fail != 0 )); then
        echo 'NEGATIVE CONTROL: gate failed as expected'
        exit 0
    fi
    echo 'NEGATIVE CONTROL BROKEN: gate passed on a preset that enables ipsec'
    exit 1
fi
[ "$fail" -eq 0 ]
