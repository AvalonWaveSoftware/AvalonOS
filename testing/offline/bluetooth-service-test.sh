#!/usr/bin/env bash
# Bluetooth is masked by policy; bluez and blueman remain installed.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ks="${1:-$ROOT/kickstart/AvalonOS.ks}"
inc="${2:-$ROOT/kickstart/packages.inc}"
ok=0
fail=0
check() {
    local description="$1"; shift
    if "$@"; then
        echo "ok    $description"; ok=$((ok + 1))
    else
        echo "FAIL  $description"; fail=$((fail + 1))
    fi
}
no_enable() {
    ! grep -Eq '^[[:space:]]*systemctl[[:space:]]+enable[[:space:]]+([^#]*[[:space:]])?bluetooth([.]service|[.]target)?([[:space:]]|$)' "$ks"
}
has_mask() {
    grep -Eq "^[[:space:]]*systemctl[[:space:]]+mask[[:space:]]+([^#]*[[:space:]])?$1([[:space:]]|$)" "$ks"
}
mask_alias() {
    [[ -L "$1" && "$(readlink "$1")" == /dev/null ]]
}
check 'packages.inc lists bluez' grep -qx 'bluez' "$inc"
check 'packages.inc lists blueman' grep -qx 'blueman' "$inc"
check 'services --disabled includes bluetooth' grep -Eq '^services[[:space:]].*--disabled=[^[:space:]]*bluetooth([,[:space:]]|$)' "$ks"
check 'kickstart does not enable Bluetooth' no_enable
for unit in bluetooth.service bluetooth.target; do
    check "kickstart masks $unit" has_mask "${unit//./\\.}"
    check "overlay masks $unit" mask_alias "$ROOT/overlay/etc/systemd/system/$unit"
done
echo "bluetooth-service-test: $ok ok, $fail failed"
exit $(( fail == 0 ? 0 : 1 ))
