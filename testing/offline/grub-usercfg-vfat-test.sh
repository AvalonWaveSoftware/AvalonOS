#!/bin/bash
# P-H2-011: 0600 must not be required on vfat; UEFI reads /boot/grub2/user.cfg.
# Live portion needs a loop device and mkfs.vfat (fedora:44). The tree checks
# always run.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ok=0 fail=0
pass() { echo "ok    $1"; ok=$((ok+1)); }
nok()  { echo "FAIL  $1"; fail=$((fail+1)); }

MU="$ROOT/overlay/usr/bin/avalonos-make-user"
# Product must not copy user.cfg to the ESP (comments may name the old path).
if grep -q 'GRUB_EFI_USER_CFG' "$MU"; then
    nok 'make-user has no GRUB_EFI_USER_CFG and grub_paths is only /boot/grub2/user.cfg'
elif grep -n 'grub_paths' -A6 "$MU" | grep -q 'EFI'; then
    nok 'make-user has no GRUB_EFI_USER_CFG and grub_paths is only /boot/grub2/user.cfg'
else
    pass 'make-user has no GRUB_EFI_USER_CFG and grub_paths is only /boot/grub2/user.cfg'
fi
grep -q 'GRUB_USER_CFG' "$MU" && grep -q '/boot/grub2/user.cfg' "$MU" \
    && pass 'make-user writes /boot/grub2/user.cfg' \
    || nok 'make-user writes /boot/grub2/user.cfg'

# Tree confirmation that UEFI GRUB reads /boot/grub2/user.cfg:
# the tailored datastream OCIL tells the admin to grep that path (not the ESP).
DS="$ROOT/packaging/rpm/scap-l2/ssg-avalonos-ds.xml"
if grep -q 'grep.*GRUB2_PASSWORD.* /boot/grub2/user.cfg' "$DS" \
        && grep -q 'ocil:ssg-grub2_uefi_password_question' "$DS"; then
    pass 'tree OCIL: UEFI grub password is checked in /boot/grub2/user.cfg'
else
    nok 'tree OCIL: UEFI grub password is checked in /boot/grub2/user.cfg'
fi

HASH='grub.pbkdf2.sha512.10000.ABCD.1234'
# Live vfat: mode 0600 is not honored, grub_ready must still succeed.
if ! command -v mkfs.vfat >/dev/null 2>&1 || ! command -v losetup >/dev/null 2>&1; then
    echo "SKIP  live vfat (mkfs.vfat/losetup not available)"
else
    T=$(mktemp -d)
    img=$T/esp.img
    mnt=$T/mnt
    mkdir -p "$mnt"
    dd if=/dev/zero of="$img" bs=1M count=8 status=none
    mkfs.vfat -F 32 -n ESP "$img" >/dev/null
    if ! LOOP=$(losetup --show -f "$img"); then
        echo "SKIP  live vfat (cannot attach loop device)"
        rm -rf "$T"
    elif ! mount -t vfat "$LOOP" "$mnt"; then
        echo "SKIP  live vfat (cannot mount; need privileges)"
        losetup -d "$LOOP" || true
        rm -rf "$T"
    else
        cfg=$mnt/user.cfg
        printf 'GRUB2_PASSWORD=%s\n' "$HASH" > "$cfg"
        chmod 0600 "$cfg" 2>/dev/null || true
        mode=$(stat -c '%a' "$cfg")
        echo "      vfat user.cfg mode after chmod 0600: $mode"
        if [ "$mode" != 600 ]; then
            pass "vfat does not honor chmod 0600 (reports $mode)"
        else
            # Some mounts may honor a fakery of 0600; still run grub_ready.
            pass "vfat chmod 0600 reported $mode (still exercised)"
        fi
        typ=$(findmnt -n -o FSTYPE "$mnt")
        [ "$typ" = vfat ] && pass "loop fstype is vfat" || nok "loop fstype is vfat (got $typ)"
        if ROOT="$ROOT" AVALONOS_GRUB_USER_CFG="$cfg" python3 - <<'PY'
import importlib.machinery, importlib.util, os, sys
from pathlib import Path
root = Path(os.environ["ROOT"])
loader = importlib.machinery.SourceFileLoader("firstboot", str(root / "overlay/usr/bin/avalonos-make-user"))
spec = importlib.util.spec_from_loader(loader.name, loader)
mu = importlib.util.module_from_spec(spec)
# Path is taken from AVALONOS_GRUB_USER_CFG at import.
loader.exec_module(mu)
cfg = os.environ["AVALONOS_GRUB_USER_CFG"]
print("fstype", mu._fstype(cfg), "mode_enforced", mu._mode_enforced(cfg), "ready", mu.grub_ready())
sys.exit(0 if (not mu._mode_enforced(cfg) and mu.grub_ready()) else 1)
PY
        then
            pass "grub_ready is true on vfat without a 0600 mode check"
        else
            nok "grub_ready is true on vfat without a 0600 mode check"
        fi
        umount "$mnt" || true
        losetup -d "$LOOP" || true
        rm -rf "$T"
    fi
fi

echo "grub-usercfg-vfat-test: $ok passed, $fail failed"
[ "$fail" -eq 0 ]
