#!/bin/bash
# AvalonOS erase-all %pre (inlined by scripts/render-kickstart.sh --erase-all,
# after the installer guard and after avalonos-storage-layout.sh).
# Used ONLY by /ks-erase-all.cfg ("AUTOMATIC INSTALL - ERASES ALL DISKS", VMs and
# testing). Non-interactive: the static zerombr + "clearpart --all --initlabel"
# in that kickstart wipe every disk; this script only decides WHERE the layout
# goes and writes /tmp/avalonos-storage.ks (%include'd by the kickstart):
#   target = largest eligible disk (ties by name): type disk, writable, not
#   removable/USB, not the installer medium, at least 32 GiB.
# No eligible disk: a clear message and a non-zero exit. %pre --erroronfail then
# aborts BEFORE any storage action, so every disk is left untouched.
# (installer_disks/list_disks mirror avalonos-diskpick.sh; partition-layout-test.sh
# checks that the installer_disks bodies stay identical.)
set -uo pipefail

OUT="${AVALONOS_STORAGE_OUT:-/tmp/avalonos-storage.ks}"
MIN_GIB=32   # must equal AV_MIN_DISK_GIB in avalonos-storage-layout.sh
BOOTARGS='rhgb quiet audit=1 audit_backlog_limit=8192'

cmdarg() {  # value of key=value on the kernel command line
    local tok toks
    read -r -a toks < /proc/cmdline
    for tok in "${toks[@]}"; do
        case "$tok" in "$1="*) printf '%s\n' "${tok#*=}"; return 0;; esac
    done
    return 1
}

installer_disks() {  # parent disks of the installer medium / mounted sources
    local label dev src out
    label="$(cmdarg inst.stage2 | sed -n 's/^hd:LABEL=\([^:]*\).*/\1/p')"
    label="${label//\\x20/ }"
    out=$(
        for dev in $( [ -n "$label" ] && blkid -L "$label" 2>/dev/null ) \
                   $(findmnt -rno SOURCE /run/install/repo 2>/dev/null) \
                   $(findmnt -rno SOURCE /run/install/sources 2>/dev/null) \
                   $(findmnt -rno SOURCE /run/install/ks 2>/dev/null); do
            case "$dev" in (/dev/*) ;; (*) continue;; esac
            src="$(av_lsblk_parent "$dev")" || exit 1
            printf '%s\n' "$src"
        done
    ) || return 1
    printf '%s\n' "$out" | sort -u
}

# "NAME SIZE_BYTES" of every eligible disk, one per line
eligible_disks() {
    local excl
    excl="$(installer_disks)" || return 1
    av_lsblk_eligible 0 "$excl" "$MIN_GIB" | awk '{print $1, $2}'
}

fail() {
    echo "avalonos-erase-all: $*" >&2
    { echo "AvalonOS installer: $*" > /dev/tty6; } 2>/dev/null || true
    exit 1
}

# largest first; ties broken by name.
# A lsblk failure must abort loudly, not look like "no suitable disk" (P-H1-011).
if ! list="$(eligible_disks)"; then
    fail "lsblk failed or could not resolve the installer medium (see messages above). No disk was touched."
fi
read -r target size < <(printf '%s\n' "$list" | sort -k2,2nr -k1,1 | head -1) || true
[ -n "${target:-}" ] || fail "no suitable disk (>= ${MIN_GIB} GiB, writable, not the installer medium, not removable/USB). No disk was touched."
fw=uefi; [ -d "${AVALONOS_SYS_EFI:-/sys/firmware/efi}" ] || fw=bios
d="${target#/dev/}"
layout="$(avalonos_layout "$d" "$size" "$fw")" || fail "cannot plan the partition layout on $target. No disk was touched."
{
    echo "# written by avalonos-erase-all-pre ($(date -u +%FT%TZ)); zerombr and clearpart --all are in the kickstart itself"
    printf '%s\n' "$layout"
    echo "bootloader --location=mbr --boot-drive=$d --timeout=5 --append=\"$BOOTARGS\""
} | av_write_storage_file || fail "cannot write the partition plan to $OUT (failed, empty or partial). No disk was touched."
echo "avalonos-erase-all: target=$target layout=$fw" >&2
exit 0
