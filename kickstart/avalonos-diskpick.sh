#!/bin/bash
# AvalonOS disk picker: kickstart %pre (inlined by scripts/render-kickstart.sh).
# Decision 2026-11-14 9:36 CT: the default boot entry stops and asks which disk;
# no countdown; nothing is erased without typing the disk name.
#
# Writes /tmp/avalonos-storage.ks (included by /ks.cfg) for ONE disk. It
# never erases all disks: that is only /ks-erase-all.cfg (its own menu entry).
# Optional kernel argument (typed by the user at the boot menu):
#   avalonos.disk=<dev>      preselect <dev> (vda, nvme0n1, /dev/disk/by-id/...).
#                            Checked like an interactive pick and STILL needs the
#                            typed confirmation (disk name, plus ERASE when it
#                            holds data or is removable). Removable/USB disks are
#                            refused unless avalonos.disk.allow-removable=1 is
#                            also given (and ERASE typed). Code Security P-L1.
# Never offered: the installer medium, read-only, removable/USB (unless U is
# pressed), loop/zram/optical devices, disks under MIN_GIB.
# ERASE is required for removable disks and for ANY disk that has a partition,
# a partition table, or any filesystem/RAID/swap signature (P-L2).
set -uo pipefail

OUT=/tmp/avalonos-storage.ks
MIN_GIB=32   # must equal AV_MIN_DISK_GIB in avalonos-storage-layout.sh (partition-layout-test.sh checks)
OUT="${AVALONOS_STORAGE_OUT:-$OUT}"
BOOTARGS='rhgb quiet audit=1 audit_backlog_limit=8192'
TTY=/dev/tty6

cmdarg() {  # value of key=value on the kernel command line
    local tok toks
    read -r -a toks < /proc/cmdline
    for tok in "${toks[@]}"; do
        case "$tok" in "$1="*) printf '%s\n' "${tok#*=}"; return 0;; esac
    done
    return 1
}

write_storage() {  # $1 = the confirmed /dev/... disk (exactly one)
    # avalonos_layout() comes from avalonos-storage-layout.sh, inlined above this
    # script by scripts/render-kickstart.sh. It exits 3 below the 32 GiB floor;
    # then NOTHING is written and %pre --erroronfail aborts before any storage action.
    local d="${1#/dev/}" size fw layout
    size="$(av_lsblk_one SIZE -d -b "/dev/$d")"
    case "$size" in ''|*[!0-9]*) echo "avalonos-diskpick: cannot read the size of $1" >&2; return 1;; esac
    fw=uefi; [ -d "${AVALONOS_SYS_EFI:-/sys/firmware/efi}" ] || fw=bios
    layout="$(avalonos_layout "$d" "$size" "$fw")" || return 1
    {
        echo "# written by avalonos-diskpick ($(date -u +%FT%TZ))"
        # Only the chosen disk is visible to the installer and cleared.
        echo "ignoredisk --only-use=$d"
        # Drive-scoped: clears ONLY $d (and ignoredisk hides every other disk).
        # The unscoped all-drives wipe exists only in /ks-erase-all.cfg.
        echo "clearpart --drives=$d --all --initlabel"
        # Explicit CIS LVM layout (replaces the former automatic partitioning).
        printf '%s\n' "$layout"
        echo "bootloader --location=mbr --boot-drive=$d --timeout=5 --append=\"$BOOTARGS\""
    } | av_write_storage_file || return 1
    echo "avalonos-diskpick: target=$1 layout=$fw" >&2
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

# Candidate disks: "NAME SIZE_BYTES RM TRAN" (one per line)
list_disks() {  # $1 = 1 to include removable/USB
    local excl
    excl="$(installer_disks)" || return 1
    av_lsblk_eligible "${1:-0}" "$excl" "$MIN_GIB"
}

# Does the disk hold anything at all? Partitions, a partition table, or any
# signature wipefs/blkid knows (filesystems, swap, RAID, ZFS, ...).
has_data() {  # $1 = disk
    local d="$1" types pttype fstype
    # If inspection fails, require the extra ERASE confirmation.
    types="$(av_lsblk_all TYPE "$d")" || return 0
    [[ "$types" == *part* ]] && return 0
    pttype="$(av_lsblk_one PTTYPE -d "$d")" || return 0
    [ -n "$pttype" ] && return 0
    fstype="$(av_lsblk_all FSTYPE "$d")" || return 0
    [ -n "$(printf '%s' "$fstype" | tr -d ' \n')" ] && return 0
    [ -n "$(wipefs -n -o TYPE --noheadings "$d" 2>/dev/null)" ] && return 0
    return 1
}

describe() {  # one-line contents warning for a disk
    local d="$1" fs warn=""
    fs="$(av_lsblk_all FSTYPE "$d" | sort -u | tr '\n' ' ')"
    case "$fs" in *ntfs*|*BitLocker*) warn="$warn WINDOWS/NTFS";; esac
    case "$fs" in *vfat*|*exfat*|*" fat"*|fat*|*msdos*) warn="$warn FAT/EXFAT";; esac
    case "$fs" in *hfs*|*apfs*) warn="$warn APPLE(HFS+/APFS)";; esac
    case "$fs" in *swap*) warn="$warn SWAP";; esac
    case "$fs" in *crypto_LUKS*) warn="$warn LUKS";; esac
    case "$fs" in *LVM2_member*) warn="$warn LVM";; esac
    case "$fs" in *linux_raid_member*|*zfs_member*) warn="$warn RAID/ZFS";; esac
    case "$fs" in *ext2*|*ext3*|*ext4*|*xfs*|*btrfs*|*f2fs*) warn="$warn LINUX";; esac
    if [ -z "$warn" ] && has_data "$d"; then warn=" DATA (partitions or signatures)"; fi
    printf '%s partitions; filesystems: %s%s' \
        "$(av_lsblk_all TYPE "$d" | grep -c part)" "${fs:-none}" "${warn:+  !! contains:$warn}"
}

# Ask for the typed confirmation. 0 = confirmed. Runs on the TTY.
confirm_disk() {  # name size rm tran
    local name="$1" size="$2" rm="$3" tran="$4" c1 c2
    echo
    echo "  ALL DATA on $name ($((size / 1073741824)) GiB, $(av_lsblk_one MODEL -d "$name")) WILL BE ERASED."
    if [ "$rm" = 1 ] || [ "$tran" = usb ]; then echo "  !! REMOVABLE / USB device"; fi
    echo "  $(describe "$name")"
    printf '  Type the disk name to confirm (%s), anything else goes back: ' "${name#/dev/}"
    read -r c1 || return 1
    [ "$c1" = "${name#/dev/}" ] || return 1
    if describe "$name" | grep -q '!!' || has_data "$name" || [ "$rm" = 1 ] || [ "$tran" = usb ]; then
        printf '  This disk has existing data or is removable. Type ERASE to continue: '
        read -r c2 || return 1
        [ "$c2" = ERASE ] || return 1
    fi
    return 0
}

valid_target() {  # resolve and check a requested disk; prints /dev/name
    local want="$1" real
    case "$want" in /dev/*) ;; *) want="/dev/$want";; esac
    real="$(readlink -f "$want" 2>/dev/null)" || return 1
    [ -b "$real" ] || return 1
    names="$(list_disks 1)" || return 1
    printf '%s\n' "$names" | awk '{print $1}' | grep -Fqx -- "$real" || return 1
    echo "$real"
}

# ---- the picker runs on tty6 ---------------------------------------------------
# shellcheck disable=SC2094  # a TTY is read and written on purpose
exec <"$TTY" >"$TTY" 2>&1
chvt 6 2>/dev/null || true

# ---- avalonos.disk= preselection: still confirmed by typing (P-L1) -------------
if req="$(cmdarg avalonos.disk)"; then
    allow_rm=0; [ "$(cmdarg avalonos.disk.allow-removable || true)" = 1 ] && allow_rm=1
    if ! tgt="$(valid_target "$req")"; then
        echo "  avalonos.disk=$req is not an eligible disk; choose one below."
    elif cand="$(list_disks "$allow_rm")" && line="$(printf '%s\n' "$cand" | awk -v t="$tgt" '$1 == t')" && [ -n "$line" ]; then
        read -r name size rm tran <<<"$line"
        echo "=================== AvalonOS installer: confirm the target disk =================="
        echo "  Preselected by avalonos.disk=$req"
        if confirm_disk "$name" "$size" "$rm" "$tran"; then
            write_storage "$name" || { echo "  Cannot plan the partition layout on $name (see above). Nothing was written."; sleep 5; exit 1; }
            echo "  Partition plan written for $name. Opening installer setup..."
            sleep 2; chvt 1 2>/dev/null || true; exit 0
        fi
        echo "  Not confirmed; choose a disk below."
    else
        echo "  avalonos.disk=$req is removable/USB: refused (add avalonos.disk.allow-removable=1"
        echo "  to allow it, or press U below). Choose a disk below."
    fi
    sleep 3
fi

# ---- interactive picker ----------------------------------------------------------
show_usb=0
while :; do
    clear 2>/dev/null || printf '\033c'
    echo "=================== AvalonOS installer: choose the target disk ==================="
    echo
    if ! cand="$(list_disks "$show_usb")"; then
        echo "  lsblk failed; cannot inventory disks (see messages above). Nothing was written."
        echo
        mapfile -t disks < /dev/null
    else
    mapfile -t disks <<< "$cand"
    if [ "${#disks[@]}" -eq 0 ] || [ -z "${disks[0]:-}" ]; then
        disks=()
        echo "  No suitable disk found (>= ${MIN_GIB} GiB, writable, not the installer medium"
        [ "$show_usb" = 1 ] || echo "  and not removable/USB; press U to include those)."
        echo
    else
        i=0
        for line in "${disks[@]}"; do
            i=$((i + 1))
            read -r name size rm tran <<<"$line"
            printf '  %d) %-14s %6s GiB  %-5s %s %s\n' "$i" "$name" "$((size / 1073741824))" "$tran" \
                "$(av_lsblk_one MODEL -d "$name")" "$(av_lsblk_one SERIAL -d "$name")"
            if [ "$rm" = 1 ] || [ "$tran" = usb ]; then echo "     !! REMOVABLE / USB device"; fi
            echo "     $(describe "$name")"
        done
        echo
    fi
    fi
    echo "  The chosen disk is ERASED completely. Other disks are not touched."
    printf '  Disk number, R = rescan, U = %s removable/USB, Q = quit and power off: ' \
        "$([ "$show_usb" = 1 ] && echo hide || echo show)"
    read -r ans || ans=Q
    case "$ans" in
        [Qq]) echo; echo "  Powering off. Nothing was written."; sleep 2; poweroff -f; exit 1;;
        [Rr]) continue;;
        [Uu]) show_usb=$((1 - show_usb)); continue;;
        ''|*[!0-9]*) continue;;
    esac
    [ "$ans" -ge 1 ] && [ "$ans" -le "${#disks[@]}" ] || continue
    read -r name size rm tran <<<"${disks[$((ans - 1))]}"
    confirm_disk "$name" "$size" "$rm" "$tran" || continue
    write_storage "$name" || { echo "  Cannot plan the partition layout on $name (see above). Nothing was written."; sleep 5; exit 1; }
    echo "  Partition plan written for $name. Opening installer setup..."
    sleep 2
    break
done
chvt 1 2>/dev/null || true
exit 0
