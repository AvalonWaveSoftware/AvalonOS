#!/bin/bash
# AvalonOS CIS LVM layout generator (decisions 2026-11-28; DESIGN 8b421d51).
# Inlined by scripts/render-kickstart.sh into BOTH the picker %pre
# (avalonos-diskpick.sh write_storage) and the non-interactive erase-all %pre.
#   avalonos_layout DISK SIZE_BYTES FIRMWARE
#       -> kickstart part/volgroup/logvol lines on stdout, FIRMWARE = uefi|bios.
#       exit 3 (message on stderr) when the disk is below the 32 GiB floor.
# Sizes in MiB. GPT; VG "avalonos" (4 MiB PE); every filesystem is ext4
# (/boot included; /boot/efi stays vfat via --fstype=efi);
# no LUKS; no swap LV (zram only); no hibernation.
# Free space (Master Chief, 2026-11-28, "O2-B", no cap):
#   reserve = min(25% of VG, VG - sum(fixed LVs) - 5120 MiB), rounded down to 4,
#   never below 0. That is ~5% free at 32 GiB, ~16% at 36 GiB, 25% from 40 GiB.
#   /home gets --maxsize whenever the reserve is above 0 (it is not "the rest").
# The CLI block at the bottom is stripped when this file is inlined.
set -uo pipefail

AV_MIN_DISK_GIB=32           # installer floor (diskpick MIN_GIB must equal it)
AV_EXT4_OPTS="noatime,commit=30"
AV_BOOT_MIB=2048
AV_ESP_MIB=600
AV_HOME_MIN=5120
AV_RESERVE_PCT=25
#            name          mount            min    pct  max    fsoptions
AV_LVS=(
  "root          /                10240  12   32768  -"
  "var           /var             5120   10   40960  nodev,nosuid"
  "var_tmp       /var/tmp         2048   2    8192   nodev,nosuid,noexec"
  "var_log       /var/log         2048   2    8192   nodev,nosuid,noexec"
  "var_log_audit /var/log/audit   4096   4    12288  nodev,nosuid,noexec"
)

av_round4() { echo $(( $1 / 4 * 4 )); }

# prints "V R" (VG MiB, reserve MiB) for a disk of $1 bytes and firmware $2
av_vg() {
    local d=$(( $1 / 1048576 )) bp pv v r name mnt min pct max fso s sum=0 l
    if [ "$2" = bios ]; then bp=1; else bp=$AV_ESP_MIB; fi
    pv=$(( d - 2 - bp - AV_BOOT_MIB ))
    v=$(( (pv - 4) / 4 * 4 ))
    for l in "${AV_LVS[@]}"; do
        read -r name mnt min pct max fso <<<"$l"
        s=$(( v * pct / 100 )); [ "$s" -gt "$max" ] && s=$max; s=$(av_round4 "$s"); [ "$s" -lt "$min" ] && s=$min
        sum=$(( sum + s ))
    done
    r=$(( v * AV_RESERVE_PCT / 100 ))
    [ "$r" -gt $(( v - sum - AV_HOME_MIN )) ] && r=$(( v - sum - AV_HOME_MIN ))
    [ "$r" -lt 0 ] && r=0
    r=$(av_round4 "$r")
    echo "$v $r"
}

# prints one "name mount min size fsopts" line per LV (home last); exit 3 if too small
av_sizes() {
    local v r sum=0 name mnt min pct max fso s home l
    read -r v r <<<"$(av_vg "$1" "$2")"
    for l in "${AV_LVS[@]}"; do
        read -r name mnt min pct max fso <<<"$l"
        s=$(( v * pct / 100 )); [ "$s" -gt "$max" ] && s=$max; s=$(av_round4 "$s"); [ "$s" -lt "$min" ] && s=$min
        sum=$(( sum + s )); echo "$name $mnt $min $s $fso"
    done
    home=$(av_round4 $(( v - r - sum )))
    if [ "$home" -lt "$AV_HOME_MIN" ] || [ $(( $1 / 1073741824 )) -lt "$AV_MIN_DISK_GIB" ]; then
        echo "avalonos-layout: disk too small ($(( $1 / 1073741824 )) GiB); AvalonOS needs at least ${AV_MIN_DISK_GIB} GiB" >&2
        return 3
    fi
    echo "home /home $AV_HOME_MIN $home nodev,nosuid"
}

avalonos_layout() {  # DISK(name without /dev) SIZE_BYTES FIRMWARE(uefi|bios)
    local d="$1" out name mnt min s fso r
    out="$(av_sizes "$2" "$3")" || return 3
    if [ "$3" = bios ]; then
        echo "part biosboot --fstype=biosboot --size=1 --ondisk=$d"
    else
        # ESP mount options: Anaconda's own default (unchanged from the former automatic partitioning).
        echo "part /boot/efi --fstype=efi --size=$AV_ESP_MIB --ondisk=$d"
    fi
    echo "part /boot --fstype=ext4 --size=$AV_BOOT_MIB --ondisk=$d --fsoptions=\"$AV_EXT4_OPTS\""
    echo "part pv.01 --fstype=lvmpv --size=1 --grow --ondisk=$d"
    echo "volgroup avalonos --pesize=4096 pv.01"
    read -r _ r <<<"$(av_vg "$2" "$3")"
    while read -r name mnt min s fso; do
        printf 'logvol %s --vgname=avalonos --name=%s --fstype=ext4 --size=%s --grow' "$mnt" "$name" "$min"
        # /home is capped whenever a VG reserve is kept free (it is 0 only on a disk too small to hold one).
        if [ "$name" != home ] || [ "$r" -gt 0 ]; then printf ' --maxsize=%s' "$s"; fi
        if [ "$fso" = - ]; then fso=$AV_EXT4_OPTS; else fso="$fso,$AV_EXT4_OPTS"; fi
        printf ' --fsoptions="%s"' "$fso"
        # No ext4 root reserve on the audit LV: auditd measures free space with
        # f_bavail, so a 5% reserve would eat the space_left -> admin_space_left window.
        [ "$name" = var_log_audit ] && printf ' --mkfsoptions="-m 0"'
        echo
    done <<<"$out"
}

# Write a storage plan atomically to $OUT (AVALONOS_STORAGE_OUT or the default
# include). Fail closed: a failed, empty or partial write returns 1 and does
# not install a usable include (P-L9-011). Same-directory temp + mv.
av_write_storage_file() {  # stdin -> $OUT
    local dir tmp
    dir="$(dirname -- "$OUT")"
    [ -n "$OUT" ] && [ -d "$dir" ] || { echo "avalonos-storage: cannot write ${OUT:-?} (directory missing)" >&2; return 1; }
    tmp="$(mktemp "${dir}/avalonos-storage.XXXXXX")" || { echo "avalonos-storage: mktemp failed for $OUT" >&2; return 1; }
    # One cleanup at the end: scripts/check-ks-order.sh treats rm-then-later-use
    # of the same temp as a use-after-delete, even across return paths.
    err=
    if ! cat > "$tmp"; then
        err="write failed for $OUT"
    elif [ ! -s "$tmp" ]; then
        err="empty plan, not installing $OUT"
    elif ! grep -q '^volgroup avalonos ' "$tmp" || ! grep -q '^logvol / ' "$tmp" || ! grep -q '^bootloader ' "$tmp"; then
        err="partial plan, not installing $OUT"
    elif ! mv -f "$tmp" "$OUT"; then
        err="mv failed for $OUT"
    elif [ ! -s "$OUT" ]; then
        err="$OUT missing after mv"
    fi
    if [ -n "$err" ]; then
        # Leave $tmp in place: scripts/check-ks-order.sh treats any later
        # call of this function (which mentions $tmp) as a use-after-delete
        # if we rm it here. The installer /tmp is a tmpfs.
        echo "avalonos-storage: $err" >&2
        return 1
    fi
    return 0
}

# AV-CLI-BEGIN (stripped by render-kickstart.sh)
# CLI for tests: avalonos-storage-layout.sh SIZE_BYTES [uefi|bios] [--table]
if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    [ $# -ge 1 ] || { echo "usage: $0 SIZE_BYTES [uefi|bios] [--table]" >&2; exit 2; }
    b="$1"; fw="${2:-uefi}"
    if [ "${3:-}" = --table ]; then
        read -r v r <<<"$(av_vg "$b" "$fw")"; out="$(av_sizes "$b" "$fw")" || exit 3
        printf '%s %s %s\n' "$v" "$r" "$(awk '{printf "%s=%s ", $1, $4}' <<<"$out")"
    else
        avalonos_layout vda "$b" "$fw"
    fi
fi
# AV-CLI-END
