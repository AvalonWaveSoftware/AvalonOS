#!/bin/bash
# lsblk KEY="value" parser for installer disk selection.
# An empty TRAN (virtio-scsi) must not shift columns. Prefer lsblk -P over
# whitespace-split `lsblk -o NAME,SIZE,RO,RM,TRAN,TYPE`. No jq, no eval.
# Inlined into both %pre scripts by scripts/render-kickstart.sh.
#
# P-H1-011: do not pass -r with -P (mutually exclusive on util-linux 2.41).
# Check lsblk's exit status and surface stderr; a failed lsblk must not be
# treated as an empty inventory ("no suitable disk").

# Value of KEY="..." from one lsblk -P line. Empty if the key is missing or
# the value is empty. Values are not eval'd.
av_lsblk_field() {
    local line=$1 key=$2 rest
    case "$line" in
        *"${key}=\""*) ;;
        *) return 0 ;;
    esac
    rest="${line#*"${key}=\""}"
    printf '%s' "${rest%%\"*}"
}

# 0 if the -P line contains KEY="..."; 1 if the key is absent (empty value still counts as present).
av_lsblk_has_key() {
    case "$1" in
        *"${2}=\""*) return 0 ;;
    esac
    return 1
}

# Parse one lsblk -P line into av_name av_size av_ro av_rm av_tran av_type.
av_lsblk_parse() {
    local line=$1
    av_name=$(av_lsblk_field "$line" NAME)
    av_size=$(av_lsblk_field "$line" SIZE)
    av_ro=$(av_lsblk_field "$line" RO)
    av_rm=$(av_lsblk_field "$line" RM)
    av_tran=$(av_lsblk_field "$line" TRAN)
    av_type=$(av_lsblk_field "$line" TYPE)
}

# Run lsblk -P with the given output columns and extra args; print raw lines.
# Usage: av_lsblk_p COLUMNS [lsblk-args...]
# -P and -r must not be combined (util-linux 2.41: mutually exclusive).
# stderr is not discarded: Anaconda %pre logs it. Non-zero lsblk is an error.
av_lsblk_p() {
    local cols=$1 rc
    shift
    lsblk -P -b -p -n -o "$cols" "$@"
    rc=$?
    if [ "$rc" -ne 0 ]; then
        echo "avalonos-lsblk: lsblk failed (exit $rc); cannot inventory block devices" >&2
        return "$rc"
    fi
    return 0
}

# First value of KEY from `lsblk -P ... -o KEY [args]`.
# Returns 1 if lsblk failed (distinct from an empty value).
av_lsblk_one() {
    local key=$1
    shift
    local line out
    out=$(av_lsblk_p "$key" "$@") || return 1
    line=${out%%$'\n'*}
    av_lsblk_field "$line" "$key"
}

# All values of KEY, one per line (e.g. TYPE of a disk and its partitions).
av_lsblk_all() {
    local key=$1 line out
    shift
    out=$(av_lsblk_p "$key" "$@") || return 1
    while IFS= read -r line || [ -n "$line" ]; do
        [ -n "$line" ] || continue
        av_lsblk_field "$line" "$key"
        printf '\n'
    done <<<"$out"
}

# Parent disk of a block device (installer-medium exclusion).
# With lsblk -p, PKNAME is already a path (/dev/sdX). Do not prefix /dev/ again
# (P-M1-011). If PKNAME is a bare name, prefix /dev/. If PKNAME is empty the
# device is treated as its own parent (already a disk). Abort if lsblk fails
# or the result cannot be resolved to a /dev/ path.
av_lsblk_parent() {
    local dev=$1 src parent
    case "$dev" in
        /dev/*) ;;
        *)
            echo "avalonos-lsblk: installer source is not a /dev/ path: $dev" >&2
            return 1
            ;;
    esac
    src=$(av_lsblk_one PKNAME -d "$dev") || return 1
    if [ -n "$src" ]; then
        case "$src" in
            /dev/*) parent=$src ;;
            *) parent="/dev/$src" ;;
        esac
    else
        parent=$dev
    fi
    case "$parent" in
        /dev/*)
            printf '%s\n' "$parent"
            return 0
            ;;
    esac
    echo "avalonos-lsblk: cannot resolve installer source $dev" >&2
    return 1
}

# Is this a disk name we never treat as an install target?
av_lsblk_skip_name() {
    case "$1" in
        /dev/loop*|/dev/zram*|/dev/ram*|/dev/sr*|/dev/fd*|/dev/nbd*) return 0 ;;
    esac
    return 1
}

# Eligible install disks as "NAME SIZE_BYTES RM TRAN".
# $1 = 1 to include removable/USB (picker "show USB"); otherwise skip them.
# $2 = optional newline-separated list of excluded names (installer medium).
# $3 = minimum size in GiB (default 32).
# Returns 1 if lsblk failed or a record is missing a requested key (callers
# must not report that as "no suitable disk").
av_lsblk_eligible() {
    local allow_rm=${1:-0} excl=${2:-} min_gib=${3:-32}
    local line min_bytes out missing
    min_bytes=$((min_gib * 1024 * 1024 * 1024))
    out=$(av_lsblk_p NAME,SIZE,RO,RM,TRAN,TYPE -d) || return 1
    while IFS= read -r line || [ -n "$line" ]; do
        [ -n "$line" ] || continue
        missing=
        for k in NAME SIZE RO RM TRAN TYPE; do
            if ! av_lsblk_has_key "$line" "$k"; then
                missing=$k
                break
            fi
        done
        if [ -n "$missing" ]; then
            echo "avalonos-lsblk: malformed lsblk record (missing $missing): $line" >&2
            return 1
        fi
        av_lsblk_parse "$line"
        [ "$av_type" = disk ] || continue
        av_lsblk_skip_name "$av_name" && continue
        [ "$av_ro" = 0 ] || continue
        [ -n "$av_size" ] || continue
        case "$av_size" in *[!0-9]*) continue ;; esac
        [ "$av_size" -ge "$min_bytes" ] || continue
        if [ -n "$excl" ] && grep -Fqx "$av_name" <<<"$excl"; then continue; fi
        if [ "$allow_rm" != 1 ] && { [ "$av_rm" = 1 ] || [ "$av_tran" = usb ]; }; then
            continue
        fi
        printf '%s %s %s %s\n' "$av_name" "$av_size" "$av_rm" "${av_tran:--}"
    done <<<"$out"
}
