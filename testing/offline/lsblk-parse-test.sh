#!/bin/bash
# Offline fixtures for the installer lsblk -P parser (empty TRAN must not shift).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
HELPER="$ROOT/kickstart/avalonos-lsblk.sh"
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
ok=0 fail=0
pass() { echo "ok    $1"; ok=$((ok+1)); }
nok()  { echo "FAIL  $1"; fail=$((fail+1)); }

# shellcheck source=kickstart/avalonos-lsblk.sh
# The helper is sourced after PATH has the stub.
cat > "$T/lsblk" <<'STUB'
#!/bin/bash
# Honour -P inventory and single-column queries from a -P fixture file.
fix="${AV_LSBLK_FIXTURE:-}"
[ -n "$fix" ] || exit 0
# columns after -o
cols=""
args=("$@")
for ((i=0;i<${#args[@]};i++)); do
    case "${args[$i]}" in
        -o|--output) cols="${args[$((i+1))]}"; break ;;
        -o*) cols="${args[$i]#-o}" ;;
    esac
done
# Filter to requested keys, keep -P form.
while IFS= read -r line || [ -n "$line" ]; do
    [ -n "$line" ] || continue
    case "$line" in \#*) continue ;; esac
    if [ -z "$cols" ]; then
        printf '%s\n' "$line"
        continue
    fi
    out=""
    IFS=',' read -r -a keys <<<"$cols"
    for k in "${keys[@]}"; do
        rest="${line#*"${k}=\""}"
        if [ "$rest" = "$line" ]; then
            val=""
        else
            val="${rest%%\"*}"
        fi
        out="${out}${out:+ }${k}=\"${val}\""
    done
    printf '%s\n' "$out"
done < "$fix"
STUB
chmod +x "$T/lsblk"
PATH="$T:$PATH"
# shellcheck disable=SC1090
. "$HELPER"

assert_has() {  # needle file msg
    grep -q "$1" "$2" && pass "$3" || nok "$3"
}
assert_not() {
    grep -q "$1" "$2" && nok "$3" || pass "$3"
}

# --- field parser unit cases ---
line='NAME="/dev/sda" SIZE="42949672960" RO="0" RM="0" TRAN="" TYPE="disk"'
[ "$(av_lsblk_field "$line" NAME)" = /dev/sda ] && pass 'field NAME' || nok 'field NAME'
[ "$(av_lsblk_field "$line" SIZE)" = 42949672960 ] && pass 'field SIZE' || nok 'field SIZE'
[ "$(av_lsblk_field "$line" TRAN)" = "" ] && pass 'field empty TRAN' || nok 'field empty TRAN'
[ "$(av_lsblk_field "$line" TYPE)" = disk ] && pass 'field TYPE after empty TRAN' || nok 'field TYPE after empty TRAN'
av_lsblk_parse "$line"
[ "$av_name" = /dev/sda ] && [ "$av_size" = 42949672960 ] && [ "$av_ro" = 0 ] && \
  [ "$av_rm" = 0 ] && [ -z "$av_tran" ] && [ "$av_type" = disk ] && \
  pass 'parse empty TRAN does not shift' || nok 'parse empty TRAN does not shift'

# odd names
odd='NAME="/dev/cciss/c0d0" SIZE="64424509440" RO="0" RM="0" TRAN="sata" TYPE="disk"'
[ "$(av_lsblk_field "$odd" NAME)" = /dev/cciss/c0d0 ] && pass 'field cciss name' || nok 'field cciss name'
odd='NAME="/dev/disk/by-id/scsi-0QEMU_QEMU_HARDDISK_drive-scsi0" SIZE="64424509440" RO="0" RM="0" TRAN="" TYPE="disk"'
[ "$(av_lsblk_field "$odd" NAME)" = /dev/disk/by-id/scsi-0QEMU_QEMU_HARDDISK_drive-scsi0 ] && pass 'field by-id name' || nok 'field by-id name'
odd='NAME="/dev/foo.bar+baz" SIZE="64424509440" RO="0" RM="0" TRAN="nvme" TYPE="disk"'
[ "$(av_lsblk_field "$odd" NAME)" = /dev/foo.bar+baz ] && pass 'field name with dot and plus' || nok 'field name with dot and plus'

# --- inventory fixtures ---
cat > "$T/inventory.p" <<'INV'
NAME="/dev/sda" SIZE="107374182400" RO="0" RM="0" TRAN="sata" TYPE="disk"
NAME="/dev/nvme0n1" SIZE="512110190592" RO="0" RM="0" TRAN="nvme" TYPE="disk"
NAME="/dev/sdb" SIZE="42949672960" RO="0" RM="0" TRAN="" TYPE="disk"
NAME="/dev/sdc" SIZE="64424509440" RO="0" RM="1" TRAN="usb" TYPE="disk"
NAME="/dev/sdd" SIZE="107374182400" RO="1" RM="0" TRAN="sata" TYPE="disk"
NAME="/dev/loop0" SIZE="107374182400" RO="0" RM="0" TRAN="" TYPE="loop"
NAME="/dev/sr0" SIZE="1073741824" RO="0" RM="1" TRAN="sata" TYPE="rom"
NAME="/dev/cciss/c0d0" SIZE="64424509440" RO="0" RM="0" TRAN="sata" TYPE="disk"
NAME="/dev/foo.bar+baz" SIZE="68719476736" RO="0" RM="0" TRAN="virtio" TYPE="disk"
NAME="/dev/disk/by-id/scsi-0QEMU_QEMU_HARDDISK_drive-scsi0" SIZE="75161927680" RO="0" RM="0" TRAN="" TYPE="disk"
NAME="/dev/tiny" SIZE="21474836480" RO="0" RM="0" TRAN="sata" TYPE="disk"
INV
export AV_LSBLK_FIXTURE="$T/inventory.p"
MIN_GIB=32
av_lsblk_eligible 0 "" 32 | awk '{print $1}' | sort > "$T/elig"
av_lsblk_eligible 1 "" 32 | awk '{print $1}' | sort > "$T/elig_usb"

assert_has '^/dev/sdb$' "$T/elig" 'empty TRAN virtio-scsi is eligible'
assert_has '^/dev/nvme0n1$' "$T/elig" 'nvme is eligible'
assert_has '^/dev/sda$' "$T/elig" 'sata is eligible'
assert_not '^/dev/sdc$' "$T/elig" 'usb removable excluded by default'
assert_has '^/dev/sdc$' "$T/elig_usb" 'usb removable included when allowed'
assert_not '^/dev/sdd$' "$T/elig" 'read-only excluded'
assert_not '^/dev/loop0$' "$T/elig" 'loop excluded'
assert_not '^/dev/sr0$' "$T/elig" 'rom excluded'
assert_not '^/dev/tiny$' "$T/elig" 'under 32 GiB excluded'
assert_has '^/dev/cciss/c0d0$' "$T/elig" 'cciss odd name eligible'
assert_has '^/dev/foo.bar+baz$' "$T/elig" 'dot-plus name eligible'
assert_has '^/dev/disk/by-id/scsi-0QEMU_QEMU_HARDDISK_drive-scsi0$' "$T/elig" 'by-id empty TRAN eligible'
# Installer parent exclusion is a literal name match.
av_lsblk_eligible 0 '/dev/sda' 32 | awk '{print $1}' | sort > "$T/elig_excl"
assert_not '^/dev/sda$' "$T/elig_excl" 'installer parent /dev/sda excluded'
assert_has '^/dev/sdb$' "$T/elig_excl" 'other disks remain after excluding installer parent'
# Disk names are literals, not regular expressions: the dot must not match x.
cat > "$T/exclusion-literal.p" <<'INV'
NAME="/dev/foo.bar" SIZE="68719476736" RO="0" RM="0" TRAN="" TYPE="disk"
NAME="/dev/fooxbar" SIZE="68719476736" RO="0" RM="0" TRAN="" TYPE="disk"
INV
export AV_LSBLK_FIXTURE="$T/exclusion-literal.p"
av_lsblk_eligible 0 '/dev/fooxbar' 32 > "$T/elig_literal"
assert_has '^/dev/foo[.]bar ' "$T/elig_literal" 'exclusion matches disk names literally'
assert_not '^/dev/fooxbar ' "$T/elig_literal" 'literal installer parent remains excluded'

# whitespace-split of the same virtio-scsi line must be shown to fail TYPE
bad='/dev/sdb 42949672960 0 0  disk'
# 5 fields after empty TRAN collapse: name size ro rm type(misread as empty or "disk" in last?)
# Classic: read name size ro rm tran type  -> type empty, tran="disk"
# Demonstrate the bug is what we fixed, not that we still use that parser.
set +e
read -r name size ro rm tran type <<<"NAME_SIZE_BUG 42949672960 0 0  disk"
# A constructed whitespace line with a missing TRAN column:
read -r name size ro rm tran type <<<" /dev/sdb 42949672960 0 0  disk"
# actually: "/dev/sdb 42949672960 0 0  disk" has two spaces before disk?
# Real lsblk unquoted empty TRAN is: /dev/sdb 42949672960 0 0  disk
# (two spaces). read still assigns type=disk if there's a leftover?
# IFS default: consecutive spaces collapse! So type=disk still works with two spaces...
# The actual bug is one empty field with NO extra space when using default output?
# QA said: empty TRAN collapses columns so TYPE is empty.
# That's when there's no placeholder at all: /dev/sdb 42949672960 0 0 disk
# 5 tokens: name, size, ro, rm, tran=disk, type=empty
read -r name size ro rm tran type <<<$'/dev/sdb 42949672960 0 0 disk'
set -e
[ -z "${type:-}" ] && [ "$tran" = disk ] && pass 'whitespace split still loses TYPE on empty TRAN' \
    || nok "whitespace split still loses TYPE (tran=$tran type=${type:-empty})"

# consumers no longer use the whitespace split
if grep -E 'lsblk -[^\n]*NAME,SIZE,RO,RM,TRAN,TYPE' "$ROOT/kickstart/avalonos-diskpick.sh" "$ROOT/kickstart/avalonos-erase-all-pre.sh" | grep -v 'lsblk -P'; then
    nok 'consumers no longer whitespace-split the inventory'
else
    # specifically no `while read -r name size ro rm tran type`
    if grep -n 'read -r name size ro rm tran type' "$ROOT/kickstart/avalonos-diskpick.sh" "$ROOT/kickstart/avalonos-erase-all-pre.sh"; then
        nok 'consumers no longer whitespace-split the inventory'
    else
        pass 'consumers no longer whitespace-split the inventory'
    fi
fi
grep -q 'av_lsblk_eligible' "$ROOT/kickstart/avalonos-diskpick.sh" \
    && grep -q 'av_lsblk_eligible' "$ROOT/kickstart/avalonos-erase-all-pre.sh" \
    && pass 'both consumers call av_lsblk_eligible' \
    || nok 'both consumers call av_lsblk_eligible'

# P-H1-011: the helper must not pass -r with -P.
if grep -E 'lsblk[[:space:]].*-P' "$HELPER" | grep -q -- '-r'; then
    nok 'av_lsblk_p does not combine -P and -r'
else
    pass 'av_lsblk_p does not combine -P and -r'
fi

# P-M1-011: with -p, PKNAME is already /dev/sdX; do not prefix /dev/ again.
cat > "$T/pkname.p" <<'INV'
NAME="/dev/sda1" PKNAME="/dev/sda" TYPE="part"
NAME="/dev/sda" PKNAME="" TYPE="disk"
INV
export AV_LSBLK_FIXTURE="$T/pkname.p"
parent=$(av_lsblk_parent /dev/sda1) || parent=FAIL
[ "$parent" = /dev/sda ] && pass 'P-M1 parent of /dev/sda1 is /dev/sda (not /dev//dev/sda)' \
    || nok "P-M1 parent of /dev/sda1 is /dev/sda (got $parent)"
# bare PKNAME still gets /dev/ prefixed
cat > "$T/pkname-bare.p" <<'INV'
NAME="/dev/sda1" PKNAME="sda" TYPE="part"
INV
export AV_LSBLK_FIXTURE="$T/pkname-bare.p"
parent=$(av_lsblk_parent /dev/sda1) || parent=FAIL
[ "$parent" = /dev/sda ] && pass 'P-M1 bare PKNAME=sda becomes /dev/sda' \
    || nok "P-M1 bare PKNAME=sda becomes /dev/sda (got $parent)"

# P-H1-011: a failing lsblk is an error, not an empty inventory.
cat > "$T/lsblk-fail" <<'STUB'
#!/bin/bash
echo "lsblk: simulated failure" >&2
exit 1
STUB
chmod +x "$T/lsblk-fail"
AV_LSBLK_FIXTURE=
if err=$(PATH="$T/failbin:$PATH" AV_LSBLK_FIXTURE= bash -c '
    mkdir -p "'"$T"'/failbin"
    cp "'"$T"'/lsblk-fail" "'"$T"'/failbin/lsblk"
    # shellcheck disable=SC1090
    . "'"$HELPER"'"
    av_lsblk_eligible 0 "" 32
' 2>&1); then
    nok 'av_lsblk_eligible fails when lsblk fails'
else
    printf '%s\n' "$err" | grep -q 'lsblk failed' \
        && printf '%s\n' "$err" | grep -q 'simulated failure' \
        && pass 'av_lsblk_eligible surfaces lsblk failure (stderr + status)' \
        || nok "av_lsblk_eligible surfaces lsblk failure (got: $err)"
fi
printf '%s\n' "$err" | grep -q 'no suitable disk' \
    && nok 'lsblk failure must not be reported as no suitable disk' \
    || pass 'lsblk failure is not reported as no suitable disk'

# Failed data inspection must require the extra ERASE confirmation.
# Load only has_data; the full picker opens a TTY and starts interactively.
eval "$(sed -n '/^has_data() {/,/^}/p' "$ROOT/kickstart/avalonos-diskpick.sh")"
for failed_key in TYPE PTTYPE FSTYPE; do
    if ( av_lsblk_all() { [ "$1" != "$failed_key" ]; }; \
         av_lsblk_one() { [ "$1" != "$failed_key" ]; }; \
         wipefs() { return 0; }; has_data /dev/test ); then
        pass "failed $failed_key inspection requires ERASE"
    else
        nok "failed $failed_key inspection requires ERASE"
    fi
done

# installer_disks bodies stay in sync (also checked by partition-layout-test).
if [ "$(sed -n '/^installer_disks() {/,/^}/p' "$ROOT/kickstart/avalonos-diskpick.sh")" = \
     "$(sed -n '/^installer_disks() {/,/^}/p' "$ROOT/kickstart/avalonos-erase-all-pre.sh")" ]; then
    pass 'installer_disks bodies stay identical'
else
    nok 'installer_disks bodies stay identical'
fi

echo "lsblk-parse-test: $ok passed, $fail failed"
[ "$fail" -eq 0 ]
