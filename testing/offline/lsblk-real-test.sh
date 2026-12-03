#!/bin/bash
# P-H1-011 / P-M1-011: exercise avalonos-lsblk.sh against a real util-linux
# lsblk and loop devices. Intended for fedora:44 (util-linux 2.41.x).
set -euo pipefail
TMPDIR="${TMPDIR:-/tmp}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
HELPER="$ROOT/kickstart/avalonos-lsblk.sh"
ok=0 fail=0
pass() { echo "ok    $1"; ok=$((ok+1)); }
nok()  { echo "FAIL  $1"; fail=$((fail+1)); }

echo "lsblk version: $(lsblk --version 2>&1 | tr '\n' ' ')"
# shellcheck disable=SC1090
. "$HELPER"

# -P and -r are mutually exclusive on util-linux 2.41.
set +e
out=$(lsblk -P -r -o NAME 2>&1)
rc=$?
set -e
if [ "$rc" -ne 0 ]; then
    pass "real lsblk rejects -P with -r (exit $rc)"
    echo "      stderr: $(printf '%s' "$out" | tr '\n' ' ' | cut -c1-200)"
else
    nok "real lsblk rejects -P with -r (unexpected success)"
fi

# Helper inventory must succeed against the real device tree (stderr not discarded).
set +e
inv=$(av_lsblk_p NAME,SIZE,RO,RM,TRAN,TYPE -d 2>"$TMPDIR/lsblk.err")
rc=$?
set -e
if [ "$rc" -eq 0 ]; then
    pass "av_lsblk_p succeeds without -r on real lsblk"
else
    nok "av_lsblk_p succeeds without -r on real lsblk (rc=$rc $(cat "$TMPDIR/lsblk.err"))"
fi

# Loop device with a partition: real PKNAME path, empty TRAN is typical for loop.
# Rootless podman cannot open /dev/loop-control (nodes appear as nobody).
# If losetup fails, fall back to read-only lsblk of real disks (never write them).
img=$(mktemp)
LOOP= part=
cleanup_loop() {
    rm -f "$img"
    [ -n "${LOOP:-}" ] && losetup -d "$LOOP" 2>/dev/null || true
}
trap cleanup_loop EXIT
dd if=/dev/zero of="$img" bs=1M count=64 status=none
parted -s "$img" mklabel gpt mkpart testdata 1MiB 100% >/dev/null
if LOOP=$(losetup --show -P -f "$img" 2>"$TMPDIR/losetup.err"); then
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        if [ -b "${LOOP}p1" ]; then part="${LOOP}p1"; break; fi
        if [ -b "${LOOP}1" ]; then part="${LOOP}1"; break; fi
        sleep 0.1
    done
    if [ -n "$part" ]; then
        pass "loop partition $part on $LOOP"
        line=$(av_lsblk_p NAME,SIZE,RO,RM,TRAN,TYPE "$LOOP")
        echo "      loop line: $line"
        printf '%s' "$line" | grep -q 'NAME=' && pass "real -P line for the loop has NAME=" || nok "real -P line for the loop has NAME="
        av_lsblk_has_key "$line" TRAN && pass "real -P line includes TRAN key (may be empty)" || nok "real -P line includes TRAN key (may be empty)"
        pk=$(av_lsblk_one PKNAME -d "$part") || pk=FAIL
        echo "      PKNAME of $part: $pk"
        case "$pk" in
            /dev/*) pass "real PKNAME with -p is a /dev/ path" ;;
            *) nok "real PKNAME with -p is a /dev/ path (got $pk)" ;;
        esac
        parent=$(av_lsblk_parent "$part") || parent=FAIL
        case "$parent" in
            /dev//dev/*) nok "P-M1 av_lsblk_parent does not double /dev/ (got $parent)" ;;
            "$LOOP"|"$pk") pass "av_lsblk_parent($part)=$parent (no double /dev/ prefix)" ;;
            *)
                if [ "$(readlink -f "$parent" 2>/dev/null || true)" = "$(readlink -f "$LOOP")" ]; then
                    pass "av_lsblk_parent($part) resolves to the loop disk"
                else
                    nok "av_lsblk_parent($part) should be $LOOP (got $parent)"
                fi
                ;;
        esac
    else
        nok "loop attached but no partition node for $LOOP"
    fi
else
    echo "      losetup unavailable: $(tr '\n' ' ' < "$TMPDIR/losetup.err")"
    # Read-only inventory of real disks. Do not write, format, or partition them.
    disk=$(printf '%s\n' "$inv" | awk -F\" '/TYPE="disk"/{print $2; exit}')
    [ -n "$disk" ] || disk=$(lsblk -dnpo NAME | head -1)
    echo "      using real disk $disk (read-only)"
    line=$(av_lsblk_p NAME,SIZE,RO,RM,TRAN,TYPE -d "$disk")
    echo "      real disk line: $line"
    printf '%s' "$line" | grep -q 'NAME=' && pass "real -P line for $disk has NAME=" || nok "real -P line for $disk has NAME="
    av_lsblk_has_key "$line" TRAN && pass "real -P line includes TRAN key" || nok "real -P line includes TRAN key"
    # With -p, PKNAME is either empty (this is a disk) or a /dev/ path, never a bare name.
    pkline=$(lsblk -P -p -n -o NAME,PKNAME "$disk")
    echo "      real NAME/PKNAME: $pkline"
    if printf '%s' "$pkline" | grep -Eq 'PKNAME="(/dev/[^"]+)?"'; then
        pass "real lsblk -P -p PKNAME is a /dev/ path or empty (not a bare name)"
    else
        nok "real lsblk -P -p PKNAME is a /dev/ path or empty (got $pkline)"
    fi
    parent=$(av_lsblk_parent "$disk") || parent=FAIL
    case "$parent" in
        /dev//dev/*) nok "P-M1 av_lsblk_parent does not double /dev/ (got $parent)" ;;
        "$disk") pass "av_lsblk_parent($disk)=$parent (disk is its own parent, no double prefix)" ;;
        *) nok "av_lsblk_parent($disk) should be $disk (got $parent)" ;;
    esac
fi

# Failure path with the real helper and a fake lsblk on PATH.
T=$(mktemp -d)
cat > "$T/lsblk" <<'STUB'
#!/bin/bash
echo "lsblk: cannot open /dev/simulated" >&2
exit 1
STUB
chmod +x "$T/lsblk"
set +e
err=$(PATH="$T:$PATH" bash -c '. "'"$HELPER"'"; av_lsblk_eligible 0 "" 32' 2>&1)
rc=$?
set -e
if [ "$rc" -ne 0 ] && printf '%s\n' "$err" | grep -q 'lsblk failed' \
        && printf '%s\n' "$err" | grep -q 'cannot open /dev/simulated' \
        && ! printf '%s\n' "$err" | grep -q 'no suitable disk'; then
    pass "real-helper failure path aborts loudly and surfaces stderr"
else
    nok "real-helper failure path aborts loudly (rc=$rc err=$(printf '%s' "$err" | tr '\n' ' '))"
fi
rm -rf "$T"

echo "lsblk-real-test: $ok passed, $fail failed"
[ "$fail" -eq 0 ]
