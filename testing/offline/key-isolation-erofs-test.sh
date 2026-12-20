#!/usr/bin/env bash
# AvalonOS v0.4.6 Cycle 5 (Master Chief exception — P-H10 / P-M29 / P-L102 /
# P-L103 / P-L104 / P-I128): offline defense-in-depth tests for strict EROFS
# embedded-image rejection, strict ELF .gnu_debugdata inspection, and signed
# RPM payload EROFS clearing in scripts/check-key-isolation.sh.
#
# Usage:
#   testing/offline/key-isolation-erofs-test.sh [SC_UPDATE_LIST_OR_RPM]
#   AVALONOS_SC_UPDATE_LIST=/path/to/sc-update-list-or-rpm \
#       testing/offline/key-isolation-erofs-test.sh
#   AVALONOS_RELEASE_REPO=/path/to/signed/repo/dir \
#       testing/offline/key-isolation-erofs-test.sh [SC_UPDATE_LIST_OR_RPM]
#
# Offline, deterministic, no network, no secrets, no binary files in repo:
# embeds the real 4096-byte mkfs.erofs 1.9.4 minimal image as base64,
# verifies its SHA-256 at runtime, and synthesizes all ELF32/ELF64 and
# container fixtures in a temporary directory cleaned up on EXIT/INT/TERM.
#
# Standards: Core Rules 1, 2, 6, 9; NIST SSDF PW.5/PW.6/PW.7;
# NIST SP 800-53 SA-11, SI-10, SI-17; MITRE CWE-20, CWE-693.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
KI="$ROOT/scripts/check-key-isolation.sh"
SC_TARGET="${1:-${AVALONOS_SC_UPDATE_LIST:-}}"
RELEASE_REPO="${AVALONOS_RELEASE_REPO:-}"

# P-L102: fail closed (exit 2, never 0) when required tools are missing.
# Fixtures use Python's stdlib lzma module so the external xz CLI is not required.
missing=""
for t in python3 rpm rpmkeys rpm2cpio cpio gpg gpgv zstd; do
    command -v "$t" >/dev/null 2>&1 || missing="$missing $t"
done
if [[ -n $missing ]]; then
    echo "FAIL: key-isolation-erofs-test missing required tools:$missing" >&2
    exit 2
fi

[[ -x $KI && -s $ROOT/upstream-netinst.sha256 ]] || {
    echo "FAIL  missing check-key-isolation.sh or upstream-netinst.sha256" >&2
    exit 1
}

# P-L104: clean up temp dir on EXIT, INT, and TERM.
T=""
cleanup() {
    if [[ -n ${T:-} && -d $T ]]; then
        rm -rf -- "$T"
    fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

T="$(mktemp -d "${TMPDIR:-/tmp}/key-isolation-erofs-test.XXXXXX")"

pass=0
fails=0
ok()  { echo "ok    $*"; pass=$((pass + 1)); }
nok() { echo "FAIL  $*"; fails=$((fails + 1)); }

# P-I128: assert check-key-isolation.sh accepts (exit 0) AND prints the
# "check-key-isolation (<kind>): OK" banner on stdout for the expected kind.
allow_case() {
    local desc="$1" build="$2"
    shift 2
    local kind="release"
    if [[ ${build:-0} != 0 ]]; then kind="test"; fi
    local rc=0
    AVALONOS_TEST_BUILD="$build" "$KI" "$@" >"$T/out" 2>"$T/err" || rc=$?
    if [[ $rc -ne 0 ]]; then
        nok "$desc (exit $rc, expected 0)"
        sed -n '1,6s/^/      /p' "$T/out" "$T/err"
    elif ! grep -Fq "check-key-isolation (${kind}): OK" "$T/out"; then
        nok "$desc (exit 0 without stdout banner 'check-key-isolation (${kind}): OK')"
        sed -n '1,6s/^/      /p' "$T/out" "$T/err"
    else
        ok "$desc"
    fi
}

# P-L103: parameterized rejection helper checking exit code 1, absence of
# Python tracebacks / OK banners, absence of spurious "cannot read"/"unreadable"
# errors, and the specific expected reason class (mode) + optional layer match.
#
# Supported modes:
#   erofs            - every FAIL line has an EROFS uninspectable reason
#                      ("erofs data at offset" or "erofs data (not an
#                      inspectable format") AND "cannot be inspected".
#   erofs_offsets    - every FAIL line has an embedded-EROFS offset reason
#                      ("erofs data at offset <N>" AND "cannot be inspected")
#                      and the ordered list of reported offsets matches the
#                      comma-separated expected offsets exactly.
#   erofs_debugdata  - at least one FAIL line has an EROFS uninspectable reason
#                      AND references a gnu_debugdata layer/reason.
#   debugdata        - at least one FAIL line references .gnu_debugdata /
#                      gnu_debugdata in layer annotation or reason.
#   debugdata_or_erofs - at least one FAIL line matches erofs OR debugdata.
#   elf              - at least one FAIL line mentions ELF in its reason.
#   elf_or_debugdata - at least one FAIL line mentions ELF or gnu_debugdata.
#   rpm_appended     - honest classification for signed RPM + appended bytes:
#                      accepts RPM signature verification failure ONLY as
#                      "rejected (signature verification)" (without claiming
#                      the trailing-bytes check ran) or an actual trailing-
#                      payload rejection as "rejected (trailing-bytes check)".
_reject_case() {
    local desc="$1" build="$2" mode="$3" require_layer="$4" require_offsets="$5"
    shift 5
    local kind="release"
    if [[ ${build:-0} != 0 ]]; then kind="test"; fi
    local rc=0
    AVALONOS_TEST_BUILD="$build" "$KI" "$@" >"$T/out" 2>"$T/err" || rc=$?
    if [[ $rc -eq 0 ]]; then
        nok "$desc (accepted, expected REJECTED)"
        sed -n '1,4s/^/      /p' "$T/out" "$T/err"
    elif [[ $rc -ne 1 ]]; then
        nok "$desc (exit $rc, expected 1)"
        sed -n '1,6s/^/      /p' "$T/out" "$T/err"
    else
        local reason pyrc=0
        reason="$(python3 - "$T/out" "$T/err" "$kind" "$T" "$mode" "$require_layer" "$require_offsets" <<'PY'
import os
import re
import sys

out_path, err_path, kind, tmpdir, mode, req_layer, req_offsets = sys.argv[1:8]
with open(out_path, "r", encoding="utf-8", errors="replace") as f:
    out_txt = f.read()
with open(err_path, "r", encoding="utf-8", errors="replace") as f:
    err_txt = f.read()

combined = out_txt + "\n" + err_txt
if "Traceback (most recent call last):" in combined:
    sys.exit(3)
if f"check-key-isolation ({kind}): OK" in out_txt:
    sys.exit(4)

prefix = f"check-key-isolation ({kind}): FAIL "
fail_lines = [l.rstrip("\r\n") for l in combined.splitlines() if l.startswith(prefix)]
if not fail_lines:
    sys.exit(1)

UNREADABLE_RE = re.compile(r"cannot read|\bunreadable\b", re.I)
EROFS_OFF_RE = re.compile(r"erofs data at offset (\d+)\b", re.I)
RPM_SIG_RE = re.compile(r"\brpm signatures\b.*\bnot all ok\b", re.I)
RPM_TRAIL_RE = re.compile(
    r"trailing\b.*\bpayload|payload has data after the cpio", re.I
)

def is_erofs_msg(msg_low: str) -> bool:
    return (
        ("erofs data at offset" in msg_low or "erofs data (not an inspectable format" in msg_low)
        and "cannot be inspected" in msg_low
    )

def layer_annotations(arg_field: str, layer_field: str) -> str:
    """Return layer suffixes (e.g. '[.gnu_debugdata]', '!member[xz]') stripped of the file basename."""
    base = os.path.basename(arg_field.rstrip("/"))
    if base and layer_field.startswith(base):
        return layer_field[len(base):]
    return layer_field

want_offsets = [int(x) for x in req_offsets.split(",") if x] if req_offsets else []
got_offsets = []
rpm_sig_summaries = []
rpm_trail_summaries = []

matched_mode = False
matched_layer = not bool(req_layer)
first_summary = None
preferred_summary = None

for line in fail_lines:
    body = line[len(prefix):].replace(tmpdir, "<T>")
    # Format from check-key-isolation.sh: "<arg>: <rel_or_layer>: <reason>"
    parts = body.split(": ", 2)
    arg_field = parts[0]
    layer = parts[1] if len(parts) == 3 else ""
    msg = parts[2] if len(parts) == 3 else parts[-1]
    msg_low = msg.lower()
    ann_low = layer_annotations(arg_field, layer).lower()

    # P-L103: never accept unreadable / I/O errors as valid security rejections.
    if UNREADABLE_RE.search(msg_low):
        sys.exit(5)

    summary = body.replace("<T>/", "")[:140]
    if first_summary is None:
        first_summary = summary

    line_ok = False
    if mode == "erofs":
        if not is_erofs_msg(msg_low):
            sys.exit(1)
        line_ok = True
    elif mode == "erofs_offsets":
        m = EROFS_OFF_RE.search(msg_low)
        if not (m and "cannot be inspected" in msg_low):
            sys.exit(1)
        got_offsets.append(int(m.group(1)))
        line_ok = True
    elif mode == "erofs_debugdata":
        if is_erofs_msg(msg_low) and ("gnu_debugdata" in ann_low or "gnu_debugdata" in msg_low):
            line_ok = True
    elif mode == "debugdata":
        if "gnu_debugdata" in ann_low or "gnu_debugdata" in msg_low:
            line_ok = True
    elif mode == "debugdata_or_erofs":
        if is_erofs_msg(msg_low) or "gnu_debugdata" in ann_low or "gnu_debugdata" in msg_low:
            line_ok = True
    elif mode == "elf":
        if re.search(r"\belf\b", msg_low):
            line_ok = True
    elif mode == "elf_or_debugdata":
        if re.search(r"\belf\b|gnu_debugdata", msg_low) or "gnu_debugdata" in ann_low:
            line_ok = True
    elif mode == "rpm_appended":
        if RPM_TRAIL_RE.search(msg_low):
            rpm_trail_summaries.append(summary)
            line_ok = True
        elif RPM_SIG_RE.search(msg_low):
            rpm_sig_summaries.append(summary)
            line_ok = True
    else:
        sys.exit(6)

    if line_ok:
        matched_mode = True
        if req_layer and req_layer in layer:
            matched_layer = True
            if preferred_summary is None:
                preferred_summary = summary
        elif not req_layer and preferred_summary is None:
            preferred_summary = summary
    elif req_layer and req_layer in layer:
        # Layer matched on a non-mode line; keep looking for a mode-matching line.
        pass

if not matched_mode:
    sys.exit(1)
if not matched_layer:
    sys.exit(2)

if mode == "erofs_offsets":
    if not want_offsets or got_offsets != want_offsets:
        sys.exit(7)
    if len(got_offsets) > 1:
        print(f"offsets={got_offsets}; {preferred_summary or first_summary}")
    else:
        print(preferred_summary or first_summary)
elif mode == "rpm_appended":
    if rpm_trail_summaries:
        print(f"rejected (trailing-bytes check) -- ({kind}): FAIL {rpm_trail_summaries[0]}")
    elif rpm_sig_summaries:
        print(
            f"rejected (signature verification; trailing-bytes check not reached)"
            f" -- ({kind}): FAIL {rpm_sig_summaries[0]}"
        )
    else:
        sys.exit(1)
else:
    print(preferred_summary or first_summary)
PY
)" || pyrc=$?
        if [[ $pyrc -eq 2 ]]; then
            nok "$desc (exit 1 without expected member layer '$require_layer')"
            sed -n '1,8s/^/      /p' "$T/out" "$T/err"
        elif [[ $pyrc -eq 3 ]]; then
            nok "$desc (Python traceback detected)"
            sed -n '1,10s/^/      /p' "$T/out" "$T/err"
        elif [[ $pyrc -eq 4 ]]; then
            nok "$desc (exit 1 but stdout still printed OK banner)"
            sed -n '1,6s/^/      /p' "$T/out" "$T/err"
        elif [[ $pyrc -eq 5 ]]; then
            nok "$desc (exit 1 with forbidden cannot-read/unreadable reason)"
            sed -n '1,6s/^/      /p' "$T/out" "$T/err"
        elif [[ $pyrc -eq 7 ]]; then
            nok "$desc (exit 1 with EROFS offset mismatch; expected [$require_offsets])"
            sed -n '1,8s/^/      /p' "$T/out" "$T/err"
        elif [[ $pyrc -ne 0 ]]; then
            nok "$desc (exit 1 without expected '$mode' reason)"
            sed -n '1,8s/^/      /p' "$T/out" "$T/err"
        elif [[ $mode == rpm_appended ]]; then
            ok "$desc -- $reason"
        else
            ok "$desc -- (${kind}): FAIL $reason"
        fi
    fi
}

reject_erofs() {
    local desc="$1" build="$2"
    shift 2
    _reject_case "$desc" "$build" "erofs" "" "" "$@"
}

reject_erofs_offsets() {
    local desc="$1" build="$2" require_offsets="$3"
    shift 3
    _reject_case "$desc" "$build" "erofs_offsets" "" "$require_offsets" "$@"
}

reject_erofs_member() {
    local desc="$1" build="$2" require_layer="$3"
    shift 3
    _reject_case "$desc" "$build" "erofs" "$require_layer" "" "$@"
}

reject_reason() {
    local desc="$1" build="$2" mode="$3"
    shift 3
    _reject_case "$desc" "$build" "$mode" "" "" "$@"
}

reject_signed_rpm_appended() {
    local desc="$1" build="$2"
    shift 2
    _reject_case "$desc" "$build" "rpm_appended" "" "" "$@"
}

# Build all deterministic fixtures in $T and verify the embedded real EROFS
# image SHA-256, superblock invariants, and synthetic ELF/.gnu_debugdata
# invariants.
if python3 - "$T" <<'PY'
import base64
import gzip
import hashlib
import io
import lzma
import os
import struct
import sys
import tarfile
from typing import List, Optional, Set, Tuple

T = sys.argv[1]

# Real minimal 4096-byte EROFS image generated by mkfs.erofs 1.9.4
# (Fedora erofs-utils 1.9.4). Superblock at offset 1024:
#   magic=0xe0f5e1e2, checksum=0xe9ba7a73, feature_compat=7,
#   blkszbits=12, sb_extslots=0, root_nid=36, blocks_lo=1, feature_incompat=0.
REAL_EROFS_SHA256 = "bfec3cae4d2fe361dfc02f08f752c65a949afaa717e2c6c7136bdd914f6507a3"
REAL_EROFS_B64 = """
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAOLh
9eBzerrpBwAAAAwAJAACAAAAAAAAAP9wJ2sAAAAAAAAAAAEAAAAAAAAAAAAAABVcsp7IdkaAvkhq
dfxojssAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAABQANAO1BAAAsAAAAAAAAAP////8BAAAA6AMAAOgDAADycCdrAAAAAKxSrAsC
AAAAAAAAAAAAAAAAAAAAAAAAAP/3//8AAAAAAAAAAAcGJABzZWxpbnV4dW5jb25maW5lZF91Om9i
amVjdF9yOnVzZXJfdG1wX3Q6czAAACQAAAAAAAAAJAACACQAAAAAAAAAJQACACoAAAAAAAAAJwAB
AC4uLmEudHh0AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABAANAKSBAQAGAAAAAAAAAP////8CAAAA
6APoAwAAAAD/9///AAAAAAAAAAAHBiQAc2VsaW51eHVuY29uZmluZWRfdTpvYmplY3Rfcjp1c2Vy
X3RtcF90OnMwAABoZWxsbwoAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==
"""

EROFS_MAGIC = b"\xe2\xe1\xf5\xe0"
XZ_MAGIC = b"\xfd7zXZ\x00"
EROFS_SUPER_OFFSET = 1024
CHUNK = 8 << 20  # 8 MiB (matches scripts/check-key-isolation.sh)

# All uninspectable and carve magics in scripts/check-key-isolation.sh
# (including --gaps magics of length >= 4) so synthetic filler never triggers
# an unrelated check.
FORBIDDEN_MAGICS = [
    b"hsqs", b"sqsh", b"\x45\x3d\xcd\x28", EROFS_MAGIC, b"CD001",
    b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07", b"MSCF\x00\x00\x00\x00", b"xar!",
    b"\x04\x22\x4d\x18", b"\x02\x21\x4c\x18", b"LZIP", b"\x89LZO\x00\r\n\x1a\n",
    b"LUKS\xba\xbe", b"QFI\xfb", b"KDMV", b"vhdxfile", b"koly",
    b"\xc7\x71\x00\x00", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
    b"\x1f\x8b\x08", XZ_MAGIC, b"\x28\xb5\x2f\xfd", b"BZh",
    b"PK\x03\x04", b"PK\x05\x06",
]


def crc32c_raw(data: bytes, init: int = 0xFFFFFFFF) -> int:
    """Castagnoli CRC32C matching Linux fs/erofs/super.c (no final XOR)."""
    crc = init
    for b in data:
        crc ^= b
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ 0x82F63B78
            else:
                crc >>= 1
    return crc


def recompute_erofs_csum(img: bytearray) -> None:
    """Update EROFS superblock CRC32C over block 0 from offset 1024."""
    block = bytearray(img[EROFS_SUPER_OFFSET:4096])
    block[4:8] = b"\x00\x00\x00\x00"
    csum = crc32c_raw(bytes(block))
    struct.pack_into("<I", img, EROFS_SUPER_OFFSET + 4, csum)


# ECMA-182 CRC-64 (reflected polynomial 0xC96C5795D7870F42), matching XZ Utils.
_CRC64_POLY = 0xC96C5795D7870F42
_CRC64_TABLE = []
for _i in range(256):
    _c = _i
    for _ in range(8):
        _c = (_c >> 1) ^ _CRC64_POLY if (_c & 1) else (_c >> 1)
    _CRC64_TABLE.append(_c)


def crc64_xz(data: bytes) -> int:
    crc = 0xFFFFFFFFFFFFFFFF
    for b in data:
        crc = _CRC64_TABLE[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFFFFFFFFFF


def forge_crc64_at(buf: bytearray, patch_off: int, target: int) -> None:
    """Set 8 bytes at patch_off so crc64_xz(buf) == target (GF(2) linear solve)."""
    buf[patch_off:patch_off + 8] = b"\x00" * 8
    base = crc64_xz(bytes(buf))
    diff = base ^ target
    cols = []
    for j in range(64):
        buf[patch_off:patch_off + 8] = (1 << j).to_bytes(8, "little")
        cols.append(crc64_xz(bytes(buf)) ^ base)
    rows = []
    for i in range(64):
        row = 0
        for j in range(64):
            if (cols[j] >> i) & 1:
                row |= (1 << j)
        if (diff >> i) & 1:
            row |= (1 << 64)
        rows.append(row)
    for col in range(64):
        piv = None
        for r in range(col, 64):
            if (rows[r] >> col) & 1:
                piv = r
                break
        if piv is None:
            raise RuntimeError("CRC64 GF(2) matrix singular")
        rows[col], rows[piv] = rows[piv], rows[col]
        for r in range(64):
            if r != col and ((rows[r] >> col) & 1):
                rows[r] ^= rows[col]
    sol = 0
    for i in range(64):
        if (rows[i] >> 64) & 1:
            sol |= (1 << i)
    buf[patch_off:patch_off + 8] = sol.to_bytes(8, "little")
    assert crc64_xz(bytes(buf)) == target


def write_bytes(relpath: str, data: bytes) -> str:
    full = os.path.join(T, relpath)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "wb") as f:
        f.write(data)
    return full


def make_filler(seed: bytes, length: int) -> bytearray:
    """Deterministic high-entropy non-magic filler scrubbed of scanner magics.

    Starts with a neutral non-ELF, non-archive, non-lzma, non-zlib, non-pgpz
    header (0xF0 ...) so Cycle 5's strict ELF parser is not triggered on
    non-ELF binary test fixtures.
    """
    buf = bytearray(hashlib.shake_256(seed).digest(length))
    if length >= 16:
        buf[0:16] = b"\xf0AVALON_TEST_BIN"
    if length >= 512 and buf[510:512] == b"\x55\xaa":
        buf[510] ^= 0x55
    if length >= 1104 and buf[1080:1082] == b"\x53\xef":
        buf[1080] ^= 0x55
    for _ in range(5):
        changed = False
        for m in FORBIDDEN_MAGICS:
            i = buf.find(m)
            while i >= 0:
                buf[i] ^= 0x55
                changed = True
                i = buf.find(m, i + 1)
        if not changed:
            break
    else:
        raise RuntimeError("failed to scrub forbidden magics from filler")
    return buf


def assert_clean_except(
    data: bytes,
    allowed_erofs: Set[int],
    allowed_xz: Optional[Set[int]] = None,
) -> None:
    """Ensure no unintended EMBED_BAD/CARVE magic exists in a fixture."""
    xz_ok = allowed_xz or set()
    for m in FORBIDDEN_MAGICS:
        pos = data.find(m)
        while pos >= 0:
            if m == EROFS_MAGIC and pos in allowed_erofs:
                pos = data.find(m, pos + 1)
                continue
            if m == XZ_MAGIC and pos in xz_ok:
                pos = data.find(m, pos + 1)
                continue
            raise RuntimeError(f"unexpected magic {m!r} at offset {pos}")


def plant_impossible_candidate(
    buf: bytearray,
    magic_off: int,
    blkszbits: int = 92,
    sb_extslots: int = 69,
    blocks_lo: int = 3104409884,
    dirblkbits: Optional[int] = None,
) -> None:
    """Plant 4-byte EROFS magic with structurally impossible superblock fields."""
    assert magic_off >= EROFS_SUPER_OFFSET, "need room for 1024-byte preamble"
    assert magic_off + 128 <= len(buf), "need room for 128-byte candidate sb"
    assert not (9 <= blkszbits <= 16), "blkszbits must be structurally impossible"
    buf[magic_off:magic_off + 4] = EROFS_MAGIC
    buf[magic_off + 12] = blkszbits
    buf[magic_off + 13] = sb_extslots
    struct.pack_into("<I", buf, magic_off + 36, blocks_lo)
    if dirblkbits is not None:
        buf[magic_off + 90] = dirblkbits


def build_tar_bytes(members: List[Tuple[str, bytes]]) -> bytes:
    bio = io.BytesIO()
    with tarfile.open(fileobj=bio, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for name, content in members:
            ti = tarfile.TarInfo(name=name)
            ti.size = len(content)
            ti.mode = 0o644
            ti.mtime = 1700000000
            tf.addfile(ti, io.BytesIO(content))
    return bio.getvalue()


def write_tar(relpath: str, members: List[Tuple[str, bytes]]) -> bytes:
    data = build_tar_bytes(members)
    write_bytes(relpath, data)
    return data


# ---- Synthetic ELF32 / ELF64 builder ---------------------------------------
# Strictly adheres to the ELF specification: SHT_NULL at index 0, valid
# NUL-prefixed/NUL-terminated .shstrtab (SHT_STRTAB), aligned non-overlapping
# sections within file bounds, and section header table at EOF.
SHT_NULL = 0
SHT_PROGBITS = 1
SHT_STRTAB = 3
SHF_ALLOC = 2


def align_up(val: int, align: int) -> int:
    return (val + align - 1) & ~(align - 1)


def build_elf(
    sections: List[Tuple[str, int, int, bytes]],
    *,
    is64: bool = True,
    little_endian: bool = True,
    start_offset: int = 256,
    unterminated_shstrtab: bool = False,
) -> Tuple[bytearray, dict]:
    """Build a valid ELF32 or ELF64 with the given sections plus .shstrtab.

    Each entry in sections is (name, sh_type, sh_flags, data_bytes).
    Returns (elf_bytes, offsets_dict) where offsets_dict maps section index
    (1-based) and section name to (offset, size), plus '_shoff', '_shnum',
    '_shentsize', '_ehsize', '_shstrndx'.
    """
    end = "<" if little_endian else ">"
    ehsize = 64 if is64 else 52
    shentsize = 64 if is64 else 40
    align = 8 if is64 else 4
    assert start_offset >= ehsize

    # Build .shstrtab
    shstrtab = bytearray(b"\x00")
    name_offsets = []
    for name, _, _, _ in sections:
        name_offsets.append(len(shstrtab))
        shstrtab.extend(name.encode("ascii") + b"\x00")
    shstrtab_name_off = len(shstrtab)
    shstrtab.extend(b".shstrtab\x00")
    if unterminated_shstrtab:
        # Remove trailing NUL from the last named section so its name is unterminated.
        shstrtab = bytearray(b"\x00.shstrtab\x00")
        shstrtab_name_off = 1
        name_offsets = []
        for idx, (name, _, _, _) in enumerate(sections):
            name_offsets.append(len(shstrtab))
            if idx == len(sections) - 1:
                shstrtab.extend(name.encode("ascii"))  # deliberately unterminated
            else:
                shstrtab.extend(name.encode("ascii") + b"\x00")

    body = bytearray(start_offset)
    sec_records = []  # (sh_name, sh_type, sh_flags, sh_offset, sh_size, addralign)
    meta = {}

    for idx, ((name, sh_type, sh_flags, data), n_off) in enumerate(zip(sections, name_offsets), start=1):
        off = len(body)
        body.extend(data)
        sec_records.append((n_off, sh_type, sh_flags, off, len(data), 1))
        meta[idx] = (off, len(data))
        if name not in meta:
            meta[name] = (off, len(data))

    # Append .shstrtab
    shstr_off = len(body)
    body.extend(shstrtab)
    shstrndx = len(sections) + 1
    sec_records.append((shstrtab_name_off, SHT_STRTAB, 0, shstr_off, len(shstrtab), 1))
    meta[shstrndx] = (shstr_off, len(shstrtab))
    meta[".shstrtab"] = (shstr_off, len(shstrtab))

    # Align and append section header table
    pad_len = align_up(len(body), align) - len(body)
    if pad_len:
        body.extend(b"\x00" * pad_len)
    shoff = len(body)
    shnum = 1 + len(sec_records)  # SHT_NULL + sections + .shstrtab

    if is64:
        sh_fmt = end + "IIQQQQIIQQ"
        body.extend(struct.pack(sh_fmt, 0, SHT_NULL, 0, 0, 0, 0, 0, 0, 0, 0))
        for n_off, sh_type, sh_flags, off, sz, al in sec_records:
            body.extend(struct.pack(sh_fmt, n_off, sh_type, sh_flags, 0, off, sz, 0, 0, al, 0))
        ei_class = 2
        e_machine = 62 if little_endian else 21  # EM_X86_64 / EM_PPC64
        e_ident = bytes([0x7F, ord("E"), ord("L"), ord("F"), ei_class, 1 if little_endian else 2, 1, 0]) + b"\x00" * 8
        ehdr = struct.pack(
            end + "16sHHIQQQIHHHHHH",
            e_ident, 3, e_machine, 1, 0, 0, shoff, 0, ehsize, 0, 0, shentsize, shnum, shstrndx,
        )
    else:
        sh_fmt = end + "IIIIIIIIII"
        body.extend(struct.pack(sh_fmt, 0, SHT_NULL, 0, 0, 0, 0, 0, 0, 0, 0))
        for n_off, sh_type, sh_flags, off, sz, al in sec_records:
            body.extend(struct.pack(sh_fmt, n_off, sh_type, sh_flags, 0, off, sz, 0, 0, al, 0))
        ei_class = 1
        e_machine = 3 if little_endian else 20  # EM_386 / EM_PPC
        e_ident = bytes([0x7F, ord("E"), ord("L"), ord("F"), ei_class, 1 if little_endian else 2, 1, 0]) + b"\x00" * 8
        ehdr = struct.pack(
            end + "16sHHIIIIIHHHHHH",
            e_ident, 3, e_machine, 1, 0, 0, shoff, 0, ehsize, 0, 0, shentsize, shnum, shstrndx,
        )

    assert len(ehdr) == ehsize
    body[0:ehsize] = ehdr
    meta["_shoff"] = shoff
    meta["_shnum"] = shnum
    meta["_shentsize"] = shentsize
    meta["_ehsize"] = ehsize
    meta["_shstrndx"] = shstrndx
    return body, meta


def make_coincidental_debugdata_xz(is64: bool = True) -> Tuple[bytes, bytes, int]:
    """Produce a genuine xz stream of an innocuous minimal debug ELF such that:
    - the compressed xz stream contains EROFS_MAGIC strictly inside it;
    - the decompressed debug ELF contains NO EROFS_MAGIC and NO forbidden magics;
    - the xz stream is a single clean xz stream with no trailing bytes.
    """
    comment_prefix = b"AvalonOS synthetic MiniDebugInfo payload\n" * 16
    comment_placeholder = comment_prefix + (b"\x00" * 8)
    inner_elf, inner_meta = build_elf(
        [(".comment", SHT_PROGBITS, 0, comment_placeholder)],
        is64=is64,
        little_endian=True,
        start_offset=64 if is64 else 52,
    )
    comment_off, comment_sz = inner_meta[".comment"]
    patch_off = comment_off + len(comment_prefix)
    assert patch_off + 8 == comment_off + comment_sz

    # Vary the upper 4 bytes of the target CRC64 until both decompressed ELF and
    # compressed xz bytes are free of unintended scanner magics.
    for variant in range(64):
        hi4 = struct.pack("<I", 0x44332211 + variant)
        target = int.from_bytes(EROFS_MAGIC + hi4, "little")
        cand = bytearray(inner_elf)
        forge_crc64_at(cand, patch_off, target)
        cand_bytes = bytes(cand)
        if EROFS_MAGIC in cand_bytes:
            continue
        try:
            assert_clean_except(cand_bytes, set())
        except RuntimeError:
            continue
        xz_bytes = lzma.compress(cand_bytes, format=lzma.FORMAT_XZ)
        pos = xz_bytes.find(EROFS_MAGIC)
        if pos < 0 or pos + 4 >= len(xz_bytes):
            continue
        # Ensure single occurrence of EROFS_MAGIC and no other forbidden magics.
        if xz_bytes.find(EROFS_MAGIC, pos + 1) >= 0:
            continue
        try:
            assert_clean_except(xz_bytes, {pos}, allowed_xz={0})
        except RuntimeError:
            continue
        d = lzma.LZMADecompressor(format=lzma.FORMAT_XZ)
        dec = d.decompress(xz_bytes)
        assert d.eof and d.unused_data == b"" and dec == cand_bytes
        return xz_bytes, cand_bytes, pos
    raise RuntimeError("failed to synthesize clean coincidental-magic .gnu_debugdata xz stream")


def make_clean_debugdata_xz(is64: bool = True) -> Tuple[bytes, bytes]:
    """Produce a genuine xz stream of an innocuous minimal debug ELF with NO EROFS magic."""
    comment = b"AvalonOS baseline MiniDebugInfo payload (no magic)\n" * 16
    inner_elf, _ = build_elf(
        [(".comment", SHT_PROGBITS, 0, comment)],
        is64=is64,
        little_endian=True,
        start_offset=64 if is64 else 52,
    )
    inner_bytes = bytes(inner_elf)
    assert_clean_except(inner_bytes, set())
    xz_bytes = lzma.compress(inner_bytes, format=lzma.FORMAT_XZ)
    assert_clean_except(xz_bytes, set(), allowed_xz={0})
    d = lzma.LZMADecompressor(format=lzma.FORMAT_XZ)
    assert d.decompress(xz_bytes) == inner_bytes and d.eof and d.unused_data == b""
    return xz_bytes, inner_bytes


# ---- Decode and verify the embedded real EROFS image -----------------------
real_img = base64.b64decode(REAL_EROFS_B64)
if len(real_img) != 4096:
    sys.exit(f"embedded real EROFS image length {len(real_img)} != 4096")
got_sha = hashlib.sha256(real_img).hexdigest()
if got_sha != REAL_EROFS_SHA256:
    sys.exit(f"embedded real EROFS sha256 {got_sha} != {REAL_EROFS_SHA256}")

sb = real_img[EROFS_SUPER_OFFSET:EROFS_SUPER_OFFSET + 128]
magic, csum, feat_compat, blkszbits, extslots, root_nid = struct.unpack_from("<IIIBBH", sb, 0)
blocks_lo, = struct.unpack_from("<I", sb, 36)
feat_incompat, = struct.unpack_from("<I", sb, 80)
assert (magic, feat_compat, blkszbits, extslots, root_nid, blocks_lo, feat_incompat) == (
    0xE0F5E1E2, 7, 12, 0, 36, 1, 0
), "unexpected superblock fields in real EROFS image"
block0 = bytearray(real_img[EROFS_SUPER_OFFSET:4096])
block0[4:8] = b"\x00\x00\x00\x00"
assert crc32c_raw(bytes(block0)) == csum, "real EROFS CRC32C mismatch"

# Save real_img in $T for optional signed-RPM trailing-EROFS tests.
write_bytes("c01-real.img", real_img)

# ---- Case 2: real EROFS embedded at nonzero offsets (3000, 100000) ---------
pre_3000 = bytes(make_filler(b"c02-pre-3000", 3000))
post_2048 = bytes(make_filler(b"c02-post-2048", 2048))
write_bytes("c02-embed-3000.bin", pre_3000 + real_img + post_2048)

pre_100k = bytes(make_filler(b"c02-pre-100000", 100000))
post_4096 = bytes(make_filler(b"c02-post-4096", 4096))
write_bytes("c02-embed-100000.bin", pre_100k + real_img + post_4096)

# ---- Case 3: real EROFS inside unpacked containers (tar, gzip, xz, tar.xz) -
tar_bytes = write_tar("c03-real.tar", [("payload/rootfs.bin", real_img)])
write_bytes("c03-real.gz", gzip.compress(real_img, compresslevel=6, mtime=0))
xz_real = lzma.compress(real_img, format=lzma.FORMAT_XZ)
assert_clean_except(xz_real, set(), allowed_xz={0})
write_bytes("c03-real.xz", xz_real)
write_bytes("c03-real.tar.xz", lzma.compress(tar_bytes, format=lzma.FORMAT_XZ))
raw_tar_3e = write_tar("c03-real-member-xz.tar", [("payload/rootfs.bin.xz", xz_real)])
assert EROFS_MAGIC not in raw_tar_3e

# ---- Case 4: truncated EROFS candidates ------------------------------------
write_bytes("c04-trunc-after-magic.img", real_img[:EROFS_SUPER_OFFSET + 4])
write_bytes("c04-trunc-mid-sb.img", real_img[:EROFS_SUPER_OFFSET + 64])
write_bytes("c04-trunc-after-sb.img", real_img[:EROFS_SUPER_OFFSET + 128])
write_bytes("c04-embed-trunc-mid-sb.bin", pre_3000 + real_img[:EROFS_SUPER_OFFSET + 32])
img_ext_eof = bytearray(real_img)
img_ext_eof[EROFS_SUPER_OFFSET + 13] = 4
recompute_erofs_csum(img_ext_eof)
write_bytes(
    "c04-embed-extslots-eof.bin",
    pre_3000 + bytes(img_ext_eof[:EROFS_SUPER_OFFSET + 128 + 32]),
)

# ---- Case 5: ambiguous/unsupported candidates (embedded at +3000) ----------
img_incompat = bytearray(real_img)
struct.pack_into("<I", img_incompat, EROFS_SUPER_OFFSET + 80, 0x80000000)
recompute_erofs_csum(img_incompat)
write_bytes("c05-incompat.bin", pre_3000 + bytes(img_incompat) + post_2048)

img_bad_csum = bytearray(real_img)
orig_csum, = struct.unpack_from("<I", img_bad_csum, EROFS_SUPER_OFFSET + 4)
struct.pack_into("<I", img_bad_csum, EROFS_SUPER_OFFSET + 4, orig_csum ^ 0xDEADBEEF)
write_bytes("c05-bad-csum.bin", pre_3000 + bytes(img_bad_csum) + post_2048)

img_extslots = bytearray(real_img)
img_extslots[EROFS_SUPER_OFFSET + 13] = 4
recompute_erofs_csum(img_extslots)
write_bytes("c05-extslots.bin", pre_3000 + bytes(img_extslots) + post_2048)

# ---- Case 6: damaged-but-recognisable candidates (embedded at +3000) -------
img_dmg_blocks = bytearray(real_img)
struct.pack_into("<I", img_dmg_blocks, EROFS_SUPER_OFFSET + 36, 999999)
write_bytes("c06-dmg-blocks.bin", pre_3000 + bytes(img_dmg_blocks) + post_2048)

img_dmg_inos = bytearray(real_img)
struct.pack_into("<Q", img_dmg_inos, EROFS_SUPER_OFFSET + 16, 0x12345678)
write_bytes("c06-dmg-inos.bin", pre_3000 + bytes(img_dmg_inos) + post_2048)

# ---- Case 7 (P-M29: all REJECTED under Cycle 5 strict rule) ----------------
c07_sc = make_filler(b"c07-sc-update-list-collision", 32768)
plant_impossible_candidate(c07_sc, 20000, blkszbits=92, sb_extslots=69, blocks_lo=3104409884)
assert_clean_except(bytes(c07_sc), {20000})
write_bytes("c07-sc-collision.bin", bytes(c07_sc))

c07_multi = make_filler(b"c07-multi-random-prng", 163840)
multi_specs = [
    (4096, 92, 69, 3104409884),
    (17321, 180, 211, 0xA5B6C7D8),
    (50000, 247, 199, 0x11223344),
    (99999, 55, 240, 0x55667788),
    (140000, 200, 185, 0x99AABBCC),
]
for off, bsz, exts, blks in multi_specs:
    plant_impossible_candidate(c07_multi, off, blkszbits=bsz, sb_extslots=exts, blocks_lo=blks)
assert_clean_except(bytes(c07_multi), {s[0] for s in multi_specs})
write_bytes("c07-multi-random.bin", bytes(c07_multi))

# 7d: accidental collision inside xz-compressed non-ELF payload -> REJECTED.
c07_xz_inner = bytearray(b"\xf0AVALON_INNER_7D" + (b"\x90\x90\x48\x89\xe5\xc3\x00\x01" * 4094))
c07_xz_inner[18000:21000] = c07_sc[18000:21000]
assert_clean_except(bytes(c07_xz_inner), {20000})
c07_xz = lzma.compress(bytes(c07_xz_inner), format=lzma.FORMAT_XZ)
assert_clean_except(c07_xz, set(), allowed_xz={0})
write_bytes("c07-sc-collision.xz", c07_xz)

# ---- Case 8: boundary magic at offset < 1024 (0, 100, 1023) ----------------
write_bytes("c08-off-0.bin", real_img[EROFS_SUPER_OFFSET:])
write_bytes("c08-off-100.bin", real_img[EROFS_SUPER_OFFSET - 100:])
write_bytes("c08-off-1023.bin", real_img[EROFS_SUPER_OFFSET - 1023:])
write_bytes("c08-off-0-magic-only.bin", EROFS_MAGIC)

# ---- Case 9: boundary magic at exact offset 1024 ---------------------------
c09_imp = make_filler(b"c09-off-1024-impossible", 8192)
plant_impossible_candidate(c09_imp, EROFS_SUPER_OFFSET, blkszbits=92, sb_extslots=69, blocks_lo=3104409884)
assert_clean_except(bytes(c09_imp), {EROFS_SUPER_OFFSET})
write_bytes("c09-off-1024-impossible.bin", bytes(c09_imp))
write_bytes("c09-off-1024-valid.img", real_img)

# ---- Case 10: 8 MiB chunk boundary (~9 MiB deterministic files) ------------
base_9m = make_filler(b"c10-9mib-base", 9 * 1024 * 1024)

c10_a = bytearray(base_9m)
img_start_a = CHUNK - EROFS_SUPER_OFFSET - 2  # magic at CHUNK - 2 = 8388606
c10_a[img_start_a:img_start_a + len(real_img)] = real_img
write_bytes("c10-chunk-straddle-magic.bin", bytes(c10_a))

c10_b = bytearray(base_9m)
img_start_b = CHUNK - EROFS_SUPER_OFFSET - 64  # magic at CHUNK - 64 = 8388544
c10_b[img_start_b:img_start_b + len(real_img)] = real_img
write_bytes("c10-chunk-straddle-sb.bin", bytes(c10_b))

c10_c = bytearray(base_9m)
img_start_c = CHUNK - 512  # magic at CHUNK + 512 = 8389120
c10_c[img_start_c:img_start_c + len(real_img)] = real_img
write_bytes("c10-chunk-straddle-pre.bin", bytes(c10_c))

# 10d/10e (P-M29: now REJECTED under Cycle 5 strict rule)
c10_d = bytearray(base_9m)
plant_impossible_candidate(c10_d, CHUNK - 2, blkszbits=92, sb_extslots=69, blocks_lo=3104409884)
plant_impossible_candidate(c10_d, CHUNK + 512, blkszbits=180, sb_extslots=211, blocks_lo=0xA5B6C7D8)
assert_clean_except(bytes(c10_d), {CHUNK - 2, CHUNK + 512})
write_bytes("c10-chunk-accidental-straddle.bin", bytes(c10_d))

c10_e = bytearray(base_9m)
plant_impossible_candidate(c10_e, CHUNK - 64, blkszbits=247, sb_extslots=199, blocks_lo=0x11223344)
assert_clean_except(bytes(c10_e), {CHUNK - 64})
write_bytes("c10-chunk-accidental-sb.bin", bytes(c10_e))

# ---- Case 11: --gaps mode with gap-<start>-<length> filenames --------------
gap_pre = bytes(make_filler(b"c11-gap-pre", 2048))
gap_post = bytes(make_filler(b"c11-gap-post", 2048))
write_bytes("c11-gaps-valid/gap-65536-8192", gap_pre + real_img + gap_post)

c11_acc = make_filler(b"c11-gap-accidental", 8192)
plant_impossible_candidate(c11_acc, 3072, blkszbits=92, sb_extslots=69, blocks_lo=3104409884)
assert_clean_except(bytes(c11_acc), {3072})
write_bytes("c11-gaps-accidental/gap-131072-8192", bytes(c11_acc))

# ---- Case 13: no filename or path exemption --------------------------------
write_bytes("c13-dot-debugdata/.gnu_debugdata", real_img)
write_bytes("c13-sc-top/usr/libexec/avalonos/sc-update-list", real_img)
write_bytes(
    "c13-sc-embed/usr/libexec/avalonos/sc-update-list",
    pre_3000 + real_img + post_2048,
)
write_tar("c13-names.tar", [(".gnu_debugdata", real_img)])

c13_pre_3000 = (b"\xf0AVALON_INNER_13" + (b"\x90\x90\x48\x89\xe5\xc3\x00\x01" * 400))[:3000]
c13_post_2048 = (b"\x48\x83\xec\x18\x48\x83\xc4\x18" * 256)[:2048]

c13_xz_real_inner = c13_pre_3000 + real_img + c13_post_2048
c13_xz_real = lzma.compress(c13_xz_real_inner, format=lzma.FORMAT_XZ)
assert_clean_except(c13_xz_real, set(), allowed_xz={0})
write_bytes("c13-xz-debugdata-real/.gnu_debugdata", c13_xz_real)

# 13f (P-M29: now REJECTED under Cycle 5 strict rule)
c13_acc_mid = bytearray((b"\x55\x48\x89\xe5\x5d\xc3\x90\x90" * 512)[:len(real_img)])
c13_acc_mid[EROFS_SUPER_OFFSET - 128:EROFS_SUPER_OFFSET + 256] = make_filler(
    b"c13-xz-debugdata-acc", 384
)
c13_xz_acc_inner = bytearray(c13_pre_3000) + c13_acc_mid + bytearray(c13_post_2048)
plant_impossible_candidate(
    c13_xz_acc_inner,
    len(c13_pre_3000) + EROFS_SUPER_OFFSET,
    blkszbits=92,
    sb_extslots=69,
    blocks_lo=3104409884,
)
assert_clean_except(bytes(c13_xz_acc_inner), {len(c13_pre_3000) + EROFS_SUPER_OFFSET})
c13_xz_acc = lzma.compress(bytes(c13_xz_acc_inner), format=lzma.FORMAT_XZ)
assert_clean_except(c13_xz_acc, set(), allowed_xz={0})
write_bytes("c13-xz-debugdata-acc/.gnu_debugdata", c13_xz_acc)

raw_tar_13g = write_tar("c13-names-xz.tar", [(".gnu_debugdata", xz_real)])
assert EROFS_MAGIC not in raw_tar_13g

# ---- Case D (P-H10 / P-M29): all spoofed & blkszbits variants REJECTED -----
def make_erofs_variant(
    blkszbits: Optional[int] = None,
    sb_extslots: Optional[int] = None,
    dirblkbits: Optional[int] = None,
) -> bytes:
    img = bytearray(real_img)
    if blkszbits is not None:
        img[EROFS_SUPER_OFFSET + 12] = blkszbits
    if sb_extslots is not None:
        img[EROFS_SUPER_OFFSET + 13] = sb_extslots
    if dirblkbits is not None:
        img[EROFS_SUPER_OFFSET + 90] = dirblkbits
    recompute_erofs_csum(img)
    return bytes(img)

for tag, bsz in [("d01", 0), ("d02", 8), ("d03", 17), ("d04", 92), ("d05", 255)]:
    v_img = make_erofs_variant(blkszbits=bsz)
    v_blob = pre_3000 + v_img + post_2048
    assert_clean_except(v_blob, {len(pre_3000) + EROFS_SUPER_OFFSET})
    write_bytes(f"{tag}-blkszbits-{bsz}.bin", v_blob)

# D6 spoof shapes (all 3 P-H10/P-M29 shapes x raw, tar, gz, xz, tar.gz,
# standalone .gnu_debugdata — ALL REJECTED in Cycle 5):
d6_shapes = [
    ("d06a-3field", make_erofs_variant(blkszbits=92, sb_extslots=225, dirblkbits=60)),
    ("d06b-2field-ext", make_erofs_variant(blkszbits=92, sb_extslots=225)),
    ("d06c-2field-dir", make_erofs_variant(blkszbits=92, dirblkbits=60)),
]
for tag, v_img in d6_shapes:
    v_blob = pre_3000 + v_img + post_2048
    assert_clean_except(v_blob, {len(pre_3000) + EROFS_SUPER_OFFSET})
    write_bytes(f"{tag}-raw.bin", v_blob)
    v_tar = write_tar(f"{tag}.tar", [("payload/spoof.bin", v_blob)])
    v_gz = gzip.compress(v_blob, compresslevel=6, mtime=0)
    assert EROFS_MAGIC not in v_gz
    write_bytes(f"{tag}.bin.gz", v_gz)
    v_xz = lzma.compress(v_blob, format=lzma.FORMAT_XZ)
    assert EROFS_MAGIC not in v_xz
    write_bytes(f"{tag}.bin.xz", v_xz)
    v_targz = gzip.compress(v_tar, compresslevel=6, mtime=0)
    assert EROFS_MAGIC not in v_targz
    write_bytes(f"{tag}.tar.gz", v_targz)
    write_bytes(f"{tag}-standalone/.gnu_debugdata", v_blob)

# D7 (P-M29: accidental collision mimic with real sc-update-list fields -> REJECTED)
c_d7 = make_filler(b"d07-sc-update-list-real-fields", 16384)
plant_impossible_candidate(
    c_d7,
    3000,
    blkszbits=124,
    sb_extslots=225,
    blocks_lo=3104409884,
    dirblkbits=60,
)
assert_clean_except(bytes(c_d7), {3000})
write_bytes("d07-sc-real-fields.bin", bytes(c_d7))

# D8 / D9
img_d8 = make_erofs_variant(dirblkbits=3)
blob_d8 = pre_3000 + img_d8 + post_2048
assert_clean_except(blob_d8, {len(pre_3000) + EROFS_SUPER_OFFSET})
write_bytes("d08-legal-blkszbits-dirblkbits-3.bin", blob_d8)

img_d9 = make_erofs_variant(blkszbits=92)
assert_clean_except(img_d9, {EROFS_SUPER_OFFSET})
write_bytes("d09-top-level-blkszbits-92.img", img_d9)

# ---- Multi-hit non-ELF cases (P-L103) --------------------------------------
# M1: accidental magic at +3000 AND real embedded EROFS at +20000
m1_buf = make_filler(b"m01-accidental-plus-real", 32768)
plant_impossible_candidate(m1_buf, 3000, blkszbits=92, sb_extslots=225, blocks_lo=3104409884, dirblkbits=60)
m1_buf[20000:20000 + len(real_img)] = real_img
assert_clean_except(bytes(m1_buf), {3000, 20000 + EROFS_SUPER_OFFSET})
write_bytes("m01-accidental-and-real.bin", bytes(m1_buf))

# M2: three real embedded EROFS images at distinct offsets (3000, 12000, 24000)
m2_buf = make_filler(b"m02-three-real-erofs", 32768)
for off in (3000, 12000, 24000):
    m2_buf[off:off + len(real_img)] = real_img
assert_clean_except(bytes(m2_buf), {3000 + EROFS_SUPER_OFFSET, 12000 + EROFS_SUPER_OFFSET, 24000 + EROFS_SUPER_OFFSET})
write_bytes("m02-multi-real-erofs.bin", bytes(m2_buf))

# ---- Positive & adversarial ELF .gnu_debugdata fixtures (P1..P4, A1..A13) --
# Benign .rodata (3840 bytes at offset 256 -> ends at 4096, so .gnu_debugdata
# begins at offset 4096, cleanly past canonical EROFS offset 1024).
rodata_clean = (b"\x90\x00\x91\x01\x92\x02\x93\x03" * 480)
assert len(rodata_clean) == 3840

xz_coinc64, dec_coinc64, magic_in_xz64 = make_coincidental_debugdata_xz(is64=True)
xz_coinc32, dec_coinc32, magic_in_xz32 = make_coincidental_debugdata_xz(is64=False)
xz_clean64, dec_clean64 = make_clean_debugdata_xz(is64=True)

# P1 / P2: synthetic ELF64 (LE) with genuine xz .gnu_debugdata containing
# coincidental e2 e1 f5 e0 strictly inside the section range.
elf_p1, meta_p1 = build_elf(
    [
        (".rodata", SHT_PROGBITS, SHF_ALLOC, rodata_clean),
        (".gnu_debugdata", SHT_PROGBITS, 0, xz_coinc64),
    ],
    is64=True,
    little_endian=True,
    start_offset=256,
)
p1_sec_off, p1_sec_sz = meta_p1[".gnu_debugdata"]
p1_magic_off = p1_sec_off + magic_in_xz64
assert p1_sec_off == 4096 and p1_sec_off < p1_magic_off and p1_magic_off + 4 < p1_sec_off + p1_sec_sz
assert elf_p1[p1_magic_off:p1_magic_off + 4] == EROFS_MAGIC
assert_clean_except(bytes(elf_p1), {p1_magic_off}, allowed_xz={p1_sec_off})
write_bytes("p01-elf64-coincidental.elf", bytes(elf_p1))

# P3: synthetic ELF32 (LE) variant of P1
elf_p3, meta_p3 = build_elf(
    [
        (".rodata", SHT_PROGBITS, SHF_ALLOC, rodata_clean),
        (".gnu_debugdata", SHT_PROGBITS, 0, xz_coinc32),
    ],
    is64=False,
    little_endian=True,
    start_offset=256,
)
p3_sec_off, p3_sec_sz = meta_p3[".gnu_debugdata"]
p3_magic_off = p3_sec_off + magic_in_xz32
assert p3_sec_off == 4096 and p3_sec_off < p3_magic_off and p3_magic_off + 4 < p3_sec_off + p3_sec_sz
assert elf_p3[p3_magic_off:p3_magic_off + 4] == EROFS_MAGIC
assert_clean_except(bytes(elf_p3), {p3_magic_off}, allowed_xz={p3_sec_off})
write_bytes("p03-elf32-coincidental.elf", bytes(elf_p3))

# P4: synthetic ELF64 (LE) baseline with clean .gnu_debugdata and NO EROFS magic
elf_p4, meta_p4 = build_elf(
    [
        (".rodata", SHT_PROGBITS, SHF_ALLOC, rodata_clean),
        (".gnu_debugdata", SHT_PROGBITS, 0, xz_clean64),
    ],
    is64=True,
    little_endian=True,
    start_offset=256,
)
assert_clean_except(bytes(elf_p4), set(), allowed_xz={meta_p4[".gnu_debugdata"][0]})
write_bytes("p04-elf64-baseline-clean.elf", bytes(elf_p4))

# A1: .gnu_debugdata decompresses to content containing a real EROFS image
a1_xz = lzma.compress(b"\xf0AVALON_INNER_A1" + real_img, format=lzma.FORMAT_XZ)
assert_clean_except(a1_xz, set(), allowed_xz={0})
elf_a1, meta_a1 = build_elf(
    [
        (".rodata", SHT_PROGBITS, SHF_ALLOC, rodata_clean),
        (".gnu_debugdata", SHT_PROGBITS, 0, a1_xz),
    ],
    is64=True,
    start_offset=256,
)
assert_clean_except(bytes(elf_a1), set(), allowed_xz={meta_a1[".gnu_debugdata"][0]})
write_bytes("a01-hidden-erofs.elf", bytes(elf_a1))

# A2a: .gnu_debugdata decompresses to an xz stream -> real EROFS (2 layers).
# Trailing zero padding ensures LZMA2 encodes the block in compressed mode so
# neither inner xz magic nor EROFS magic appears in raw outer .gnu_debugdata.
a2a_xz = lzma.compress(xz_real + b"\x00" * 4096, format=lzma.FORMAT_XZ)
assert_clean_except(a2a_xz, set(), allowed_xz={0})
elf_a2a, meta_a2a = build_elf(
    [
        (".rodata", SHT_PROGBITS, SHF_ALLOC, rodata_clean),
        (".gnu_debugdata", SHT_PROGBITS, 0, a2a_xz),
    ],
    is64=True,
    start_offset=256,
)
assert_clean_except(bytes(elf_a2a), set(), allowed_xz={meta_a2a[".gnu_debugdata"][0]})
write_bytes("a02a-nested-xz-erofs.elf", bytes(elf_a2a))

# A2b: .gnu_debugdata decompresses to a gzip stream -> real EROFS (2 layers).
gz_real = gzip.compress(real_img, compresslevel=6, mtime=0)
assert EROFS_MAGIC not in gz_real
a2b_xz = lzma.compress(gz_real + b"\x00" * 4096, format=lzma.FORMAT_XZ)
assert_clean_except(a2b_xz, set(), allowed_xz={0})
elf_a2b, meta_a2b = build_elf(
    [
        (".rodata", SHT_PROGBITS, SHF_ALLOC, rodata_clean),
        (".gnu_debugdata", SHT_PROGBITS, 0, a2b_xz),
    ],
    is64=True,
    start_offset=256,
)
assert_clean_except(bytes(elf_a2b), set(), allowed_xz={meta_a2b[".gnu_debugdata"][0]})
write_bytes("a02b-nested-gz-erofs.elf", bytes(elf_a2b))

# A3: corrupt xz in .gnu_debugdata (no EROFS magic anywhere)
a3_corrupt = bytearray(xz_clean64)
a3_corrupt[len(a3_corrupt) // 2] ^= 0xFF
a3_corrupt[len(a3_corrupt) // 2 + 1] ^= 0xAA
assert_clean_except(bytes(a3_corrupt), set(), allowed_xz={0})
elf_a3, meta_a3 = build_elf(
    [
        (".rodata", SHT_PROGBITS, SHF_ALLOC, rodata_clean),
        (".gnu_debugdata", SHT_PROGBITS, 0, bytes(a3_corrupt)),
    ],
    is64=True,
    start_offset=256,
)
assert_clean_except(bytes(elf_a3), set(), allowed_xz={meta_a3[".gnu_debugdata"][0]})
write_bytes("a03-corrupt-xz.elf", bytes(elf_a3))

# A4: truncated xz in .gnu_debugdata (no EROFS magic anywhere)
a4_trunc = xz_clean64[:max(24, len(xz_clean64) // 2)]
assert_clean_except(a4_trunc, set(), allowed_xz={0})
elf_a4, meta_a4 = build_elf(
    [
        (".rodata", SHT_PROGBITS, SHF_ALLOC, rodata_clean),
        (".gnu_debugdata", SHT_PROGBITS, 0, a4_trunc),
    ],
    is64=True,
    start_offset=256,
)
assert_clean_except(bytes(elf_a4), set(), allowed_xz={meta_a4[".gnu_debugdata"][0]})
write_bytes("a04-trunc-xz.elf", bytes(elf_a4))

# A5: xz bomb in .gnu_debugdata (~158 KiB compressed -> 1040 MiB > 1 GiB LIMIT,
# >6500:1 expansion ratio, bounded generation, no EROFS magic anywhere)
bomb_comp = lzma.LZMACompressor(format=lzma.FORMAT_XZ, preset=0)
zero_blk = b"\x00" * (16 << 20)
bomb_parts = [bomb_comp.compress(zero_blk) for _ in range(65)]
bomb_parts.append(bomb_comp.flush())
a5_bomb = b"".join(bomb_parts)
assert len(a5_bomb) < (1 << 20) and a5_bomb.startswith(XZ_MAGIC)
assert EROFS_MAGIC not in a5_bomb
elf_a5, _ = build_elf(
    [
        (".rodata", SHT_PROGBITS, SHF_ALLOC, rodata_clean),
        (".gnu_debugdata", SHT_PROGBITS, 0, a5_bomb),
    ],
    is64=True,
    start_offset=256,
)
assert EROFS_MAGIC not in bytes(elf_a5)
write_bytes("a05-xz-bomb.elf", bytes(elf_a5))

# A6: non-xz content in .gnu_debugdata (plain benign data, no EROFS magic)
a6_non_xz = b"NOT_AN_XZ_STREAM_JUST_PLAIN_BYTES\n" * 8
elf_a6, _ = build_elf(
    [
        (".rodata", SHT_PROGBITS, SHF_ALLOC, rodata_clean),
        (".gnu_debugdata", SHT_PROGBITS, 0, a6_non_xz),
    ],
    is64=True,
    start_offset=256,
)
assert_clean_except(bytes(elf_a6), set())
write_bytes("a06-non-xz.elf", bytes(elf_a6))

# A7a: trailing garbage appended after valid xz stream inside .gnu_debugdata (no EROFS magic)
a7a_data = xz_clean64 + b"TRAILING_GARBAGE_INSIDE_SECTION!"
assert_clean_except(a7a_data, set(), allowed_xz={0})
elf_a7a, meta_a7a = build_elf(
    [
        (".rodata", SHT_PROGBITS, SHF_ALLOC, rodata_clean),
        (".gnu_debugdata", SHT_PROGBITS, 0, a7a_data),
    ],
    is64=True,
    start_offset=256,
)
assert_clean_except(bytes(elf_a7a), set(), allowed_xz={meta_a7a[".gnu_debugdata"][0]})
write_bytes("a07a-trailing-garbage.elf", bytes(elf_a7a))

# A7b: real EROFS image appended after valid xz stream inside .gnu_debugdata
a7b_data = xz_clean64 + real_img
elf_a7b, meta_a7b = build_elf(
    [
        (".rodata", SHT_PROGBITS, SHF_ALLOC, rodata_clean),
        (".gnu_debugdata", SHT_PROGBITS, 0, a7b_data),
    ],
    is64=True,
    start_offset=256,
)
a7b_sec_off, _ = meta_a7b[".gnu_debugdata"]
assert_clean_except(
    bytes(elf_a7b),
    {a7b_sec_off + len(xz_clean64) + EROFS_SUPER_OFFSET},
    allowed_xz={a7b_sec_off},
)
write_bytes("a07b-trailing-erofs.elf", bytes(elf_a7b))

# A7c: two concatenated valid xz streams inside .gnu_debugdata (xz_clean64 + xz_clean64)
a7c_data = xz_clean64 + xz_clean64
assert_clean_except(a7c_data, set(), allowed_xz={0, len(xz_clean64)})
elf_a7c, meta_a7c = build_elf(
    [
        (".rodata", SHT_PROGBITS, SHF_ALLOC, rodata_clean),
        (".gnu_debugdata", SHT_PROGBITS, 0, a7c_data),
    ],
    is64=True,
    start_offset=256,
)
a7c_sec_off, _ = meta_a7c[".gnu_debugdata"]
assert_clean_except(
    bytes(elf_a7c),
    set(),
    allowed_xz={a7c_sec_off, a7c_sec_off + len(xz_clean64)},
)
write_bytes("a07c-concat-xz.elf", bytes(elf_a7c))

# A8a: valid .gnu_debugdata (with coincidental magic) + real EROFS in .rodata (also multi-hit!)
rodata_with_erofs = (b"\x90\x00" * 1024) + real_img + (b"\x90\x00" * 512)
elf_a8a, meta_a8a = build_elf(
    [
        (".rodata", SHT_PROGBITS, SHF_ALLOC, rodata_with_erofs),
        (".gnu_debugdata", SHT_PROGBITS, 0, xz_coinc64),
    ],
    is64=True,
    start_offset=256,
)
a8a_ro_off, _ = meta_a8a[".rodata"]
a8a_dd_off, _ = meta_a8a[".gnu_debugdata"]
assert_clean_except(
    bytes(elf_a8a),
    {a8a_ro_off + 2048 + EROFS_SUPER_OFFSET, a8a_dd_off + magic_in_xz64},
    allowed_xz={a8a_dd_off},
)
write_bytes("a08a-erofs-outside-rodata.elf", bytes(elf_a8a))

# A8b: valid .gnu_debugdata (with coincidental magic) + bare EROFS magic in .rodata
rodata_with_magic = bytearray(rodata_clean)
rodata_with_magic[2000:2004] = EROFS_MAGIC  # offset 256 + 2000 = 2256 (outside .gnu_debugdata)
elf_a8b, meta_a8b = build_elf(
    [
        (".rodata", SHT_PROGBITS, SHF_ALLOC, bytes(rodata_with_magic)),
        (".gnu_debugdata", SHT_PROGBITS, 0, xz_coinc64),
    ],
    is64=True,
    start_offset=256,
)
a8b_dd_off, _ = meta_a8b[".gnu_debugdata"]
assert_clean_except(
    bytes(elf_a8b),
    {256 + 2000, a8b_dd_off + magic_in_xz64},
    allowed_xz={a8b_dd_off},
)
write_bytes("a08b-magic-outside-rodata.elf", bytes(elf_a8b))

# A8c: valid .gnu_debugdata + EROFS magic appended AFTER the section header table
elf_a8c = bytearray(elf_p1)
tail_off = len(elf_a8c)
elf_a8c.extend(b"\x90\x00" * 32 + EROFS_MAGIC + b"\x90\x00" * 64)
assert_clean_except(
    bytes(elf_a8c),
    {p1_magic_off, tail_off + 64},
    allowed_xz={p1_sec_off},
)
write_bytes("a08c-magic-after-sht.elf", bytes(elf_a8c))

# A8d: valid .gnu_debugdata (with coincidental magic so clear=(sec_off, sec_end)
# is active) + full 4-byte EROFS magic immediately adjacent BEFORE section start
# (offset sec_off-4..sec_off). Proves the range check does not clear adjacent hits.
rodata_adj_before = bytearray(rodata_clean)
rodata_adj_before[-4:] = EROFS_MAGIC
elf_a8d, meta_a8d = build_elf(
    [
        (".rodata", SHT_PROGBITS, SHF_ALLOC, bytes(rodata_adj_before)),
        (".gnu_debugdata", SHT_PROGBITS, 0, xz_coinc64),
    ],
    is64=True,
    start_offset=256,
)
a8d_dd_off, _ = meta_a8d[".gnu_debugdata"]
assert a8d_dd_off == 4096
assert elf_a8d[a8d_dd_off - 4:a8d_dd_off] == EROFS_MAGIC
assert elf_a8d[a8d_dd_off:a8d_dd_off + len(XZ_MAGIC)] == XZ_MAGIC
assert_clean_except(
    bytes(elf_a8d),
    {a8d_dd_off - 4, a8d_dd_off + magic_in_xz64},
    allowed_xz={a8d_dd_off},
)
write_bytes("a08d-magic-adj-before.elf", bytes(elf_a8d))
write_bytes("a08d.off", f"{a8d_dd_off - 4}\n".encode("ascii"))

# A8e: valid .gnu_debugdata (with coincidental magic so clear=(sec_off, sec_end)
# is active) + full 4-byte EROFS magic immediately adjacent AFTER section end
# (offset sec_off+sec_sz..sec_off+sec_sz+4).
trailer_adj_after = EROFS_MAGIC + (b"\x90\x00" * 32)
elf_a8e, meta_a8e = build_elf(
    [
        (".rodata", SHT_PROGBITS, SHF_ALLOC, rodata_clean),
        (".gnu_debugdata", SHT_PROGBITS, 0, xz_coinc64),
        (".note.pad", SHT_PROGBITS, 0, trailer_adj_after),
    ],
    is64=True,
    start_offset=256,
)
a8e_dd_off, a8e_dd_sz = meta_a8e[".gnu_debugdata"]
a8e_end = a8e_dd_off + a8e_dd_sz
assert elf_a8e[a8e_dd_off:a8e_dd_off + len(XZ_MAGIC)] == XZ_MAGIC
assert elf_a8e[a8e_end:a8e_end + 4] == EROFS_MAGIC
assert_clean_except(
    bytes(elf_a8e),
    {a8e_dd_off + magic_in_xz64, a8e_end},
    allowed_xz={a8e_dd_off},
)
write_bytes("a08e-magic-adj-after.elf", bytes(elf_a8e))
write_bytes("a08e.off", f"{a8e_end}\n".encode("ascii"))

# A8g / A8h: corrupt-xz boundary straddle fail-closed cases (2 bytes outside
# .gnu_debugdata, 2 bytes corrupting xz start or trailing after xz end, so
# check_elf fails decompression with clear=None).
rodata_straddle_start = bytearray(rodata_clean)
rodata_straddle_start[-2:] = EROFS_MAGIC[:2]
dd_straddle_start = EROFS_MAGIC[2:] + xz_clean64[2:]
elf_a8g, meta_a8g = build_elf(
    [
        (".rodata", SHT_PROGBITS, SHF_ALLOC, bytes(rodata_straddle_start)),
        (".gnu_debugdata", SHT_PROGBITS, 0, dd_straddle_start),
    ],
    is64=True,
    start_offset=256,
)
a8g_dd_off, _ = meta_a8g[".gnu_debugdata"]
assert elf_a8g[a8g_dd_off - 2:a8g_dd_off + 2] == EROFS_MAGIC
write_bytes("a08g-corrupt-straddle-start.elf", bytes(elf_a8g))

dd_straddle_end = xz_clean64 + EROFS_MAGIC[:2]
trailer_straddle_end = EROFS_MAGIC[2:] + (b"\x90\x00" * 32)
elf_a8h, meta_a8h = build_elf(
    [
        (".rodata", SHT_PROGBITS, SHF_ALLOC, rodata_clean),
        (".gnu_debugdata", SHT_PROGBITS, 0, dd_straddle_end),
        (".note.pad", SHT_PROGBITS, 0, trailer_straddle_end),
    ],
    is64=True,
    start_offset=256,
)
a8h_dd_off, a8h_dd_sz = meta_a8h[".gnu_debugdata"]
a8h_end = a8h_dd_off + a8h_dd_sz
assert elf_a8h[a8h_end - 2:a8h_end + 2] == EROFS_MAGIC
write_bytes("a08h-corrupt-straddle-end.elf", bytes(elf_a8h))

# A8f (P-L103 boundary): top-level ELF whose .gnu_debugdata is completely valid
# (with coincidental magic at >= 4096) AND has EROFS magic at canonical offset 1024.
rodata_at_1024 = bytearray(rodata_clean)
# .rodata starts at 256, so offset 1024 in file is 1024 - 256 = 768 inside .rodata
rodata_at_1024[EROFS_SUPER_OFFSET - 256:EROFS_SUPER_OFFSET - 256 + 4] = EROFS_MAGIC
elf_a8f, meta_a8f = build_elf(
    [
        (".rodata", SHT_PROGBITS, SHF_ALLOC, bytes(rodata_at_1024)),
        (".gnu_debugdata", SHT_PROGBITS, 0, xz_coinc64),
    ],
    is64=True,
    start_offset=256,
)
assert elf_a8f[EROFS_SUPER_OFFSET:EROFS_SUPER_OFFSET + 4] == EROFS_MAGIC
a8f_dd_off, _ = meta_a8f[".gnu_debugdata"]
assert_clean_except(
    bytes(elf_a8f),
    {EROFS_SUPER_OFFSET, a8f_dd_off + magic_in_xz64},
    allowed_xz={a8f_dd_off},
)
write_bytes("a08f-magic-at-1024.elf", bytes(elf_a8f))

# A9a / A9b: overlapping section headers (.rodata extends into .gnu_debugdata)
# Section 1 (.rodata) sh_size is at shoff + 1*64 + 32 (ELF64).
for fname, base_elf, base_meta in [
    ("a09a-overlap-clean.elf", elf_p4, meta_p4),
    ("a09b-overlap-magic.elf", elf_p1, meta_p1),
]:
    ov = bytearray(base_elf)
    shoff = base_meta["_shoff"]
    ro_off, ro_sz = base_meta[".rodata"]
    # Extend .rodata by 32 bytes so it overlaps the start of .gnu_debugdata
    struct.pack_into("<Q", ov, shoff + 64 + 32, ro_sz + 32)
    write_bytes(fname, bytes(ov))

# A10a: e_shoff beyond EOF (no EROFS magic)
a10a = bytearray(elf_p4)
struct.pack_into("<Q", a10a, 40, len(a10a) + 4096)  # ELF64 e_shoff at offset 40
write_bytes("a10a-shoff-past-eof.elf", bytes(a10a))

# A10b: section sh_offset + sh_size beyond EOF (no EROFS magic)
a10b = bytearray(elf_p4)
struct.pack_into("<Q", a10b, meta_p4["_shoff"] + 2 * 64 + 32, len(a10b) + 4096)  # .gnu_debugdata sh_size
write_bytes("a10b-sec-past-eof.elf", bytes(a10b))

# A10c: bad e_shstrndx >= e_shnum (no EROFS magic)
a10c = bytearray(elf_p4)
struct.pack_into("<H", a10c, 62, 99)  # ELF64 e_shstrndx at offset 62
write_bytes("a10c-bad-shstrndx.elf", bytes(a10c))

# A10d: unterminated section name in .shstrtab (no EROFS magic)
elf_a10d, _ = build_elf(
    [
        (".rodata", SHT_PROGBITS, SHF_ALLOC, rodata_clean),
        (".gnu_debugdata", SHT_PROGBITS, 0, xz_clean64),
    ],
    is64=True,
    start_offset=256,
    unterminated_shstrtab=True,
)
write_bytes("a10d-unterm-shstrtab.elf", bytes(elf_a10d))

# A10e: truncated ELF header (shorter than 64-byte ELF64 header, no EROFS magic)
write_bytes("a10e-trunc-ehdr.elf", b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00")

# A11a / A11b: two .gnu_debugdata sections (both valid xz, non-overlapping)
elf_a11a, _ = build_elf(
    [
        (".rodata", SHT_PROGBITS, SHF_ALLOC, rodata_clean),
        (".gnu_debugdata", SHT_PROGBITS, 0, xz_clean64),
        (".gnu_debugdata", SHT_PROGBITS, 0, xz_clean64),
    ],
    is64=True,
    start_offset=256,
)
write_bytes("a11a-two-sections-clean.elf", bytes(elf_a11a))

elf_a11b, _ = build_elf(
    [
        (".rodata", SHT_PROGBITS, SHF_ALLOC, rodata_clean),
        (".gnu_debugdata", SHT_PROGBITS, 0, xz_coinc64),
        (".gnu_debugdata", SHT_PROGBITS, 0, xz_clean64),
    ],
    is64=True,
    start_offset=256,
)
write_bytes("a11b-two-sections-magic.elf", bytes(elf_a11b))

# A12a: standalone file named .gnu_debugdata containing the exact raw xz bytes
# from P1 (coincidental magic inside xz, but NOT inside an ELF -> REJECTED).
write_bytes("a12a-standalone-p1/.gnu_debugdata", xz_coinc64)

# A13: big-endian ELF64 with valid .gnu_debugdata containing coincidental magic
elf_a13, meta_a13 = build_elf(
    [
        (".rodata", SHT_PROGBITS, SHF_ALLOC, rodata_clean),
        (".gnu_debugdata", SHT_PROGBITS, 0, xz_coinc64),
    ],
    is64=True,
    little_endian=False,
    start_offset=256,
)
a13_sec_off, a13_sec_sz = meta_a13[".gnu_debugdata"]
a13_magic_off = a13_sec_off + magic_in_xz64
assert elf_a13[a13_magic_off:a13_magic_off + 4] == EROFS_MAGIC
assert_clean_except(bytes(elf_a13), {a13_magic_off}, allowed_xz={a13_sec_off})
write_bytes("a13-big-endian.elf", bytes(elf_a13))
PY
then
    ok "0   embedded real mkfs.erofs 1.9.4 + Cycle 5 ELF/.gnu_debugdata fixtures verified"
else
    nok "0   failed to verify/build Cycle 5 EROFS/ELF test fixtures"
    echo "key-isolation-erofs-test: $pass passed, $fails failed"
    exit 1
fi

echo "== 1. real minimal EROFS image as top-level file (release & test modes)"
reject_erofs "1a  real EROFS top-level file (release)" 0 "$T/c01-real.img"
reject_erofs "1b  real EROFS top-level file (test)"    1 "$T/c01-real.img"

echo "== 2. real EROFS embedded at nonzero offsets (release & test modes)"
reject_erofs "2a  real EROFS embedded at +3000 B (release)"   0 "$T/c02-embed-3000.bin"
reject_erofs "2b  real EROFS embedded at +100000 B (release)" 0 "$T/c02-embed-100000.bin"
reject_erofs "2c  real EROFS embedded at +3000 B (test)"      1 "$T/c02-embed-3000.bin"

echo "== 3. real EROFS inside unpacked containers (tar, gzip, xz, tar.xz)"
reject_erofs_member "3a  real EROFS inside tar archive (member inspected)"                  0 "!payload/rootfs.bin"        "$T/c03-real.tar"
reject_erofs        "3b  real EROFS gzip-compressed"                                     0 "$T/c03-real.gz"
reject_erofs        "3c  real EROFS xz-compressed"                                       0 "$T/c03-real.xz"
reject_erofs        "3d  real EROFS inside tar.xz (2 layers)"                            0 "$T/c03-real.tar.xz"
reject_erofs_member "3e  xz-compressed real EROFS inside tar (no raw EROFS magic in tar)" 0 "!payload/rootfs.bin.xz[xz]" "$T/c03-real-member-xz.tar"

echo "== 4. truncated EROFS candidates (fail closed)"
reject_erofs "4a  truncated immediately after 4-byte magic (1028 B)" 0 "$T/c04-trunc-after-magic.img"
reject_erofs "4b  truncated mid-superblock (1088 B, 64 B of sb)"     0 "$T/c04-trunc-mid-sb.img"
reject_erofs "4c  truncated right after 128 B superblock (1152 B)"   0 "$T/c04-trunc-after-sb.img"
reject_erofs "4d  embedded (+3000 B) truncated mid-superblock"       0 "$T/c04-embed-trunc-mid-sb.bin"
reject_erofs "4e  embedded (+3000 B) full 128 B sb, blkszbits=12, sb_extslots=4 runs past EOF" 0 "$T/c04-embed-extslots-eof.bin"

echo "== 5. ambiguous / unsupported candidates (embedded at +3000 B, fail closed)"
reject_erofs "5a  unknown feature_incompat bit 0x80000000 (valid CRC32C)" 0 "$T/c05-incompat.bin"
reject_erofs "5b  corrupted superblock checksum (SB_CHKSUM set)"          0 "$T/c05-bad-csum.bin"
reject_erofs "5c  unusual nonzero sb_extslots=4 (valid CRC32C)"           0 "$T/c05-extslots.bin"

echo "== 6. damaged-but-recognisable candidates (embedded at +3000 B, fail closed)"
reject_erofs "6a  damaged real superblock: blocks_lo (+36) altered 1->999999" 0 "$T/c06-dmg-blocks.bin"
reject_erofs "6b  damaged real superblock: inos (+16) altered 2->0x12345678"  0 "$T/c06-dmg-inos.bin"

echo "== 7. P-M29: non-ELF accidental 4-byte e2 e1 f5 e0 now REJECTED (release & test modes)"
reject_erofs "7a  sc-update-list collision mimic (blkszbits=92, extslots=69) (release)" 0 "$T/c07-sc-collision.bin"
reject_erofs "7b  sc-update-list collision mimic (blkszbits=92, extslots=69) (test)"    1 "$T/c07-sc-collision.bin"
reject_erofs "7c  high-entropy PRNG binary with accidental magic at 5 offsets"          0 "$T/c07-multi-random.bin"
reject_erofs "7d  accidental collision inside xz-compressed non-ELF payload"            0 "$T/c07-sc-collision.xz"

echo "== 8. boundary: magic at offset < 1024 (fail closed, no OOB seek)"
reject_erofs "8a  head-trimmed real EROFS superblock at offset 0"    0 "$T/c08-off-0.bin"
reject_erofs "8b  head-trimmed real EROFS superblock at offset 100"  0 "$T/c08-off-100.bin"
reject_erofs "8c  head-trimmed real EROFS superblock at offset 1023" 0 "$T/c08-off-1023.bin"
reject_erofs "8d  4-byte magic-only truncated file at offset 0"      0 "$T/c08-off-0-magic-only.bin"

echo "== 9. boundary: top-level magic at exact offset 1024 (pre-existing detect() stays REJECTED)"
reject_erofs "9a  top-level magic at canonical offset 1024 (impossible sb REJECTED)" 0 "$T/c09-off-1024-impossible.bin"
reject_erofs "9b  top-level magic at canonical offset 1024 with valid superblock"    0 "$T/c09-off-1024-valid.img"

echo "== 10. chunk boundary (~9 MiB, CHUNK=8 MiB, OVERLAP=256 KiB; P-M29: 10d/10e REJECTED)"
reject_erofs "10a valid embedded EROFS: 4-byte magic straddles 8 MiB (8388606)"  0 "$T/c10-chunk-straddle-magic.bin"
reject_erofs "10b valid embedded EROFS: 128 B superblock straddles 8 MiB"        0 "$T/c10-chunk-straddle-sb.bin"
reject_erofs "10c valid embedded EROFS: 1024 B preamble straddles 8 MiB"         0 "$T/c10-chunk-straddle-pre.bin"
reject_erofs "10d accidental magic straddling 8 MiB (8388606) and post-boundary" 0 "$T/c10-chunk-accidental-straddle.bin"
reject_erofs "10e accidental magic with candidate superblock straddling 8 MiB"   0 "$T/c10-chunk-accidental-sb.bin"

echo "== 11. --gaps mode on gap-<start>-<length> files (P-M29: 11c/11d REJECTED)"
reject_erofs "11a --gaps valid embedded EROFS (release)"    0 --gaps "$T/c11-gaps-valid"
reject_erofs "11b --gaps valid embedded EROFS (test)"       1 --gaps "$T/c11-gaps-valid"
reject_erofs "11c --gaps accidental sequence (release)"     0 --gaps "$T/c11-gaps-accidental"
reject_erofs "11d --gaps accidental sequence (test)"        1 --gaps "$T/c11-gaps-accidental"

echo "== 13. no filename / path exemptions (P-M29: 13f REJECTED)"
reject_erofs        "13a valid EROFS saved as .gnu_debugdata"                                         0 "$T/c13-dot-debugdata"
reject_erofs        "13b valid EROFS saved as usr/libexec/avalonos/sc-update-list"                    0 "$T/c13-sc-top"
reject_erofs        "13c embedded valid EROFS in usr/libexec/avalonos/sc-update-list"                 0 "$T/c13-sc-embed"
reject_erofs_member "13d valid EROFS tar member named .gnu_debugdata (member inspected)"              0 "!.gnu_debugdata"     "$T/c13-names.tar"
reject_erofs        "13e xz filler+real EROFS (+3000 B)+filler saved as .gnu_debugdata"               0 "$T/c13-xz-debugdata-real/.gnu_debugdata"
reject_erofs        "13f xz filler+accidental collision mimic (+3000 B)+filler saved as .gnu_debugdata" 0 "$T/c13-xz-debugdata-acc/.gnu_debugdata"
reject_erofs_member "13g xz-compressed real EROFS tar member .gnu_debugdata (no raw EROFS magic)"     0 "!.gnu_debugdata[xz]" "$T/c13-names-xz.tar"

echo "== D. P-H10 / P-M29: all blkszbits & spoofed EROFS variants REJECTED (raw + wrappers)"
reject_erofs "D1  real EROFS (+3000 B) with blkszbits=0 (sb_extslots=0, dirblkbits=0)"   0 "$T/d01-blkszbits-0.bin"
reject_erofs "D2  real EROFS (+3000 B) with blkszbits=8 (sb_extslots=0, dirblkbits=0)"   0 "$T/d02-blkszbits-8.bin"
reject_erofs "D3  real EROFS (+3000 B) with blkszbits=17 (sb_extslots=0, dirblkbits=0)"  0 "$T/d03-blkszbits-17.bin"
reject_erofs "D4  real EROFS (+3000 B) with blkszbits=92 (sb_extslots=0, dirblkbits=0)"  0 "$T/d04-blkszbits-92.bin"
reject_erofs "D5  real EROFS (+3000 B) with blkszbits=255 (sb_extslots=0, dirblkbits=0)" 0 "$T/d05-blkszbits-255.bin"

# P-H10 / P-M29: all three spoof shapes across raw, tar, gz, xz, tar.gz, standalone .gnu_debugdata
reject_erofs        "D6a-raw     3-field spoof (blkszbits=92, extslots=225, dirblkbits=60) raw embedded"           0 "$T/d06a-3field-raw.bin"
reject_erofs_member "D6a-tar     3-field spoof inside tar (member inspected)"                                      0 "!payload/spoof.bin" "$T/d06a-3field.tar"
reject_erofs        "D6a-gz      3-field spoof gzip-compressed"                                                    0 "$T/d06a-3field.bin.gz"
reject_erofs        "D6a-xz      3-field spoof xz-compressed"                                                      0 "$T/d06a-3field.bin.xz"
reject_erofs_member "D6a-tar.gz  3-field spoof inside tar.gz (member inspected)"                                   0 "!payload/spoof.bin" "$T/d06a-3field.tar.gz"
reject_erofs        "D6a-dbg     3-field spoof saved as standalone .gnu_debugdata"                                 0 "$T/d06a-3field-standalone/.gnu_debugdata"

reject_erofs        "D6b-raw     2-field spoof (blkszbits=92, extslots=225) raw embedded"                          0 "$T/d06b-2field-ext-raw.bin"
reject_erofs_member "D6b-tar     2-field spoof (blkszbits+extslots) inside tar (member inspected)"                 0 "!payload/spoof.bin" "$T/d06b-2field-ext.tar"
reject_erofs        "D6b-gz      2-field spoof (blkszbits+extslots) gzip-compressed"                               0 "$T/d06b-2field-ext.bin.gz"
reject_erofs        "D6b-xz      2-field spoof (blkszbits+extslots) xz-compressed"                                 0 "$T/d06b-2field-ext.bin.xz"
reject_erofs_member "D6b-tar.gz  2-field spoof (blkszbits+extslots) inside tar.gz (member inspected)"              0 "!payload/spoof.bin" "$T/d06b-2field-ext.tar.gz"
reject_erofs        "D6b-dbg     2-field spoof (blkszbits+extslots) saved as standalone .gnu_debugdata"            0 "$T/d06b-2field-ext-standalone/.gnu_debugdata"

reject_erofs        "D6c-raw     2-field spoof (blkszbits=92, dirblkbits=60) raw embedded"                         0 "$T/d06c-2field-dir-raw.bin"
reject_erofs_member "D6c-tar     2-field spoof (blkszbits+dirblkbits) inside tar (member inspected)"               0 "!payload/spoof.bin" "$T/d06c-2field-dir.tar"
reject_erofs        "D6c-gz      2-field spoof (blkszbits+dirblkbits) gzip-compressed"                             0 "$T/d06c-2field-dir.bin.gz"
reject_erofs        "D6c-xz      2-field spoof (blkszbits+dirblkbits) xz-compressed"                               0 "$T/d06c-2field-dir.bin.xz"
reject_erofs_member "D6c-tar.gz  2-field spoof (blkszbits+dirblkbits) inside tar.gz (member inspected)"            0 "!payload/spoof.bin" "$T/d06c-2field-dir.tar.gz"
reject_erofs        "D6c-dbg     2-field spoof (blkszbits+dirblkbits) saved as standalone .gnu_debugdata"          0 "$T/d06c-2field-dir-standalone/.gnu_debugdata"

reject_erofs "D7  accidental collision mimic with real sc-update-list fields (blkszbits=124, extslots=225, dirblkbits=60)" 0 "$T/d07-sc-real-fields.bin"
reject_erofs "D8  real EROFS (+3000 B) with legal blkszbits=12 and dirblkbits=3"                                           0 "$T/d08-legal-blkszbits-dirblkbits-3.bin"
reject_erofs "D9  real EROFS top-level file with blkszbits=92 (canonical offset 1024 detect())"                            0 "$T/d09-top-level-blkszbits-92.img"

echo "== M. P-L103 multi-hit non-ELF cases"
reject_erofs_offsets "M1  non-ELF with accidental magic (+3000 B) AND real embedded EROFS (+20000 B)" 0 "3000,21024"       "$T/m01-accidental-and-real.bin"
reject_erofs_offsets "M2  non-ELF with three real embedded EROFS images (+3000, +12000, +24000 B)"    0 "4024,13024,25024" "$T/m02-multi-real-erofs.bin"

echo "== P. positive ELF .gnu_debugdata tests (P-I128 OK banner verified)"
allow_case "P1  synthetic ELF64 (LE) with genuine xz .gnu_debugdata containing coincidental magic (release)" 0 "$T/p01-elf64-coincidental.elf"
allow_case "P2  synthetic ELF64 (LE) with genuine xz .gnu_debugdata containing coincidental magic (test)"    1 "$T/p01-elf64-coincidental.elf"
allow_case "P3  synthetic ELF32 (LE) with genuine xz .gnu_debugdata containing coincidental magic (release)" 0 "$T/p03-elf32-coincidental.elf"
allow_case "P4  synthetic ELF64 (LE) baseline with clean .gnu_debugdata and no EROFS magic (release)"        0 "$T/p04-elf64-baseline-clean.elf"

echo "== A. adversarial ELF .gnu_debugdata tests (fail closed)"
reject_reason "A1   .gnu_debugdata decompresses to content containing real EROFS"               0 "erofs_debugdata"    "$T/a01-hidden-erofs.elf"
reject_reason "A2a  .gnu_debugdata decompresses to xz stream -> real EROFS (2 layers)"          0 "erofs_debugdata"    "$T/a02a-nested-xz-erofs.elf"
reject_reason "A2b  .gnu_debugdata decompresses to gzip stream -> real EROFS (2 layers)"        0 "erofs_debugdata"    "$T/a02b-nested-gz-erofs.elf"
reject_reason "A3   corrupt xz in .gnu_debugdata (no EROFS magic)"                              0 "debugdata"          "$T/a03-corrupt-xz.elf"
reject_reason "A4   truncated xz in .gnu_debugdata (no EROFS magic)"                            0 "debugdata"          "$T/a04-trunc-xz.elf"
reject_reason "A5   xz bomb in .gnu_debugdata (>1 GiB decompressed, no EROFS magic)"            0 "debugdata"          "$T/a05-xz-bomb.elf"
reject_reason "A6   non-xz content in .gnu_debugdata (no EROFS magic)"                          0 "debugdata"          "$T/a06-non-xz.elf"
reject_reason "A7a  trailing garbage after xz inside .gnu_debugdata (no EROFS magic)"           0 "debugdata"          "$T/a07a-trailing-garbage.elf"
reject_reason "A7b  real EROFS image appended after xz inside .gnu_debugdata"                   0 "debugdata_or_erofs" "$T/a07b-trailing-erofs.elf"
reject_reason "A7c  two concatenated valid xz streams inside .gnu_debugdata (no EROFS magic)"   0 "debugdata"          "$T/a07c-concat-xz.elf"
reject_erofs  "A8a  valid .gnu_debugdata (coincidental magic) + real EROFS in .rodata"          0 "$T/a08a-erofs-outside-rodata.elf"
reject_erofs  "A8b  valid .gnu_debugdata (coincidental magic) + bare EROFS magic in .rodata"    0 "$T/a08b-magic-outside-rodata.elf"
reject_erofs  "A8c  valid .gnu_debugdata (coincidental magic) + EROFS magic after section tbl"  0 "$T/a08c-magic-after-sht.elf"
a8d_off="$(<"$T/a08d.off")"
a8e_off="$(<"$T/a08e.off")"
reject_erofs_offsets "A8d  valid .gnu_debugdata (coincidental magic) + EROFS magic adjacent before start (sec_off-4..sec_off)" 0 "$a8d_off" "$T/a08d-magic-adj-before.elf"
reject_erofs_offsets "A8e  valid .gnu_debugdata (coincidental magic) + EROFS magic adjacent after end (sec_off+sec_sz)"        0 "$a8e_off" "$T/a08e-magic-adj-after.elf"
reject_erofs         "A8f  valid .gnu_debugdata (coincidental magic) + EROFS magic at offset 1024"                             0 "$T/a08f-magic-at-1024.elf"
reject_reason        "A8g  corrupt-xz boundary straddle at .gnu_debugdata start (fail closed: xz corrupt + EROFS)"             0 "debugdata_or_erofs" "$T/a08g-corrupt-straddle-start.elf"
reject_reason        "A8h  corrupt-xz boundary straddle at .gnu_debugdata end (fail closed: trailing bytes + EROFS)"           0 "debugdata_or_erofs" "$T/a08h-corrupt-straddle-end.elf"
reject_reason "A9a  overlapping section headers (.rodata overlaps .gnu_debugdata, no magic)"    0 "elf"                "$T/a09a-overlap-clean.elf"
reject_reason "A9b  overlapping section headers (.rodata overlaps .gnu_debugdata, with magic)"  0 "elf"                "$T/a09b-overlap-magic.elf"
reject_reason "A10a malformed ELF: e_shoff beyond EOF (no EROFS magic)"                         0 "elf"                "$T/a10a-shoff-past-eof.elf"
reject_reason "A10b malformed ELF: section offset+size beyond EOF (no EROFS magic)"             0 "elf"                "$T/a10b-sec-past-eof.elf"
reject_reason "A10c malformed ELF: bad e_shstrndx >= e_shnum (no EROFS magic)"                  0 "elf"                "$T/a10c-bad-shstrndx.elf"
reject_reason "A10d malformed ELF: unterminated section name in .shstrtab (no EROFS magic)"     0 "elf"                "$T/a10d-unterm-shstrtab.elf"
reject_reason "A10e malformed ELF: truncated ELF header (no EROFS magic)"                       0 "elf"                "$T/a10e-trunc-ehdr.elf"
reject_reason "A11a two .gnu_debugdata sections (both clean xz)"                                0 "elf_or_debugdata"   "$T/a11a-two-sections-clean.elf"
reject_reason "A11b two .gnu_debugdata sections (one with coincidental magic)"                  0 "elf_or_debugdata"   "$T/a11b-two-sections-magic.elf"
reject_erofs  "A12a standalone .gnu_debugdata holding raw P1 xz bytes (coincidental magic)"     0 "$T/a12a-standalone-p1/.gnu_debugdata"
reject_erofs  "A12b standalone .gnu_debugdata holding real EROFS image (no filename exemption)" 0 "$T/c13-dot-debugdata/.gnu_debugdata"
allow_case    "A13  big-endian ELF64 with .gnu_debugdata containing coincidental magic"         0 "$T/a13-big-endian.elf"

# Helper: verify that a real target file actually contains raw EROFS magic so
# an ALLOWED verdict proves the clearing path was exercised (P-I128).
verify_raw_magic() {
    local desc="$1" path="$2"
    local offsets="" pyrc=0
    offsets="$(python3 - "$path" <<'PY'
import sys
magic = b"\xe2\xe1\xf5\xe0"
data = open(sys.argv[1], "rb").read()
offs = []
i = data.find(magic)
while i >= 0:
    offs.append(str(i))
    i = data.find(magic, i + 1)
if not offs:
    sys.exit(1)
print(",".join(offs[:8]))
PY
)" || pyrc=$?
    if [[ $pyrc -eq 0 ]]; then
        ok "$desc (raw EROFS magic present at offset(s): $offsets)"
    else
        nok "$desc (expected raw EROFS magic e2 e1 f5 e0 not found in $path)"
    fi
}

# Helper: run signed-RPM positive + adversarial appended-data tests.
# Note: appending bytes to a signed RPM invalidates its RPM signature so
# rpmkeys -Kv rejects rpm-2/rpm-3 before the trailing-payload check runs;
# reject_signed_rpm_appended enforces rc=1 and reports the actual rejection
# stage honestly without claiming it proved the trailing-bytes check.
run_signed_rpm_tests() {
    local rpm_path="$1" rpm_build="$2" label="$3"
    verify_raw_magic "rpm-0  real signed RPM contains raw coincidental EROFS magic ($label)" "$rpm_path"
    allow_case       "rpm-1  real signed RPM allowed (AVALONOS_TEST_BUILD=$rpm_build): $label" "$rpm_build" "$rpm_path"

    python3 - "$rpm_path" "$T/c01-real.img" "$T/rpm-trailing-erofs.rpm" "$T/rpm-trailing-bytes.rpm" <<'PY'
import hashlib, sys
rpm_bytes = open(sys.argv[1], "rb").read()
erofs_img = open(sys.argv[2], "rb").read()
with open(sys.argv[3], "wb") as f:
    f.write(rpm_bytes + erofs_img)
# Deterministic nonzero trailing bytes (no NUL, no EROFS magic)
raw = hashlib.shake_256(b"rpm-trailing-nonzero-bytes").digest(128)
trail = bytes(b if b != 0 else 0x5A for b in raw)[:64]
assert b"\xe2\xe1\xf5\xe0" not in trail and b"\x00" not in trail
with open(sys.argv[4], "wb") as f:
    f.write(rpm_bytes + trail)
PY
    reject_signed_rpm_appended "rpm-2  real signed RPM with EROFS image appended after payload"          "$rpm_build" "$T/rpm-trailing-erofs.rpm"
    reject_signed_rpm_appended "rpm-3  real signed RPM with random nonzero trailing bytes after payload" "$rpm_build" "$T/rpm-trailing-bytes.rpm"
}

echo "== optional: real sc-update-list binary or signed RPM"
rpm_tested=0
if [[ -n $SC_TARGET ]]; then
    sc_real="$(python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$SC_TARGET")"
    if [[ ! -f $sc_real || ! -r $sc_real ]]; then
        nok "opt sc-update-list target is not a readable regular file: $SC_TARGET"
    else
        sc_is_rpm="$(python3 -c 'import sys; h = open(sys.argv[1], "rb").read(4); print(1 if h == b"\xed\xab\xee\xdb" else 0)' "$sc_real")"
        if [[ $sc_is_rpm == 1 ]]; then
            sc_build="${AVALONOS_TEST_BUILD:-0}"
            run_signed_rpm_tests "$sc_real" "$sc_build" "$SC_TARGET"
            rpm_tested=1
        else
            verify_raw_magic "opt-0 real sc-update-list ELF contains raw coincidental EROFS magic: $SC_TARGET" "$sc_real"
            if [[ -n ${AVALONOS_TEST_BUILD:-} ]]; then
                allow_case "opt-1 real sc-update-list binary allowed (AVALONOS_TEST_BUILD=$AVALONOS_TEST_BUILD): $SC_TARGET" "$AVALONOS_TEST_BUILD" "$sc_real"
            else
                allow_case "opt-1 real sc-update-list binary allowed (release): $SC_TARGET" 0 "$sc_real"
                allow_case "opt-2 real sc-update-list binary allowed (test): $SC_TARGET"    1 "$sc_real"
            fi
        fi
    fi
else
    echo "SKIP: real sc-update-list/RPM check (pass PATH arg or set AVALONOS_SC_UPDATE_LIST)"
fi

echo "== optional: full signed release repo dir (AVALONOS_RELEASE_REPO)"
if [[ -n $RELEASE_REPO ]]; then
    repo_real="$(python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$RELEASE_REPO")"
    if [[ ! -d $repo_real || ! -r $repo_real ]]; then
        nok "repo AVALONOS_RELEASE_REPO is not a readable directory: $RELEASE_REPO"
    else
        allow_case "repo-1 signed release repo dir allowed (release): $RELEASE_REPO" 0 "$repo_real"
        if [[ $rpm_tested -eq 0 ]]; then
            repo_rpm="$(python3 - "$repo_real" <<'PY'
import os, sys
magic = b"\xe2\xe1\xf5\xe0"
root = sys.argv[1]
for dp, _, fns in os.walk(root):
    for n in sorted(fns):
        if not n.endswith(".rpm"):
            continue
        p = os.path.join(dp, n)
        try:
            with open(p, "rb") as f:
                data = f.read()
        except OSError:
            continue
        if data[:4] == b"\xed\xab\xee\xdb" and magic in data:
            print(p)
            sys.exit(0)
PY
)"
            if [[ -n $repo_rpm ]]; then
                run_signed_rpm_tests "$repo_rpm" 0 "$(basename "$repo_rpm")"
                rpm_tested=1
            fi
        fi
    fi
else
    echo "SKIP: signed release repo check (set AVALONOS_RELEASE_REPO=/path/to/signed/repo/dir)"
fi

if [[ $rpm_tested -eq 0 ]]; then
    echo "SKIP: signed RPM payload-clearing & appended-data adversarial tests (unsigned RPMs cannot pass rpmkeys -K; pass a real signed RPM or AVALONOS_RELEASE_REPO)"
fi

echo "key-isolation-erofs-test: $pass passed, $fails failed"
[[ $fails -eq 0 ]]
