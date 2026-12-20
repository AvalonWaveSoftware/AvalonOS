#!/usr/bin/env bash
# QA-046D-H1 (AvalonOS v0.4.6 Cycle 4): offline defense-in-depth tests for
# bounded structural EROFS superblock validation in scripts/check-key-isolation.sh.
#
# Usage:
#   testing/offline/key-isolation-erofs-test.sh [SC_UPDATE_LIST_OR_RPM]
#   AVALONOS_SC_UPDATE_LIST=/path/to/sc-update-list-or-rpm \
#       testing/offline/key-isolation-erofs-test.sh
#
# Offline, deterministic, no network, no secrets, no binary files in repo:
# embeds the real 4096-byte mkfs.erofs 1.9.4 minimal image as base64 and
# verifies its SHA-256 at runtime before constructing test fixtures in a
# temporary directory cleaned up via EXIT trap.
#
# Standards: Core Rules 1-10 (esp. Rules 1, 2, 6, 9), NIST SSDF PW.4-PW.6,
# SP 800-53 SI-10/SI-11/SI-17, MITRE CWE-20/CWE-125/CWE-703.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
KI="$ROOT/scripts/check-key-isolation.sh"
SC_TARGET="${1:-${AVALONOS_SC_UPDATE_LIST:-}}"

missing=
for t in python3 rpm rpmkeys rpm2cpio cpio gpg gpgv zstd; do
    command -v "$t" >/dev/null 2>&1 || missing="$missing $t"
done
if [[ -n $missing ]]; then
    echo "SKIP: key-isolation-erofs-test needs:$missing"
    exit 0
fi

[[ -x $KI && -s $ROOT/upstream-netinst.sha256 ]] || {
    echo "FAIL  missing check-key-isolation.sh or upstream-netinst.sha256" >&2
    exit 1
}

T="$(mktemp -d)"
trap 'rm -rf -- "$T"' EXIT

pass=0
fails=0
ok()  { echo "ok    $*"; pass=$((pass + 1)); }
nok() { echo "FAIL  $*"; fails=$((fails + 1)); }

# Assert check-key-isolation.sh accepts (exit 0).
allow_case() {
    local desc="$1" build="$2"
    shift 2
    local rc=0
    AVALONOS_TEST_BUILD="$build" "$KI" "$@" >"$T/out" 2>&1 || rc=$?
    if [[ $rc -eq 0 ]]; then
        ok "$desc"
    else
        nok "$desc (exit $rc, expected 0)"
        sed -n '1,6s/^/      /p' "$T/out"
    fi
}

# Assert check-key-isolation.sh rejects specifically as an uninspectable EROFS
# candidate (exit 1, FAIL banner for expected build kind, and every FAIL line's
# rejection reason itself -- not just the file path or TMPDIR -- mentions erofs
# and "cannot be inspected"). Rejects exit 2 (missing tool/usage), crashes, or
# rejections for unrelated reasons. When require_layer is non-empty, also
# requires at least one FAIL line's layer field to contain require_layer
# (proving archive member unpacking/decompression actually inspected that
# member rather than only hitting raw container bytes).
_reject_erofs() {
    local desc="$1" build="$2" require_layer="$3"
    shift 3
    local kind="release"
    if [[ $build == 1 ]]; then kind="test"; fi
    local rc=0
    AVALONOS_TEST_BUILD="$build" "$KI" "$@" >"$T/out" 2>&1 || rc=$?
    if [[ $rc -eq 0 ]]; then
        nok "$desc (accepted, expected REJECTED)"
    elif [[ $rc -ne 1 ]]; then
        nok "$desc (exit $rc, expected 1)"
        sed -n '1,6s/^/      /p' "$T/out"
    else
        local reason pyrc=0
        reason="$(python3 - "$T/out" "$kind" "$T" "$require_layer" <<'PY'
import re, sys

out_path, kind, tmpdir, req_layer = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
prefix = f"check-key-isolation ({kind}): FAIL "
with open(out_path, "r", encoding="utf-8", errors="replace") as f:
    fail_lines = [l.rstrip("\r\n") for l in f if l.startswith(prefix)]
if not fail_lines:
    sys.exit(1)

first_summary = None
matched_summary = None
for line in fail_lines:
    body = line[len(prefix):].replace(tmpdir, "<T>")
    # Format from check-key-isolation.sh: "<arg>: <rel_or_layer>: <reason>"
    parts = body.split(": ", 2)
    layer = parts[1] if len(parts) == 3 else ""
    msg = parts[2] if len(parts) == 3 else parts[-1]
    if not (re.search(r"erofs", msg, re.I) and "cannot be inspected" in msg):
        sys.exit(1)
    summary = body.replace("<T>/", "")[:110]
    if first_summary is None:
        first_summary = summary
    if req_layer and req_layer in layer and matched_summary is None:
        matched_summary = summary

if req_layer and matched_summary is None:
    sys.exit(2)

print(matched_summary or first_summary)
PY
)" || pyrc=$?
        if [[ $pyrc -eq 2 ]]; then
            nok "$desc (exit 1 without expected member layer '$require_layer')"
            sed -n '1,8s/^/      /p' "$T/out"
        elif [[ $pyrc -ne 0 ]]; then
            nok "$desc (exit 1 without expected erofs/cannot-be-inspected reason)"
            sed -n '1,6s/^/      /p' "$T/out"
        else
            ok "$desc -- (${kind}): FAIL $reason"
        fi
    fi
}

reject_erofs() {
    local desc="$1" build="$2"
    shift 2
    _reject_erofs "$desc" "$build" "" "$@"
}

reject_erofs_member() {
    local desc="$1" build="$2" require_layer="$3"
    shift 3
    _reject_erofs "$desc" "$build" "$require_layer" "$@"
}

# Build all deterministic fixtures in $T and verify the embedded real EROFS
# image SHA-256 and superblock invariants.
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
from typing import Optional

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
    b"\x1f\x8b\x08", b"\xfd7zXZ\x00", b"\x28\xb5\x2f\xfd", b"BZh",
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


def write_bytes(relpath: str, data: bytes) -> str:
    full = os.path.join(T, relpath)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "wb") as f:
        f.write(data)
    return full


def make_filler(seed: bytes, length: int) -> bytearray:
    """Deterministic high-entropy non-magic filler scrubbed of scanner magics."""
    buf = bytearray(hashlib.shake_256(seed).digest(length))
    # Neutral non-format header (avoids lzma-alone, zlib, pgpz, utf16, tar, etc.).
    if length >= 16:
        buf[0:16] = b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00"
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


def assert_clean_except_erofs(data: bytes, expected_erofs_offsets: set[int]) -> None:
    """Ensure no unintended EMBED_BAD/CARVE magic exists in an ALLOWED fixture."""
    for m in FORBIDDEN_MAGICS:
        pos = data.find(m)
        while pos >= 0:
            if m == EROFS_MAGIC and pos in expected_erofs_offsets:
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


def write_tar(relpath: str, members: list[tuple[str, bytes]]) -> None:
    full = os.path.join(T, relpath)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with tarfile.open(full, "w", format=tarfile.USTAR_FORMAT) as tf:
        for name, content in members:
            ti = tarfile.TarInfo(name=name)
            ti.size = len(content)
            ti.mode = 0o644
            ti.mtime = 1700000000
            tf.addfile(ti, io.BytesIO(content))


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

# ---- Case 1: top-level real minimal EROFS image ----------------------------
write_bytes("c01-real.img", real_img)

# ---- Case 2: real EROFS embedded at nonzero offsets (3000, 100000) ---------
pre_3000 = bytes(make_filler(b"c02-pre-3000", 3000))
post_2048 = bytes(make_filler(b"c02-post-2048", 2048))
write_bytes("c02-embed-3000.bin", pre_3000 + real_img + post_2048)

pre_100k = bytes(make_filler(b"c02-pre-100000", 100000))
post_4096 = bytes(make_filler(b"c02-post-4096", 4096))
write_bytes("c02-embed-100000.bin", pre_100k + real_img + post_4096)

# ---- Case 3: real EROFS inside unpacked containers (tar, gzip, xz, tar.xz) -
write_tar("c03-real.tar", [("payload/rootfs.bin", real_img)])
write_bytes("c03-real.gz", gzip.compress(real_img, compresslevel=6, mtime=0))
xz_real = lzma.compress(real_img, format=lzma.FORMAT_XZ)
write_bytes("c03-real.xz", xz_real)
with open(os.path.join(T, "c03-real.tar"), "rb") as f:
    tar_bytes = f.read()
write_bytes("c03-real.tar.xz", lzma.compress(tar_bytes, format=lzma.FORMAT_XZ))
# 3e: tar archive whose member is xz-compressed EROFS so raw tar bytes contain
# no EROFS magic (proves tar member inspection + xz decompression).
write_tar("c03-real-member-xz.tar", [("payload/rootfs.bin.xz", xz_real)])
with open(os.path.join(T, "c03-real-member-xz.tar"), "rb") as f:
    raw_tar_3e = f.read()
for m in FORBIDDEN_MAGICS:
    if m == b"\xfd7zXZ\x00":
        continue
    assert m not in raw_tar_3e, f"raw 3e tar unexpectedly contains {m!r}"

# ---- Case 4: truncated EROFS candidates ------------------------------------
write_bytes("c04-trunc-after-magic.img", real_img[:EROFS_SUPER_OFFSET + 4])
write_bytes("c04-trunc-mid-sb.img", real_img[:EROFS_SUPER_OFFSET + 64])
write_bytes("c04-trunc-after-sb.img", real_img[:EROFS_SUPER_OFFSET + 128])
write_bytes("c04-embed-trunc-mid-sb.bin", pre_3000 + real_img[:EROFS_SUPER_OFFSET + 32])
# 4e: embedded (+3000 B) candidate with full 128 B superblock and valid
# blkszbits=12 (in 9..16), but sb_extslots=4 (64 B extension area) runs 32 B
# past EOF (truncated at +128+32 B) -> must fail closed (REJECTED).
img_ext_eof = bytearray(real_img)
img_ext_eof[EROFS_SUPER_OFFSET + 13] = 4
recompute_erofs_csum(img_ext_eof)
write_bytes(
    "c04-embed-extslots-eof.bin",
    pre_3000 + bytes(img_ext_eof[:EROFS_SUPER_OFFSET + 128 + 32]),
)

# ---- Case 5: ambiguous/unsupported candidates (embedded at +3000 so top-level
# detect() at offset 1024 cannot mask bugs in the embedded validator) --------
# 5a: unknown feature_incompat bit 0x80000000 (CRC32C recomputed)
img_incompat = bytearray(real_img)
struct.pack_into("<I", img_incompat, EROFS_SUPER_OFFSET + 80, 0x80000000)
recompute_erofs_csum(img_incompat)
write_bytes("c05-incompat.bin", pre_3000 + bytes(img_incompat) + post_2048)

# 5b: corrupted superblock checksum (feature_compat bit 0 SB_CHKSUM still set)
img_bad_csum = bytearray(real_img)
orig_csum, = struct.unpack_from("<I", img_bad_csum, EROFS_SUPER_OFFSET + 4)
struct.pack_into("<I", img_bad_csum, EROFS_SUPER_OFFSET + 4, orig_csum ^ 0xDEADBEEF)
write_bytes("c05-bad-csum.bin", pre_3000 + bytes(img_bad_csum) + post_2048)

# 5c: unusual nonzero sb_extslots=4 (fits in 4 KiB block: 128+64=192 <= 3072)
img_extslots = bytearray(real_img)
img_extslots[EROFS_SUPER_OFFSET + 13] = 4
recompute_erofs_csum(img_extslots)
write_bytes("c05-extslots.bin", pre_3000 + bytes(img_extslots) + post_2048)

# ---- Case 6: damaged-but-recognisable candidates (embedded at +3000) -------
# 6a: single field altered: blocks_lo (+36) changed from 1 -> 999999
img_dmg_blocks = bytearray(real_img)
struct.pack_into("<I", img_dmg_blocks, EROFS_SUPER_OFFSET + 36, 999999)
write_bytes("c06-dmg-blocks.bin", pre_3000 + bytes(img_dmg_blocks) + post_2048)

# 6b: single field altered: inos (+16) changed from 2 -> 0x12345678
img_dmg_inos = bytearray(real_img)
struct.pack_into("<Q", img_dmg_inos, EROFS_SUPER_OFFSET + 16, 0x12345678)
write_bytes("c06-dmg-inos.bin", pre_3000 + bytes(img_dmg_inos) + post_2048)

# ---- Case 7: accidental 4-byte e2 e1 f5 e0 in non-EROFS binary -------------
# 7a/7b: mimic real sc-update-list collision (blkszbits=92, sb_extslots=69,
# blocks_lo=3104409884) in high-entropy non-EROFS bytes.
c07_sc = make_filler(b"c07-sc-update-list-collision", 32768)
plant_impossible_candidate(c07_sc, 20000, blkszbits=92, sb_extslots=69, blocks_lo=3104409884)
assert_clean_except_erofs(bytes(c07_sc), {20000})
write_bytes("c07-sc-collision.bin", bytes(c07_sc))

# 7c: deterministic high-entropy PRNG binary with magic planted at 5 offsets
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
assert_clean_except_erofs(bytes(c07_multi), {s[0] for s in multi_specs})
write_bytes("c07-multi-random.bin", bytes(c07_multi))

# 7d: accidental collision inside an xz-compressed payload (like .gnu_debugdata)
# Use a compressible inner payload so xz genuinely compresses it and e2 e1 f5 e0
# appears only after decompression (testing decoded-layer validation).
c07_xz_inner = bytearray(b"\x7fELF\x02\x01\x01\x00" + (b"\x90\x90\x48\x89\xe5\xc3\x00\x01" * 4095))
c07_xz_inner[18000:21000] = c07_sc[18000:21000]
assert_clean_except_erofs(bytes(c07_xz_inner), {20000})
c07_xz = lzma.compress(bytes(c07_xz_inner), format=lzma.FORMAT_XZ)
# Verify raw xz container bytes don't accidentally include any EMBED_BAD magic
for m in FORBIDDEN_MAGICS:
    if m == b"\xfd7zXZ\x00":
        continue
    assert m not in c07_xz, f"raw xz unexpectedly contains {m!r}"
write_bytes("c07-sc-collision.xz", c07_xz)

# ---- Case 8: boundary magic at offset < 1024 (0, 100, 1023) ----------------
# Fail-closed policy: head-trimmed real EROFS superblocks with magic at offset
# 0, 100, or 1023 (and a 4-byte magic-only truncated file at offset 0) MUST be
# REJECTED cleanly with no out-of-bounds negative-seek error (CWE-125).
write_bytes("c08-off-0.bin", real_img[EROFS_SUPER_OFFSET:])
write_bytes("c08-off-100.bin", real_img[EROFS_SUPER_OFFSET - 100:])
write_bytes("c08-off-1023.bin", real_img[EROFS_SUPER_OFFSET - 1023:])
write_bytes("c08-off-0-magic-only.bin", EROFS_MAGIC)

# ---- Case 9: boundary magic at exact offset 1024 ---------------------------
# Fail-closed policy (never weaken pre-existing top-level format detection):
# UNINSPECTABLE ("erofs", 1024, magic) in detect() classifies any top-level
# file carrying the EROFS magic at canonical offset 1024 as uninspectable
# EROFS regardless of other superblock fields, so BOTH 9a and 9b stay REJECTED.
c09_imp = make_filler(b"c09-off-1024-impossible", 8192)
plant_impossible_candidate(c09_imp, EROFS_SUPER_OFFSET, blkszbits=92, sb_extslots=69, blocks_lo=3104409884)
assert_clean_except_erofs(bytes(c09_imp), {EROFS_SUPER_OFFSET})
write_bytes("c09-off-1024-impossible.bin", bytes(c09_imp))
write_bytes("c09-off-1024-valid.img", real_img)

# ---- Case 10: 8 MiB chunk boundary (~9 MiB deterministic files) ------------
base_9m = make_filler(b"c10-9mib-base", 9 * 1024 * 1024)

# 10a: valid embedded EROFS with 4-byte magic straddling 8 MiB (offset 8388606)
c10_a = bytearray(base_9m)
img_start_a = CHUNK - EROFS_SUPER_OFFSET - 2  # magic at CHUNK - 2 = 8388606
c10_a[img_start_a:img_start_a + len(real_img)] = real_img
write_bytes("c10-chunk-straddle-magic.bin", bytes(c10_a))

# 10b: valid embedded EROFS with 128-byte superblock straddling 8 MiB (magic at 8388544)
c10_b = bytearray(base_9m)
img_start_b = CHUNK - EROFS_SUPER_OFFSET - 64  # magic at CHUNK - 64 = 8388544
c10_b[img_start_b:img_start_b + len(real_img)] = real_img
write_bytes("c10-chunk-straddle-sb.bin", bytes(c10_b))

# 10c: valid embedded EROFS with 1024-byte preamble straddling 8 MiB (magic at 8389120)
c10_c = bytearray(base_9m)
img_start_c = CHUNK - 512  # magic at CHUNK + 512 = 8389120
c10_c[img_start_c:img_start_c + len(real_img)] = real_img
write_bytes("c10-chunk-straddle-pre.bin", bytes(c10_c))

# 10d: accidental magic straddling 8 MiB (8388606) and post-boundary (8389120)
c10_d = bytearray(base_9m)
plant_impossible_candidate(c10_d, CHUNK - 2, blkszbits=92, sb_extslots=69, blocks_lo=3104409884)
plant_impossible_candidate(c10_d, CHUNK + 512, blkszbits=180, sb_extslots=211, blocks_lo=0xA5B6C7D8)
assert_clean_except_erofs(bytes(c10_d), {CHUNK - 2, CHUNK + 512})
write_bytes("c10-chunk-accidental-straddle.bin", bytes(c10_d))

# 10e: accidental magic with 128-byte candidate superblock straddling 8 MiB (8388544)
c10_e = bytearray(base_9m)
plant_impossible_candidate(c10_e, CHUNK - 64, blkszbits=247, sb_extslots=199, blocks_lo=0x11223344)
assert_clean_except_erofs(bytes(c10_e), {CHUNK - 64})
write_bytes("c10-chunk-accidental-sb.bin", bytes(c10_e))

# ---- Case 11: --gaps mode with gap-<start>-<length> filenames --------------
gap_pre = bytes(make_filler(b"c11-gap-pre", 2048))
gap_post = bytes(make_filler(b"c11-gap-post", 2048))
write_bytes("c11-gaps-valid/gap-65536-8192", gap_pre + real_img + gap_post)

c11_acc = make_filler(b"c11-gap-accidental", 8192)
plant_impossible_candidate(c11_acc, 3072, blkszbits=92, sb_extslots=69, blocks_lo=3104409884)
assert_clean_except_erofs(bytes(c11_acc), {3072})
write_bytes("c11-gaps-accidental/gap-131072-8192", bytes(c11_acc))

# ---- Case 13: no filename or path exemption --------------------------------
write_bytes("c13-dot-debugdata/.gnu_debugdata", real_img)
write_bytes("c13-sc-top/usr/libexec/avalonos/sc-update-list", real_img)
write_bytes(
    "c13-sc-embed/usr/libexec/avalonos/sc-update-list",
    pre_3000 + real_img + post_2048,
)
write_tar("c13-names.tar", [(".gnu_debugdata", real_img)])

# 13e/13f: xz-compressed blobs saved as .gnu_debugdata (MiniDebugInfo name).
# Use compressible ELF-like filler so LZMA2 genuinely compresses the payload
# (no raw uncompressed chunk fallback) and e2 e1 f5 e0 appears only after xz
# decompression, exercising decoded-layer validation.
c13_pre_3000 = (b"\x7fELF\x02\x01\x01\x00" + (b"\x90\x90\x48\x89\xe5\xc3\x00\x01" * 400))[:3000]
c13_post_2048 = (b"\x48\x83\xec\x18\x48\x83\xc4\x18" * 256)[:2048]

# 13e: xz stream decompressing to filler (+3000 B) + real EROFS (4096 B) +
# filler (2048 B), saved as .gnu_debugdata -> REJECTED.
c13_xz_real_inner = c13_pre_3000 + real_img + c13_post_2048
c13_xz_real = lzma.compress(c13_xz_real_inner, format=lzma.FORMAT_XZ)
for m in FORBIDDEN_MAGICS:
    if m == b"\xfd7zXZ\x00":
        continue
    assert m not in c13_xz_real, f"raw 13e xz unexpectedly contains {m!r}"
write_bytes("c13-xz-debugdata-real/.gnu_debugdata", c13_xz_real)

# 13f: analogous xz stream (same 9144 B layout, accidental collision mimic at
# offset 3000 + 1024 = 4024), saved as .gnu_debugdata -> ALLOWED.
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
assert_clean_except_erofs(bytes(c13_xz_acc_inner), {len(c13_pre_3000) + EROFS_SUPER_OFFSET})
c13_xz_acc = lzma.compress(bytes(c13_xz_acc_inner), format=lzma.FORMAT_XZ)
for m in FORBIDDEN_MAGICS:
    if m == b"\xfd7zXZ\x00":
        continue
    assert m not in c13_xz_acc, f"raw 13f xz unexpectedly contains {m!r}"
write_bytes("c13-xz-debugdata-acc/.gnu_debugdata", c13_xz_acc)

# 13g: tar member named .gnu_debugdata containing xz-compressed real EROFS so
# raw tar bytes do not contain the EROFS magic (proves tar member inspection
# and no filename exemption on decoded member content).
write_tar("c13-names-xz.tar", [(".gnu_debugdata", xz_real)])
with open(os.path.join(T, "c13-names-xz.tar"), "rb") as f:
    raw_tar_13g = f.read()
for m in FORBIDDEN_MAGICS:
    if m == b"\xfd7zXZ\x00":
        continue
    assert m not in raw_tar_13g, f"raw 13g tar unexpectedly contains {m!r}"

# ---- Case D (QA-046D-H1 hardening regressions): blkszbits outside 9..16 ----
# Embedded at +3000 B (except D9 top-level at offset 1024) so top-level
# detect() at offset 1024 cannot mask the embedded validator.
# Superblock layout from magic (+0): +8 feature_compat, +12 blkszbits,
# +13 sb_extslots, +86 le16 extra_devices, +90 dirblkbits.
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

# D1-D5: real EROFS image with only blkszbits changed outside 9..16
# (sb_extslots=0, dirblkbits=0), embedded at +3000 B -> REJECTED as ambiguous.
for tag, bsz in [("d01", 0), ("d02", 8), ("d03", 17), ("d04", 92), ("d05", 255)]:
    v_img = make_erofs_variant(blkszbits=bsz)
    v_blob = pre_3000 + v_img + post_2048
    assert_clean_except_erofs(v_blob, {len(pre_3000) + EROFS_SUPER_OFFSET})
    write_bytes(f"{tag}-blkszbits-{bsz}.bin", v_blob)

# D6: real EROFS image with blkszbits=92 AND dirblkbits=60 AND sb_extslots=225
# (deliberately made to look accidental), embedded at +3000 B.
# Documented residual risk: expected ALLOWED under the hardened rule (a 3-field
# simultaneous spoof matches the accidental-collision profile); asserted
# explicitly below so any future tightening is noticed.
img_d6 = make_erofs_variant(blkszbits=92, sb_extslots=225, dirblkbits=60)
blob_d6 = pre_3000 + img_d6 + post_2048
assert_clean_except_erofs(blob_d6, {len(pre_3000) + EROFS_SUPER_OFFSET})
write_bytes("d06-residual-risk-spoof.bin", blob_d6)

# D7: accidental collision mimic with the exact real sc-update-list superblock
# field values (blkszbits=124, sb_extslots=225, dirblkbits=60) embedded at
# +3000 B -> ALLOWED.
c_d7 = make_filler(b"d07-sc-update-list-real-fields", 16384)
plant_impossible_candidate(
    c_d7,
    3000,
    blkszbits=124,
    sb_extslots=225,
    blocks_lo=3104409884,
    dirblkbits=60,
)
assert_clean_except_erofs(bytes(c_d7), {3000})
write_bytes("d07-sc-real-fields.bin", bytes(c_d7))

# D8: real EROFS image with legal blkszbits=12 unchanged and dirblkbits=3,
# embedded at +3000 B -> REJECTED (blkszbits legal in 9..16).
img_d8 = make_erofs_variant(dirblkbits=3)
blob_d8 = pre_3000 + img_d8 + post_2048
assert_clean_except_erofs(blob_d8, {len(pre_3000) + EROFS_SUPER_OFFSET})
write_bytes("d08-legal-blkszbits-dirblkbits-3.bin", blob_d8)

# D9: real EROFS image saved as a top-level file with blkszbits=92 -> REJECTED
# via canonical offset 1024 detect().
img_d9 = make_erofs_variant(blkszbits=92)
assert_clean_except_erofs(img_d9, {EROFS_SUPER_OFFSET})
write_bytes("d09-top-level-blkszbits-92.img", img_d9)
PY
then
    ok "0   embedded real mkfs.erofs 1.9.4 fixture verified (4096 B, sha256 bfec3cae...)"
else
    nok "0   failed to verify/build embedded EROFS test fixtures"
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

echo "== 7. accidental 4-byte e2 e1 f5 e0 in non-EROFS binary (release & test modes)"
allow_case "7a  sc-update-list collision mimic (blkszbits=92, extslots=69) (release)" 0 "$T/c07-sc-collision.bin"
allow_case "7b  sc-update-list collision mimic (blkszbits=92, extslots=69) (test)"    1 "$T/c07-sc-collision.bin"
allow_case "7c  high-entropy PRNG binary with accidental magic at 5 offsets"          0 "$T/c07-multi-random.bin"
allow_case "7d  accidental collision inside xz-compressed payload"                    0 "$T/c07-sc-collision.xz"

echo "== 8. boundary: magic at offset < 1024 (fail closed, no OOB seek)"
reject_erofs "8a  head-trimmed real EROFS superblock at offset 0"    0 "$T/c08-off-0.bin"
reject_erofs "8b  head-trimmed real EROFS superblock at offset 100"  0 "$T/c08-off-100.bin"
reject_erofs "8c  head-trimmed real EROFS superblock at offset 1023" 0 "$T/c08-off-1023.bin"
reject_erofs "8d  4-byte magic-only truncated file at offset 0"      0 "$T/c08-off-0-magic-only.bin"

echo "== 9. boundary: top-level magic at exact offset 1024 (pre-existing detect() stays REJECTED)"
reject_erofs "9a  top-level magic at canonical offset 1024 (impossible sb still REJECTED by detect())" 0 "$T/c09-off-1024-impossible.bin"
reject_erofs "9b  top-level magic at canonical offset 1024 with valid superblock"                      0 "$T/c09-off-1024-valid.img"

echo "== 10. chunk boundary (~9 MiB, CHUNK=8 MiB, OVERLAP=256 KiB)"
reject_erofs "10a valid embedded EROFS: 4-byte magic straddles 8 MiB (8388606)"  0 "$T/c10-chunk-straddle-magic.bin"
reject_erofs "10b valid embedded EROFS: 128 B superblock straddles 8 MiB"        0 "$T/c10-chunk-straddle-sb.bin"
reject_erofs "10c valid embedded EROFS: 1024 B preamble straddles 8 MiB"         0 "$T/c10-chunk-straddle-pre.bin"
allow_case   "10d accidental magic straddling 8 MiB (8388606) and post-boundary" 0 "$T/c10-chunk-accidental-straddle.bin"
allow_case   "10e accidental magic with candidate superblock straddling 8 MiB"   0 "$T/c10-chunk-accidental-sb.bin"

echo "== 11. --gaps mode on gap-<start>-<length> files (release & test modes)"
reject_erofs "11a --gaps valid embedded EROFS (release)"    0 --gaps "$T/c11-gaps-valid"
reject_erofs "11b --gaps valid embedded EROFS (test)"       1 --gaps "$T/c11-gaps-valid"
allow_case   "11c --gaps accidental sequence (release)"     0 --gaps "$T/c11-gaps-accidental"
allow_case   "11d --gaps accidental sequence (test)"        1 --gaps "$T/c11-gaps-accidental"

echo "== 13. no filename / path exemptions"
reject_erofs        "13a valid EROFS saved as .gnu_debugdata"                                      0 "$T/c13-dot-debugdata"
reject_erofs        "13b valid EROFS saved as usr/libexec/avalonos/sc-update-list"                 0 "$T/c13-sc-top"
reject_erofs        "13c embedded valid EROFS in usr/libexec/avalonos/sc-update-list"              0 "$T/c13-sc-embed"
reject_erofs_member "13d valid EROFS tar member named .gnu_debugdata (member inspected)"           0 "!.gnu_debugdata"     "$T/c13-names.tar"
reject_erofs        "13e xz filler+real EROFS (+3000 B)+filler saved as .gnu_debugdata"            0 "$T/c13-xz-debugdata-real/.gnu_debugdata"
allow_case          "13f xz filler+accidental collision mimic (+3000 B)+filler saved as .gnu_debugdata" 0 "$T/c13-xz-debugdata-acc/.gnu_debugdata"
reject_erofs_member "13g xz-compressed real EROFS tar member .gnu_debugdata (no raw EROFS magic)"  0 "!.gnu_debugdata[xz]" "$T/c13-names-xz.tar"

echo "== D. QA-046D-H1 blkszbits hardening regressions (embedded at +3000 B unless noted)"
reject_erofs "D1  real EROFS (+3000 B) with blkszbits=0 (sb_extslots=0, dirblkbits=0)"   0 "$T/d01-blkszbits-0.bin"
reject_erofs "D2  real EROFS (+3000 B) with blkszbits=8 (sb_extslots=0, dirblkbits=0)"   0 "$T/d02-blkszbits-8.bin"
reject_erofs "D3  real EROFS (+3000 B) with blkszbits=17 (sb_extslots=0, dirblkbits=0)"  0 "$T/d03-blkszbits-17.bin"
reject_erofs "D4  real EROFS (+3000 B) with blkszbits=92 (sb_extslots=0, dirblkbits=0)"  0 "$T/d04-blkszbits-92.bin"
reject_erofs "D5  real EROFS (+3000 B) with blkszbits=255 (sb_extslots=0, dirblkbits=0)" 0 "$T/d05-blkszbits-255.bin"
# Documented residual risk: a real EROFS image with 3 fields mutated simultaneously
# (blkszbits=92, sb_extslots=225, dirblkbits=60) mimics an accidental collision and
# is expected ALLOWED under the hardened rule. Asserted explicitly with allow_case
# so any future change in this documented behaviour is caught immediately.
allow_case   "D6  real EROFS (+3000 B) spoofed as accidental (blkszbits=92, sb_extslots=225, dirblkbits=60; documented residual risk, asserted ALLOWED)" 0 "$T/d06-residual-risk-spoof.bin"
allow_case   "D7  accidental collision mimic with real sc-update-list fields (blkszbits=124, sb_extslots=225, dirblkbits=60) at +3000 B" 0 "$T/d07-sc-real-fields.bin"
reject_erofs "D8  real EROFS (+3000 B) with legal blkszbits=12 and dirblkbits=3"         0 "$T/d08-legal-blkszbits-dirblkbits-3.bin"
reject_erofs "D9  real EROFS top-level file with blkszbits=92 (canonical offset 1024 detect())" 0 "$T/d09-top-level-blkszbits-92.img"

echo "== optional: real sc-update-list binary or RPM"
if [[ -n $SC_TARGET ]]; then
    sc_real="$(python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$SC_TARGET")"
    if [[ ! -f $sc_real || ! -r $sc_real ]]; then
        nok "opt sc-update-list target is not a readable regular file: $SC_TARGET"
    else
        sc_is_rpm="$(python3 -c 'import sys; h = open(sys.argv[1], "rb").read(4); print(1 if h == b"\xed\xab\xee\xdb" else 0)' "$sc_real")"
        if [[ $sc_is_rpm == 1 || -n ${AVALONOS_TEST_BUILD:-} ]]; then
            sc_build="${AVALONOS_TEST_BUILD:-0}"
            allow_case "opt real sc-update-list target allowed (AVALONOS_TEST_BUILD=$sc_build): $SC_TARGET" "$sc_build" "$sc_real"
        else
            allow_case "opt real sc-update-list binary allowed (release): $SC_TARGET" 0 "$sc_real"
            allow_case "opt real sc-update-list binary allowed (test): $SC_TARGET"    1 "$sc_real"
        fi
    fi
else
    echo "SKIP: real sc-update-list check (pass PATH arg or set AVALONOS_SC_UPDATE_LIST)"
fi

echo "key-isolation-erofs-test: $pass passed, $fails failed"
[[ $fails -eq 0 ]]
