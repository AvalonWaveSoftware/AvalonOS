#!/usr/bin/env python3
"""AvalonOS 0.4.5 automatic-updates VM proof runner.

Headless QEMU/KVM proof driver (no GUI window, never uses sudo on the host)
that validates automatic updates in both 'security' and 'all' modes and proves
that automatic updates NEVER trigger an automatic reboot.

Flow (single UEFI VM, disk under --out):
  1. fresh_install + fresh_boot:
     Install from <kit>/iso/f. QEMU rc 0 is not enough: the host then reads the
     disk read-only (no root, sudo, libguestfs, or nbd) and requires every
     %post log plus the hardening marker. A miss fails the step and later
     boots of that disk do not run. The same check gates the 0.4.0 install
     inside upgraded_040. On success, run boot_and_check(first_boot=True),
     saving evidence-fresh.txt and greeter-fresh.png.
  2. update_all (throwaway copy of the fresh-booted disk):
     Copy the fresh-booted disk to <out>/update-all-fresh.qcow2 (deleted in
     finally), boot headless with the same guestfwd/TLS, verify dnf-config-scan
     warning (rc=1; or test-only WARN fixture flagged plainly if stock is rc=0),
     run pkexec /usr/libexec/avalonos/sc-update-all update-all-plan (remediating
     empty plan with a test-only downgrade if needed) and update-all with
     polkit prompt + final screendumps, verify history, baseline, and no reboot.
  3. prep_security (manual setup, documented as setup, not part of automatic proof):
     Boot, VT2 login as qa, install kernel 6.19.10-300.fc44 from Fedora repo,
     set default with grubby, manually reboot, verify uname is 6.19, remove
     non-running kernel*-7.3.9-200.fc44*, verify boot-baseline rc=0, poweroff.
  4. mode_security + post_reboot_security:
     Boot, VT2 login as qa, enable mode 'security' via polkit
     (pkexec /usr/libexec/avalonos/sc-autoupdate autoupdate-set with JSON stdin),
     screenshot the pkttyagent prompt before entering the test password,
     run avalonos-autoupdate.service (against host HTTPS --repo-dir serving
     updateinfo.xml for kernel 7.3.9-200), prove kernel 7.3.9-200 is installed
     with NO automatic reboot (boot_id unchanged, list-boots unchanged,
     needs-restarting rc=1, status.json reboot_pending=true, baseline rc=0),
     then perform a manual reboot and run boot_and_check(first_boot=False).
  5. prep_all (manual setup before 'all' mode):
     Set default back to already-installed 6.19, rebaseline boot integrity via
     hardening-recovery rebaseline (after verifying diff is limited to the
     default-kernel change), manually reboot, verify 6.19, remove
     kernel*-7.3.9-200.fc44*, verify boot-baseline rc=0, poweroff.
  6. mode_all + post_reboot_all:
     Boot, VT2 login as qa, change mode security -> all via polkit (admin auth
     prompt screenshot), run avalonos-autoupdate.service, run the same no-reboot
     and integrity checks, manually reboot, run boot_and_check(first_boot=False).
  7. Write RESULT.json, delete *.qcow2 disks unless --keep-disks, and write
     SHA256SUMS over the output directory.

Exit codes:
  0  all steps passed
  1  one or more proof steps failed
  2  missing host tool, firmware, KVM access, kit file, or invalid arguments

Each run draws a throwaway password in memory (secrets.token_urlsafe(24)) and
builds a private AVTESTSEED image that carries only a SHA-512 crypt hash. The
password is never read from the kit, never passed in argv or the environment,
and is shredded off proof images before the end-of-run plaintext scan.
"""

from __future__ import annotations

import argparse
import base64
from collections.abc import Callable
import hashlib
import http.server
import inspect
import json
import os
import posixpath
import re
import secrets
import shutil
import socket
import ssl
import stat
import struct
import tempfile
import subprocess
import sys
import threading
import time
import urllib.parse

# Fixed absolute host tool paths on Fedora (ENV03-C).
QEMU_BIN = "/usr/bin/qemu-system-x86_64"
QEMU_IMG = "/usr/bin/qemu-img"
MKE2FS = "/usr/sbin/mke2fs"
DEBUGFS = "/usr/sbin/debugfs"
OPENSSL = "/usr/bin/openssl"
SOCAT = "/usr/bin/socat"
REQUIRED_TOOLS = (QEMU_BIN, QEMU_IMG, MKE2FS, DEBUGFS, OPENSSL, SOCAT)

OVMF_PATHS = (
    ("/usr/share/OVMF/OVMF_CODE_4M.fd", "/usr/share/OVMF/OVMF_VARS_4M.fd"),
    ("/usr/share/edk2/ovmf/OVMF_CODE.fd", "/usr/share/edk2/ovmf/OVMF_VARS.fd"),
    ("/usr/share/OVMF/OVMF_CODE.fd", "/usr/share/OVMF/OVMF_VARS.fd"),
)

# Sanitized environment for host subprocesses (ENV03-C).
CLEAN_ENV = {"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C.UTF-8"}

# Kernel versions used in the 0.4.5 proof setup and verification.
OLD_KERNEL_VR = "6.19.10-300.fc44"
OLD_KERNEL_VMLINUZ = "/boot/vmlinuz-6.19.10-300.fc44.x86_64"
NEW_KERNEL_VR = "7.3.9-200.fc44"
NEW_KERNEL_REMOVE_GLOB = "kernel*-7.3.9-200.fc44*"

# Autoupdate guest paths verified against rust/sc-helper/src/{autoupdate,autorun,core}.rs.
AUTOUPDATE_LINK = "/etc/dnf/automatic.conf.d/50-avalonos-autoupdate.conf"
AUTOUPDATE_TARGETS = {
    "security": "/usr/share/avalonos/autoupdate/security.conf",
    "all": "/usr/share/avalonos/autoupdate/all.conf",
}
AUTOUPDATE_STATUS_PATH = "/run/avalonos-autoupdate/status.json"
SC_HISTORY_PATH = "/var/lib/avalonos/software-center/history.jsonl"
SC_AUTOUPDATE_BIN = "/usr/libexec/avalonos/sc-autoupdate"
SC_UPDATE_ALL_BIN = "/usr/libexec/avalonos/sc-update-all"
SC_UI_BIN = "/usr/bin/avalonos-software-center"
AUTOUPDATE_RUNNER_BIN = "/usr/libexec/avalonos/autoupdate-run"
DNF_CONFIG_SCAN_BIN = "/usr/libexec/avalonos/dnf-config-scan"
HARDENING_RECOVERY_BIN = "/usr/libexec/avalonos/hardening-recovery"
AVALONOS_REPO_PATH = "/etc/yum.repos.d/avalonos.repo"
AVALONOS_TEST_GPGKEY = "file:///etc/pki/rpm-gpg/RPM-GPG-KEY-avalonos-test"
CONTROLLED_AVALONOS_HOST = "avalonwavesoftware.github.io"
CONTROLLED_AVALONOS_ADDR = "10.0.2.100"
CONTROLLED_AVALONOS_BASEURL = "https://avalonwavesoftware.github.io/AvalonOS/repo/44/x86_64/"
CONTROLLED_AVALONOS_BASEURL_TEMPLATE = (
    "https://avalonwavesoftware.github.io/AvalonOS/repo/$releasever/$basearch/"
)
AR_PROBE_TIMEOUT = 60
AR_REPOINFO_TIMEOUT = 60
LIBDNF5_SYSIMAGE_DIR = "/usr/lib/sysimage/libdnf5"
REBASELINE_PROMPT = "Type REBASELINE to accept: "
REBASELINE_OUTPUT_CAP = 65536
REBASELINE_TIMEOUT = 120
SERIAL_TAIL_CAP = 65536
UPDATEALL_WARN_FIXTURE_PATH = "/etc/dnf/repos.override.d/99-avalonos-proof-warn.repo"
UPDATEALL_FIXTURE_HEADER = "TEST-ONLY fixture: forced WARN finding"
UPDATEALL_POLKIT_ACTION = "org.avalonos.softwarecenter.update-all"
UPDATELIST_POLKIT_ACTION = "org.avalonos.softwarecenter.update-list"
AUTOUPDATE_POLKIT_ACTION = "org.avalonos.softwarecenter.autoupdate"
UPDATEALL_PW_FILES = ("UA_PLAN.pw", "UA_REPLAN.pw", "UA_APPLY.pw")
U040_PW_FILES = ("UPG_LIST.pw", "UPG_PLAN.pw", "UPG_APPLY.pw", "UPG_LIST_POST.pw")
SU_PW_FILES = ("SU_SET_OFF.pw", "SU_SET_SEC.pw", "SU_SET_ALL.pw")
AR_PW_FILES = ("AR_SET_ALL.pw",)
U040_SC_STAGE_PNGS = {
    "polkit_list": "upgraded-040-polkit-list.png",
    "updates_before": "upgraded-040-updates-before.png",
    "polkit_plan": "upgraded-040-polkit-plan.png",
    "review": "upgraded-040-review.png",
    "confirm": "upgraded-040-confirm.png",
    "polkit_apply": "upgraded-040-updates-during.png",
    "result": "upgraded-040-result.png",
    "updates_after": "upgraded-040-updates-after.png",
}
U040_SC_LOAD_TIMEOUT = 300
U040_SC_APPLY_TIMEOUT = 1800
U040_SC_HOST_TIMEOUT = 2400
# Bound upgraded-040 root repolist and check-update. GNU timeout reports 124.
U040_CU_TIMEOUT = 600
U040_CU_STDERR_LINES = 40
U040_CU_STDERR_CAP = 8192
# Two bounded root dnf5 calls (repolist + check-update) plus margin. If either
# hangs until the host wait fires, credentials are locked instead of typing a password.
U040_PRE_HOST_TIMEOUT = 2 * U040_CU_TIMEOUT + 300
U040_POST_HOST_TIMEOUT = 2 * U040_CU_TIMEOUT + 300
U040_DIAG_HOST_TIMEOUT = 1500
CREDENTIAL_LOCK_MESSAGE = "credential entry refused: VT2 state unverified"
POST_CHECK_SKIPPED_MESSAGE = "post-check skipped: credentials locked"
DEFAULT_U040_HELD_PKG = "avalonos-docs"
DEFAULT_U040_HELD_OLD_VERSION = "0.4.0"
U040_HELD_OLD_VERSION_MAX = 32
CORE_AVALONOS_PKGS = ("avalonos", "avalonos-rs", "avalonos-integrity")
RPM_QUERY_OUTPUT_CAP = 4096
SU_SET_EXEC_TIMEOUT = 120
UPDATEALL_CONVERT_TIMEOUT = 900
UPDATEALL_REMED_OVERALL_TIMEOUT = 420
UPDATEALL_REMED_HOST_TIMEOUT = 900
UPDATEALL_PKEXEC_PROMPT_TIMEOUT = 60  # guest PTY driver fail-closed prompt timeout
UPDATEALL_PKEXEC_ACK_TIMEOUT = 30     # guest wait at .waiting for host screendump ack
UPDATEALL_HOST_PROMPT_WAIT = 75       # exceeds guest 60 s prompt timeout
UPDATEALL_PLAN_EXEC_TIMEOUT = 750     # bounded execution inside 900 s host wait
UPDATEALL_APPLY_EXEC_TIMEOUT = 1650   # bounded execution inside 1800 s host wait
QA_UID = 1000
QA_GID = 1000

ALL_STEP_NAMES = (
    "fresh_install",
    "fresh_boot",
    "update_all",
    "prep_security",
    "mode_security",
    "post_reboot_security",
    "prep_all",
    "mode_all",
    "post_reboot_all",
)
OPTIONAL_STEP_NAMES = (
    "autoupdate_avalonos_repo",
    "stock_units",
    "upgraded_040",
)

# Strict parsing patterns (STR02-C).
SECTION_RE = re.compile(r"^=== SECTION: ([a-z0-9_]+) ===$")
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
UNAME_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+-[A-Za-z0-9._-]+$")
RPM_NEVRA_RE = re.compile(r"^[A-Za-z0-9._+:-]+$")
RPM_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$")
RPM_VERSION_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._+~^:]{0,63}\Z")
RPM_RELEASE_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._+~^]{0,63}\Z")
RPM_ARCH_RE = re.compile(r"\A[A-Za-z][A-Za-z0-9_]{0,31}\Z")
RPM_QUERY_PREFIX_RE = re.compile(r"\A[a-z][a-z0-9_]{0,31}\Z")
# \A/\Z, not ^/$, so a trailing newline cannot satisfy the anchor (IDS00, fail closed).
U040_HELD_OLD_VERSION_RE = re.compile(r"\A[0-9]+(\.[0-9]+){0,3}\Z")
_RPM_META_INT_RE = re.compile(r"\A-?[0-9]{1,5}\Z")
_BOUNDED_READER_PY = (
    'import sys; '
    'cap = int(sys.argv[1]); '
    'key = sys.argv[2].encode("ascii"); '
    'data = sys.stdin.buffer.read(cap + 1); '
    'out = data[:cap]; '
    'sys.stdout.buffer.write(out); '
    '(sys.stdout.buffer.write(b"\\n") if out and not out.endswith(b"\\n") else None); '
    'sys.stdout.buffer.write(key + (b"=1\\n" if len(data) > cap else b"=0\\n")); '
    'sys.stdout.buffer.flush()'
)
ABS_PATH_RE = re.compile(r"^/[A-Za-z0-9._/-]+$")
PROOF_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
MARKER_NAME_RE = re.compile(r"\A[A-Z][A-Z0-9_]{0,63}\Z")
MARKER_DONE_RE = re.compile(r"\A[A-Z][A-Z0-9_]{0,63}\.done\Z")
LIST_BOOTS_RE = re.compile(r"^\s*(-?\d+)\s+([0-9a-f]{32})\s+")
LIST_BOOTS_HEADER_RE = re.compile(r"^\s*IDX\s+BOOT\s+ID\b")
SC_UPDATES_SUMMARY_RE = re.compile(
    r"\b([0-9]{1,6}) updates,\s+(?:([0-9]{1,6}) security|advisory data unavailable),\s+([0-9]{1,6}) selected\b"
)
SC_RESULT_RPM_RE = re.compile(r"RPM:\s+updated\s+([0-9]{1,6}),\s+failed\s+([0-9]{1,6})")
MAX_EVIDENCE_BYTES = 4 * 1024 * 1024
MAX_JSON_BYTES = 65536
MAX_PW_BYTES = 256
SHA512_CRYPT_ROUNDS = 5000
CRYPT_SALT_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789./"
SHA512_CRYPT_RE = re.compile(r"^\$6\$[A-Za-z0-9./]{1,16}\$[A-Za-z0-9./]{86}$")
SEED_USER_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
RUN_SEED_NAME = "run-seed.img"
SEED_CONF_NAME = "avalonos-seed.conf"
SEED_IMAGE_BYTES = 8 * 1024 * 1024
_SHA512_B64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
CONTROLLED_AVALONOS_HOST = "avalonwavesoftware.github.io"
CONTROLLED_AVALONOS_ADDR = "10.0.2.100"
CONTROLLED_AVALONOS_BASEURL = "https://avalonwavesoftware.github.io/AvalonOS/repo/44/x86_64/"
CONTROLLED_AVALONOS_BASEURL_TEMPLATE = "https://avalonwavesoftware.github.io/AvalonOS/repo/$releasever/$basearch/"
AR_PROBE_TIMEOUT = 60
AR_REPOINFO_TIMEOUT = 60
DNF5_HISTORY_MAX = 1024 * 1024
DNF5_HISTORY_STDERR_MAX = 64 * 1024
_DNF5_HISTORY_HEADER_RE = re.compile(
    r"^ID\s+Command line\s+Date and time\s+Action\(s\)\s+Altered\s*$"
)
_DNF5_HISTORY_ROW_RE = re.compile(
    r"^(\d+)\s+(.+?)\s+(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+(\S+(?:,\s*\S+)*)\s+(\d+)\s*$"
)
SCAN_CHUNK_BYTES = 1024 * 1024
# Host poll interval while a guest marker is absent or the mounted proof image
# is transiently inconsistent. The wait itself is still bounded by the step timeout.
PROOF_POLL_SECONDS = 5
DEBUGFS_READ_TIMEOUT = 60
DEBUGFS_WRITE_TIMEOUT = 60
OPENSSL_TIMEOUT = 60
MKE2FS_TIMEOUT = 60
QEMU_IMG_CREATE_TIMEOUT = 120
# Read-only install-disk proof. Probe caps are the GPT header and the first
# 1 MiB of the LVM physical volume. LV extracts stay inside the 40G disk.
INSTALL_DISK_PROBE_BYTES = 1024 * 1024
INSTALL_LOG_MAX_BYTES = 16 * 1024 * 1024
INSTALL_EXTRACT_TIMEOUT = 120
INSTALL_LV_EXTRACT_TIMEOUT = 900
INSTALL_DISK_BYTES_CAP = 40 * 1024 * 1024 * 1024
LVM_SECTOR_BYTES = 512
LVM_PART_TYPE = "E6D6D379-F507-44C2-A23C-238F2A3DF928"
INSTALL_POST_LINE = "AvalonOS packages installed"
INSTALL_POST_LOGS = (
    "root/avalonos-nochroot.log",
    "root/avalonos-post.log",
    "root/avalonos-hw-post.log",
    "root/avalonos-final-post.log",
)
INSTALL_MARKER_PATH = "lib/avalonos/hardening.ok"
INSTALL_EMPTY_OK_LOGS = frozenset({"root/avalonos-nochroot.log"})
PROOF_SCRIPT_MODE = 0o644
_INSTALL_TEMP_RE = re.compile(r"^install-(gpt|lvm|lv-root|lv-var)-[0-9a-f]{16}\.raw$")
_LVM_KEY_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.+-")
_LVM_MDA_MAGIC = b" LVM2 x[5A%r0N*>"
_DEBUGFS_INSTALL_REQ_RE = re.compile(
    r"^(stat|cat) /(?:lib/avalonos/hardening\.ok|root/avalonos-(?:nochroot|post|hw-post|final-post)\.log)$"
)
REPO_SERVER_STOP_TIMEOUT = 10
# Per-run AVTESTSEED path. Set by main before any VM starts. Never the kit seed.
_ACTIVE_SEED_IMAGE: str | None = None
DEFAULT_HOST_TIMEOUT = 120
# debugfs stat/stderr is metadata, not evidence. Reject anything larger before matching.
_MAX_DEBUGFS_META = 65536
# c33 diagnostics: one producer must not be able to push evidence over MAX_EVIDENCE_BYTES.
DIAG_AUSEARCH_CAP = 262144
DIAG_BASELINE_CAP = 65536
DIAG_SECTION_CAP = 65536

# QMP US-layout keymaps covering all 95 printable ASCII characters (0x20..0x7e).
SHIFTED_KEYS = {
    "!": "1", "@": "2", "#": "3", "$": "4", "%": "5", "^": "6", "&": "7",
    "*": "8", "(": "9", ")": "0", "_": "minus", "+": "equal",
    "{": "bracket_left", "}": "bracket_right", "|": "backslash",
    ":": "semicolon", '"': "apostrophe", "<": "comma", ">": "dot",
    "?": "slash", "~": "grave_accent",
}
UNSHIFTED_KEYS = {
    "-": "minus", "=": "equal", "[": "bracket_left", "]": "bracket_right",
    "\\": "backslash", ";": "semicolon", "'": "apostrophe", ",": "comma",
    ".": "dot", "/": "slash", "`": "grave_accent", " ": "spc",
}

DEFAULT_VM_MEM_MB = 4096
HTTPS_PORT = 18443
DEFAULT_BOOT_WAIT = 150


def parse_bounded_env_int(name: str, default: int, lo: int, hi: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    if not re.fullmatch(r"[0-9]{1,8}", raw):
        raise ValueError("environment variable %s must be an integer in [%d, %d]" % (name, lo, hi))
    val = int(raw)
    if not (lo <= val <= hi):
        raise ValueError("environment variable %s out of range [%d, %d]" % (name, lo, hi))
    return val


def mask_secret(text: str, secret: str) -> str:
    """Scrub secret from any string before logging or writing to disk (MSC41-C)."""
    if secret and secret in text:
        return text.replace(secret, "[REDACTED]")
    return text


def scrub_guest_text(raw: str | None, secret: str) -> tuple[str, bool]:
    """Mask guest text and report whether the raw password was present.

    A hit must fail the step. The saved text is the masked form only.
    """
    text = "" if raw is None else raw
    leaked = bool(secret) and secret in text
    return mask_secret(text, secret), leaked


def note_guest_leak(err_msg: str, leaked: bool) -> str:
    if not leaked:
        return err_msg
    leak = "guest evidence contained the test password"
    return (err_msg + "; " + leak) if err_msg else leak


def log(msg: str, secret: str = "") -> None:
    print(time.strftime("%H:%M:%S"), mask_secret(msg, secret), flush=True)


def run_cmd(args: list[str], *, check: bool = False, capture_output: bool = False,
            text: bool = False, timeout: int | float = DEFAULT_HOST_TIMEOUT,
            pass_fds: tuple[int, ...] = ()) -> subprocess.CompletedProcess:
    """Execute a fixed-path host command with a finite timeout (ENV03-C, ERR33-C)."""
    if (isinstance(timeout, bool) or not isinstance(timeout, (int, float))
            or not (timeout > 0) or timeout != timeout or timeout == float("inf")):
        raise ValueError("host command requires a finite positive timeout")
    if not args or not args[0].startswith("/"):
        raise ValueError("host command must use a fixed absolute path")
    if (not isinstance(pass_fds, tuple)
            or any(isinstance(fd, bool) or not isinstance(fd, int) or fd < 3 for fd in pass_fds)):
        raise ValueError("invalid pass_fds")
    proc = subprocess.run(
        args,
        env=CLEAN_ENV,
        check=False,
        capture_output=capture_output,
        text=text,
        timeout=timeout,
        pass_fds=pass_fds,
    )
    if check and proc.returncode != 0:
        raise RuntimeError("command %s exited with rc=%d" % (args[0], proc.returncode))
    return proc


def check_host_prereqs(
    kit: str,
    repo_dir: str,
    *,
    upgraded_040: bool = False,
    avalonos_bump_repo_dir: str | None = None,
) -> tuple[str, str] | None:
    """Validate KVM, fixed tools, OVMF, kit files, and repo-dir. Return (code, vars) or None."""
    for tool in REQUIRED_TOOLS:
        if not (os.path.isfile(tool) and os.access(tool, os.X_OK)):
            log("FAIL: missing executable host tool: %s" % tool)
            return None
    if not os.access("/dev/kvm", os.R_OK | os.W_OK):
        log("FAIL: /dev/kvm is not readable and writable by this user (never uses sudo)")
        return None
    fw_pair = None
    for code, vars_ in OVMF_PATHS:
        if os.path.isfile(code) and os.path.isfile(vars_):
            fw_pair = (code, vars_)
            break
    if fw_pair is None:
        log("FAIL: no OVMF UEFI firmware pair found")
        return None
    required_kit_files = [
        os.path.join(kit, "iso", "f", "AvalonOS-netinst-x86_64-TEST.iso"),
        os.path.join(kit, "boot", "f", "vmlinuz"),
        os.path.join(kit, "boot", "f", "initrd.img"),
        os.path.join(kit, "boot", "f", "cmdline.txt"),
    ]
    if upgraded_040:
        required_kit_files.extend([
            os.path.join(kit, "iso", "v040", "AvalonOS-netinst-x86_64-TEST.iso"),
            os.path.join(kit, "boot", "v040", "vmlinuz"),
            os.path.join(kit, "boot", "v040", "initrd.img"),
            os.path.join(kit, "boot", "v040", "cmdline.txt"),
        ])
    for path in required_kit_files:
        if not os.path.isfile(path):
            log("FAIL: missing required kit file: %s" % path)
            return None
    if detect_repo_layout(repo_dir) is None:
        log("FAIL: --repo-dir %s must contain repo/44/x86_64/repodata/repomd.xml or repodata/repomd.xml" % repo_dir)
        return None
    if avalonos_bump_repo_dir is not None and detect_repo_layout(avalonos_bump_repo_dir) is None:
        log("FAIL: --avalonos-bump-repo-dir %s must contain repo/44/x86_64/repodata/repomd.xml or repodata/repomd.xml" % avalonos_bump_repo_dir)
        return None
    return fw_pair


def detect_repo_layout(repo_dir: str) -> str | None:
    """Return 'webroot' if <repo_dir>/repo/44/x86_64/repodata/repomd.xml exists,
    'flat' if <repo_dir>/repodata/repomd.xml exists, else None."""
    if not repo_dir or not os.path.isdir(repo_dir):
        return None
    if os.path.isfile(os.path.join(repo_dir, "repo", "44", "x86_64", "repodata", "repomd.xml")):
        return "webroot"
    if os.path.isfile(os.path.join(repo_dir, "repodata", "repomd.xml")):
        return "flat"
    return None


def make_repo_handler(root_dir: str, layout: str, get_target=None):
    """Build a read-only HTTP handler serving --repo-dir on 127.0.0.1."""
    static_root = os.path.realpath(root_dir)

    class RepoHandler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            cur_root, _ = get_target() if get_target is not None else (static_root, layout)
            super().__init__(*args, directory=cur_root, **kwargs)

        def translate_path(self, path: str) -> str:
            real_root, cur_layout = get_target() if get_target is not None else (static_root, layout)
            parsed = urllib.parse.urlsplit(path).path
            decoded = urllib.parse.unquote(parsed)
            if "\x00" in decoded or ".." in decoded.split("/"):
                return os.path.join(real_root, ".__invalid__")
            norm = posixpath.normpath(decoded)
            if not norm.startswith("/AvalonOS/repo/"):
                return os.path.join(real_root, ".__invalid__")
            norm = norm[len("/AvalonOS"):]
            if cur_layout == "flat":
                if norm == "/repo/44/x86_64":
                    norm = "/"
                elif norm.startswith("/repo/44/x86_64/"):
                    norm = norm[len("/repo/44/x86_64"):]
            parts = [p for p in norm.split("/") if p and p not in (".", "..")]
            candidate = os.path.realpath(os.path.join(real_root, *parts))
            if candidate != real_root and not candidate.startswith(real_root + os.sep):
                return os.path.join(real_root, ".__invalid__")
            return candidate

        def send_head(self):
            path = self.translate_path(self.path)
            try:
                f = open(path, "rb")
                size = os.fstat(f.fileno()).st_size
                if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                    f.close()
                    self.send_error(404)
                    return None
            except OSError:
                self.send_error(404)
                return None
            start, end = 0, size - 1
            value = self.headers.get("Range")
            partial = False
            if value and "," not in value:
                match = re.fullmatch(r"bytes=([0-9]{0,20})-([0-9]{0,20})", value)
                if match and (match[1] or match[2]):
                    if match[1]:
                        start = int(match[1])
                        end = min(int(match[2]), end) if match[2] else end
                    else:
                        count = int(match[2])
                        start = max(size - count, 0) if count else size
                    if start >= size or end < start:
                        f.close()
                        self.send_response(416)
                        self.send_header("Content-Range", "bytes */%d" % size)
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return None
                    partial = True
            length = end - start + 1
            self.send_response(206 if partial else 200)
            self.send_header("Content-type", self.guess_type(path))
            self.send_header("Content-Length", str(length))
            self.send_header("Last-Modified", self.date_time_string(os.fstat(f.fileno()).st_mtime))
            self.send_header("Accept-Ranges", "bytes")
            if partial:
                self.send_header("Content-Range", "bytes %d-%d/%d" % (start, end, size))
            self.end_headers()
            f.seek(start)
            self.range_length = length
            return f

        def copyfile(self, source, outputfile):
            remaining = self.range_length
            while remaining:
                block = source.read(min(65536, remaining))
                if not block:
                    break
                outputfile.write(block)
                remaining -= len(block)

        def log_message(self, format: str, *args) -> None:
            pass

    return RepoHandler


class LocalRepoServer:
    """Threaded TLS server bound strictly to loopback."""

    def __init__(self, repo_dir: str, port: int, cert: str, key: str):
        layout = detect_repo_layout(repo_dir)
        if layout is None:
            raise ValueError("invalid --repo-dir layout")
        self._lock = threading.Lock()
        self._root_dir = os.path.realpath(repo_dir)
        self._layout = layout
        self._reachable = True
        self.layout = layout
        self.port = port
        owner = self
        handler = make_repo_handler(repo_dir, layout, get_target=self.get_repo_target)

        class Server(http.server.ThreadingHTTPServer):
            allow_reuse_address = True
            daemon_threads = True

            def process_request_thread(self, request, client_address):
                if not owner.is_reachable():
                    self.shutdown_request(request)
                    return
                try:
                    request.settimeout(30)
                    request.do_handshake()
                except (OSError, ssl.SSLError) as exc:
                    log("repository TLS handshake failed: %s" % type(exc).__name__)
                    self.shutdown_request(request)
                    return
                super().process_request_thread(request, client_address)

        self.srv = Server(("127.0.0.1", port), handler)
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(cert, key)
            self.srv.socket = context.wrap_socket(self.srv.socket, server_side=True, do_handshake_on_connect=False)
        except Exception:
            self.srv.server_close()
            raise
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)

    def get_repo_target(self) -> tuple[str, str]:
        with self._lock:
            return self._root_dir, self._layout

    def set_repo_dir(self, repo_dir: str) -> str:
        layout = detect_repo_layout(repo_dir)
        if layout is None:
            raise ValueError("invalid --repo-dir layout")
        real_root = os.path.realpath(repo_dir)
        with self._lock:
            previous = self._root_dir
            self._root_dir = real_root
            self._layout = layout
            self.layout = layout
        return previous

    def is_reachable(self) -> bool:
        with self._lock:
            return self._reachable

    def set_reachable(self, reachable: bool) -> None:
        with self._lock:
            self._reachable = bool(reachable)

    def start(self) -> None:
        self.thread.start()

    def powerdown(self, timeout: int = 90) -> int | None:
        """Request clean ACPI poweroff via QMP and wait for exit."""
        if not self.alive():
            return self.p.returncode if self.p else None
        try:
            self.ex("system_powerdown")
        except Exception:
            return None
        return self.wait_exit(timeout)

    def _request_shutdown(self) -> None:
        try:
            self.srv.shutdown()
        except Exception:
            pass

    def stop(self) -> None:
        """Stop the serve loop. The shutdown wait and the serve-thread join are both bounded."""
        worker = threading.Thread(target=self._request_shutdown, daemon=True)
        worker.start()
        worker.join(REPO_SERVER_STOP_TIMEOUT)
        try:
            self.srv.server_close()
        finally:
            if self.thread.is_alive():
                self.thread.join(REPO_SERVER_STOP_TIMEOUT)


def validate_typeable(text: str, label: str, *, is_secret: bool = False) -> None:
    """Validate that every character can be sent via QMP US keymap (STR02-C, MSC41-C)."""
    for ch in text:
        if ch.isascii() and (ch.isalpha() or ch.isdigit() or ch in SHIFTED_KEYS or ch in UNSHIFTED_KEYS):
            continue
        if is_secret:
            raise ValueError("%s contains an untypeable character" % label)
        raise ValueError("%s contains untypeable character %r" % (label, ch))


def generate_run_password() -> str:
    """Draw a disposable QMP-typeable password and keep it only in memory."""
    for _ in range(8):
        password = secrets.token_urlsafe(24)
        if not password or len(password.encode("utf-8")) > MAX_PW_BYTES:
            continue
        if any(ch in password for ch in ("\n", "\r", "\x00")):
            continue
        try:
            validate_typeable(password, "run password", is_secret=True)
        except ValueError:
            continue
        return password
    raise RuntimeError("could not generate a typeable run password")


def _sha512_b64_24(b2: int, b1: int, b0: int, n: int) -> str:
    word = ((b2 & 0xFF) << 16) | ((b1 & 0xFF) << 8) | (b0 & 0xFF)
    chars = []
    for _ in range(n):
        chars.append(_SHA512_B64[word & 0x3F])
        word >>= 6
    return "".join(chars)


def _sha512_crypt_digest(key: bytes, salt: bytes, rounds: int) -> bytes:
    """glibc sha512_crypt_r intermediate digest (Ulrich Drepper's SHA-crypt)."""
    alt_result = hashlib.sha512(key + salt + key).digest()
    ctx = hashlib.sha512()
    ctx.update(key)
    ctx.update(salt)
    remaining = len(key)
    while remaining > 64:
        ctx.update(alt_result)
        remaining -= 64
    ctx.update(alt_result[:remaining])
    bit_len = len(key)
    while bit_len > 0:
        ctx.update(alt_result if (bit_len & 1) else key)
        bit_len >>= 1
    alt_result = bytearray(ctx.digest())

    temp = hashlib.sha512(key * len(key)).digest()
    p_bytes = bytearray()
    remaining = len(key)
    while remaining >= 64:
        p_bytes.extend(temp)
        remaining -= 64
    p_bytes.extend(temp[:remaining])

    temp = hashlib.sha512(salt * (16 + alt_result[0])).digest()
    s_bytes = bytearray()
    remaining = len(salt)
    while remaining >= 64:
        s_bytes.extend(temp)
        remaining -= 64
    s_bytes.extend(temp[:remaining])

    for rnd in range(rounds):
        ctx = hashlib.sha512()
        ctx.update(p_bytes if (rnd & 1) else alt_result)
        if rnd % 3 != 0:
            ctx.update(s_bytes)
        if rnd % 7 != 0:
            ctx.update(p_bytes)
        ctx.update(alt_result if (rnd & 1) else p_bytes)
        alt_result = bytearray(ctx.digest())
    return bytes(alt_result)


def _sha512_crypt_encode(digest: bytes) -> str:
    r = digest
    groups = (
        (r[0], r[21], r[42], 4),
        (r[22], r[43], r[1], 4),
        (r[44], r[2], r[23], 4),
        (r[3], r[24], r[45], 4),
        (r[25], r[46], r[4], 4),
        (r[47], r[5], r[26], 4),
        (r[6], r[27], r[48], 4),
        (r[28], r[49], r[7], 4),
        (r[50], r[8], r[29], 4),
        (r[9], r[30], r[51], 4),
        (r[31], r[52], r[10], 4),
        (r[53], r[11], r[32], 4),
        (r[12], r[33], r[54], 4),
        (r[34], r[55], r[13], 4),
        (r[56], r[14], r[35], 4),
        (r[15], r[36], r[57], 4),
        (r[37], r[58], r[16], 4),
        (r[59], r[17], r[38], 4),
        (r[18], r[39], r[60], 4),
        (r[40], r[61], r[19], 4),
        (r[62], r[20], r[41], 4),
        (0, 0, r[63], 2),
    )
    return "".join(_sha512_b64_24(*group) for group in groups)


def sha512_crypt(password: str, salt: str | None = None) -> str:
    """Return a glibc SHA-512 crypt hash ($6$, 5000 rounds). Never logs the password."""
    if not isinstance(password, str) or not password or len(password.encode("utf-8")) > MAX_PW_BYTES:
        raise ValueError("invalid password for crypt")
    if "\x00" in password:
        raise ValueError("invalid password for crypt")
    if salt is None:
        salt = "".join(secrets.choice(CRYPT_SALT_ALPHABET) for _ in range(16))
    if not re.fullmatch(r"[A-Za-z0-9./]{1,16}", salt):
        raise ValueError("invalid SHA-512 crypt salt")
    encoded = _sha512_crypt_encode(
        _sha512_crypt_digest(password.encode("utf-8"), salt.encode("ascii"), SHA512_CRYPT_ROUNDS)
    )
    hashed = "$6$%s$%s" % (salt, encoded)
    if not SHA512_CRYPT_RE.fullmatch(hashed):
        raise RuntimeError("SHA-512 crypt encoding failed")
    return hashed


def password_needles(password: str) -> tuple[bytes, ...]:
    """UTF-8, UTF-16, and complete-interior base64 forms of the password."""
    if not isinstance(password, str) or password == "":
        raise ValueError("empty password")
    raw = password.encode("utf-8")
    found: list[bytes] = []
    seen: set[bytes] = set()

    def add(blob: bytes) -> None:
        if blob and blob not in seen:
            seen.add(blob)
            found.append(blob)

    add(raw)
    add(password.encode("utf-16-le"))
    add(password.encode("utf-16-be"))
    add(base64.b64encode(raw))
    add(base64.urlsafe_b64encode(raw))
    for align in (0, 1, 2):
        start = (3 - align) % 3
        if start >= len(raw):
            continue
        end = start + 3 * ((len(raw) - start) // 3)
        if end <= start:
            continue
        piece = raw[start:end]
        add(base64.b64encode(piece))
        add(base64.urlsafe_b64encode(piece))
    return tuple(found)


def file_contains_password(path: str, password: str) -> bool:
    """Scan one regular file for the password, including a match split across reads."""
    needles = password_needles(password)
    overlap = max(len(needle) for needle in needles) - 1
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError("not a regular file")
        prev = b""
        while True:
            chunk = os.read(fd, SCAN_CHUNK_BYTES)
            if not chunk:
                return False
            buf = prev + chunk
            if any(needle in buf for needle in needles):
                return True
            prev = buf[-overlap:] if overlap > 0 else b""
    finally:
        os.close(fd)


def _safe_rel(rel: str, password: str) -> str:
    if password and password in rel:
        return "redacted"
    return rel


def shred_file(path: str) -> None:
    """Overwrite a regular file with zeros, fsync, and unlink. Refuses symlinks."""
    if os.path.islink(path):
        raise OSError("refusing to shred a symlink")
    fd = os.open(path, os.O_WRONLY | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError("refusing to shred a non-regular file")
        remaining = st.st_size
        os.lseek(fd, 0, os.SEEK_SET)
        zeros = b"\x00" * 65536
        while remaining > 0:
            n = os.write(fd, zeros[:min(len(zeros), remaining)])
            if n <= 0:
                raise OSError("short write while shredding")
            remaining -= n
        os.fsync(fd)
    finally:
        os.close(fd)
    os.unlink(path)


def retire_proof_image(path: str) -> str:
    """Shred one proof or seed image. Missing paths are clean. Errors name no secret."""
    if not path or not os.path.lexists(path):
        return ""
    try:
        shred_file(path)
    except OSError as exc:
        return "failed to shred sensitive image (%s)" % type(exc).__name__
    return ""


def shred_sensitive_outputs(out: str) -> list[str]:
    """Zero proof images and leftover *.pw files under --out. Never follows symlinks."""
    errors: list[str] = []
    if not out or os.path.islink(out) or not os.path.isdir(out):
        return ["sensitive sweep skipped (output is not a directory)"]
    for dirpath, dirnames, filenames in os.walk(out, followlinks=False):
        dirnames[:] = [name for name in dirnames if not os.path.islink(os.path.join(dirpath, name))]
        for name in filenames:
            full = os.path.join(dirpath, name)
            if os.path.islink(full):
                continue
            if name.endswith(".pw") or name in ("proof.img", "proof-upgraded-040.img") or (
                name.startswith("proof") and name.endswith(".img")
            ):
                note = retire_proof_image(full)
                if note:
                    errors.append("%s (%s)" % (name, note))
    return errors


def _unlink_closed_qmp_socket(full: str) -> bool:
    if os.path.islink(full):
        return False
    base = os.path.basename(full)
    if not (base.startswith("qmp-") and base.endswith(".sock")):
        return False
    try:
        st = os.lstat(full)
    except OSError:
        return False
    if not stat.S_ISSOCK(st.st_mode):
        return False
    try:
        os.unlink(full)
    except OSError:
        return False
    return not os.path.lexists(full)


def scan_run_artifacts(root: str, password: str) -> list[str]:
    """Return redacted relative paths under root that leak the plaintext password.

    Walk errors and symlinks fail closed. Closed qmp-*.sock sockets are removed
    first. Unexpected non-regular files also fail closed.
    """
    if not isinstance(password, str) or password == "":
        raise ValueError("empty password")
    if os.path.islink(root) or not os.path.isdir(root):
        kind = "symlink" if os.path.islink(root) else "not a directory"
        raise RuntimeError("artifact unreadable: . (%s)" % kind)

    def onerror(err: OSError) -> None:
        raw = err.filename
        if isinstance(raw, bytes):
            shown = raw.decode("utf-8", "replace")
        elif isinstance(raw, str):
            shown = raw
        else:
            shown = "."
        try:
            rel = os.path.relpath(shown, root) if shown not in ("", ".") else "."
        except (TypeError, ValueError):
            rel = os.path.basename(str(shown))
        text = "artifact unreadable: %s (%s)" % (_safe_rel(rel, password), type(err).__name__)
        raise RuntimeError(mask_secret(text, password)) from None

    hits: list[str] = []
    seen: set[str] = set()

    def record(rel: str) -> None:
        safe = _safe_rel(rel, password)
        if safe not in seen:
            seen.add(safe)
            hits.append(safe)

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=onerror):
        for dname in list(dirnames):
            full = os.path.join(dirpath, dname)
            rel = os.path.relpath(full, root)
            if os.path.islink(full):
                raise RuntimeError("artifact unreadable: %s (symlink)" % _safe_rel(rel, password))
            if password in dname or password in rel:
                record(rel)
        for fname in filenames:
            full = os.path.join(dirpath, fname)
            rel = os.path.relpath(full, root)
            safe = _safe_rel(rel, password)
            if fname.startswith("qmp-") and fname.endswith(".sock") and _unlink_closed_qmp_socket(full):
                continue
            if os.path.islink(full):
                raise RuntimeError("artifact unreadable: %s (symlink)" % safe)
            try:
                st = os.lstat(full)
            except OSError as exc:
                raise RuntimeError("artifact unreadable: %s (%s)" % (safe, type(exc).__name__)) from exc
            if not stat.S_ISREG(st.st_mode):
                raise RuntimeError("artifact unreadable: %s (not a regular file)" % safe)
            if password in fname or password in rel:
                record(rel)
            try:
                found = file_contains_password(full, password)
            except OSError as exc:
                raise RuntimeError("artifact unreadable: %s (%s)" % (safe, type(exc).__name__)) from exc
            if found:
                record(rel)
    hits.sort()
    return hits


def format_scan_failure(hits: list[str], password: str) -> str:
    shown: list[str] = []
    for rel in hits:
        item = _safe_rel(rel, password)
        if item not in shown:
            shown.append(item)
    return "artifact scan hit: " + ", ".join(shown)


def write_run_seed_image(path: str, user: str, pw_hash: str) -> None:
    """Write an AVTESTSEED image that contains the crypt hash and not the plaintext."""
    if not SEED_USER_RE.fullmatch(user):
        raise ValueError("invalid seed user")
    if not isinstance(pw_hash, str) or not SHA512_CRYPT_RE.fullmatch(pw_hash):
        raise ValueError("seed hash must be a SHA-512 crypt string")
    parent = os.path.dirname(path) or "."
    if os.path.islink(parent) or not os.path.isdir(parent):
        raise ValueError("seed image directory is missing")
    if os.path.lexists(path):
        if os.path.islink(path):
            raise ValueError("refusing to write seed image through a symlink")
        os.unlink(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.ftruncate(fd, SEED_IMAGE_BYTES)
    finally:
        os.close(fd)
    try:
        run_cmd(
            [MKE2FS, "-q", "-t", "ext4", "-L", "AVTESTSEED", "-b", "1024", path],
            check=True,
            timeout=MKE2FS_TIMEOUT,
        )
        body = (
            "# AvalonOS test seed (per-run). TEST HARNESS ONLY.\n"
            "user=%s\n"
            "hash=%s\n"
            "upgrade=0\n" % (user, pw_hash)
        )
        write_proof_text_file(path, SEED_CONF_NAME, body)
    except Exception:
        try:
            shred_file(path)
        except OSError:
            try:
                os.unlink(path)
            except OSError:
                pass
        raise


def prepare_run_credentials(seed_dir: str, user: str = "qa") -> tuple[str, str]:
    """Generate the in-memory password and a private seed image outside --out."""
    if not seed_dir or os.path.islink(seed_dir) or not os.path.isdir(seed_dir):
        raise ValueError("seed directory is missing")
    password = generate_run_password()
    pw_hash = sha512_crypt(password)
    if password.encode("utf-8") in pw_hash.encode("ascii"):
        raise RuntimeError("crypt hash contains the plaintext password")
    seed_path = os.path.join(seed_dir, RUN_SEED_NAME)
    write_run_seed_image(seed_path, user, pw_hash)
    try:
        if file_contains_password(seed_path, password):
            raise RuntimeError("seed image contains the plaintext password")
    except Exception:
        try:
            if os.path.lexists(seed_path) and not os.path.islink(seed_path):
                shred_file(seed_path)
        except OSError:
            try:
                os.unlink(seed_path)
            except OSError:
                pass
        raise
    return password, seed_path


def cmd_scan_only(argv: list[str]) -> int:
    """Rescan one directory. The password is read from stdin and is not echoed."""
    if len(argv) != 1 or not argv[0] or argv[0].startswith("-"):
        log("FAIL: usage: --scan-only DIR")
        return 2
    root = argv[0]
    try:
        raw = sys.stdin.buffer.read()
    except (OSError, ValueError) as exc:
        log("FAIL: could not read scan password: %s" % type(exc).__name__)
        return 2
    if raw.endswith(b"\n"):
        raw = raw[:-1]
        if raw.endswith(b"\r"):
            raw = raw[:-1]
    try:
        password = raw.decode("utf-8")
    except UnicodeError:
        log("FAIL: scan password is not UTF-8")
        return 2
    if password == "" or "\n" in password or "\r" in password or "\x00" in password:
        log("FAIL: scan password is empty or contains a newline or NUL")
        return 2
    try:
        hits = scan_run_artifacts(root, password)
    except (OSError, RuntimeError, ValueError) as exc:
        log("FAIL: %s" % mask_secret(str(exc), password))
        return 1
    if hits:
        log("FAIL: %s" % format_scan_failure(hits, password))
        return 1
    log("password scan: PASS")
    return 0


def make_tls_server(repo_dir: str, out: str) -> LocalRepoServer:
    """Generate short-lived proof credentials; private keys never leave the private temp directory."""
    tls_dir = os.path.join(out, "tls")
    os.mkdir(tls_dir, 0o700)
    os.chmod(tls_dir, 0o700)
    ca_cert = os.path.join(tls_dir, "ca.pem")
    with tempfile.TemporaryDirectory(prefix="private-", dir=tls_dir) as private:
        ca_key = os.path.join(private, "ca.key")
        server_key = os.path.join(private, "server.key")
        csr = os.path.join(private, "server.csr")
        cert = os.path.join(private, "server.pem")
        ext = os.path.join(private, "extensions.cnf")
        with open(ext, "w", encoding="ascii") as fh:
            fh.write("subjectAltName=DNS:avalonwavesoftware.github.io\nextendedKeyUsage=serverAuth\n")
        old_umask = os.umask(0o077)
        try:
            run_cmd([OPENSSL, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                     "-nodes", "-keyout", ca_key, "-out", ca_cert, "-days", "2",
                     "-subj", "/CN=AvalonOS VM proof TEST CA", "-addext", "basicConstraints=critical,CA:TRUE"],
                    check=True, capture_output=True, timeout=OPENSSL_TIMEOUT)
            run_cmd([OPENSSL, "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                     "-nodes", "-keyout", server_key, "-out", csr,
                     "-subj", "/CN=avalonwavesoftware.github.io"], check=True, capture_output=True,
                    timeout=OPENSSL_TIMEOUT)
            run_cmd([OPENSSL, "x509", "-req", "-in", csr, "-CA", ca_cert, "-CAkey", ca_key,
                     "-CAcreateserial", "-out", cert, "-days", "2", "-extfile", ext],
                    check=True, capture_output=True, timeout=OPENSSL_TIMEOUT)
            os.chmod(ca_key, 0o600)
            os.chmod(server_key, 0o600)
            return LocalRepoServer(repo_dir, HTTPS_PORT, cert, server_key)
        finally:
            os.umask(old_umask)


class VM:
    """Headless UEFI KVM virtual machine driven via QMP."""

    def __init__(self, name: str, fw_pair: tuple[str, str], disk: str, out: str,
                 tag: str, extra: list[str], proof: str, kit: str, mem_mb: int,
                 seed_image: str | None = None):
        if not seed_image:
            seed_image = _ACTIVE_SEED_IMAGE
        if not isinstance(seed_image, str) or not seed_image:
            raise ValueError("per-run seed image is required")
        if os.path.islink(seed_image) or not os.path.isfile(seed_image):
            raise ValueError("per-run seed image is missing")
        self.out = out
        self.tag = tag
        self.credentials_locked = False
        self.name = name
        self.qmp = os.path.join(out, "qmp-%s.sock" % tag)
        self.ser = os.path.join(out, "serial-%s.log" % tag)
        self.qemu_out = os.path.join(out, "qemu-%s.out" % tag)
        code, vars_src = fw_pair
        vars_dst = os.path.join(out, "%s-VARS.fd" % name)
        if not os.path.exists(vars_dst):
            shutil.copyfile(vars_src, vars_dst)
        self.args = [
            QEMU_BIN,
            "-name", "aos-autoupdate-%s-%s" % (name, tag),
            "-enable-kvm",
            "-cpu", "host",
            "-machine", "q35",
            "-m", str(mem_mb),
            "-smp", "2",
            "-device", "virtio-vga",
            "-display", "none",
            "-netdev", "user,id=n0,guestfwd=tcp:10.0.2.100:443-cmd:/usr/bin/socat STDIO TCP:127.0.0.1:18443",
            "-device", "virtio-net-pci,netdev=n0",
            "-qmp", "unix:%s,server=on,wait=off" % self.qmp,
            "-serial", "file:%s" % self.ser,
            "-drive", "file=%s,format=qcow2,if=none,id=d0" % disk,
            "-device", "virtio-blk-pci,drive=d0,bootindex=1",
            "-drive", "file=%s,format=raw,if=none,id=seed,readonly=on" % seed_image,
            "-device", "virtio-blk-pci,drive=seed",
            "-drive", "file=%s,format=raw,if=none,id=proof" % proof,
            "-device", "virtio-blk-pci,drive=proof",
            "-drive", "if=pflash,format=raw,readonly=on,file=%s" % code,
            "-drive", "if=pflash,format=raw,file=%s" % vars_dst,
        ] + list(extra)
        self.p: subprocess.Popen | None = None
        self.s: socket.socket | None = None
        self.f = None
        self._log_fh = None

    def start(self) -> None:
        if os.path.exists(self.qmp):
            os.unlink(self.qmp)
        self._log_fh = open_private_text(self.qemu_out)
        try:
            self.p = subprocess.Popen(
                self.args,
                env=CLEAN_ENV,
                stdout=self._log_fh,
                stderr=subprocess.STDOUT,
            )
            for _ in range(150):
                if os.path.exists(self.qmp):
                    break
                if self.p.poll() is not None:
                    raise RuntimeError("qemu exited at start with rc=%d (see %s)" % (self.p.returncode, os.path.basename(self.qemu_out)))
                time.sleep(0.2)
            else:
                raise RuntimeError("timed out waiting for QMP socket %s" % os.path.basename(self.qmp))
            sock = socket.socket(socket.AF_UNIX)
            sock.settimeout(30)
            connected = False
            for _ in range(50):
                try:
                    sock.connect(self.qmp)
                    connected = True
                    break
                except OSError:
                    if self.p.poll() is not None:
                        sock.close()
                        raise RuntimeError("qemu exited before QMP connect (rc=%d)" % self.p.returncode)
                    time.sleep(0.2)
            if not connected:
                sock.close()
                raise RuntimeError("failed to connect to QMP socket %s" % os.path.basename(self.qmp))
            self.s = sock
            self.f = sock.makefile("rw", encoding="utf-8")
            greeting = self.rd()
            if "QMP" not in greeting:
                raise RuntimeError("unexpected QMP greeting")
            caps = self.ex("qmp_capabilities")
            if "error" in caps:
                raise RuntimeError("qmp_capabilities failed")
        except Exception:
            self.stop()
            raise

    def rd(self) -> dict:
        if self.f is None:
            raise RuntimeError("QMP connection is not open")
        while True:
            raw = self.f.readline()
            if not raw:
                raise RuntimeError("QMP EOF (qemu exited unexpectedly)")
            msg = json.loads(raw)
            if not isinstance(msg, dict):
                raise RuntimeError("invalid QMP message")
            if "event" not in msg:
                return msg

    def ex(self, cmd: str, args: dict | None = None) -> dict:
        if self.f is None:
            raise RuntimeError("QMP connection is not open")
        payload: dict = {"execute": cmd}
        if args is not None:
            payload["arguments"] = args
        self.f.write(json.dumps(payload) + "\n")
        self.f.flush()
        return self.rd()

    def alive(self) -> bool:
        return self.p is not None and self.p.poll() is None

    def wait_exit(self, timeout: int) -> int | None:
        """Wait for QEMU to exit cleanly. Returns exit code or None on timeout."""
        if self.p is None:
            return None
        try:
            return self.p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            return None

    def powerdown(self, timeout: int = 90) -> int | None:
        """Request clean ACPI poweroff via QMP and wait for exit."""
        if not self.alive():
            return self.p.returncode if self.p else None
        try:
            self.ex("system_powerdown")
        except Exception:
            return None
        return self.wait_exit(timeout)

    def stop(self) -> None:
        if self.alive():
            try:
                self.ex("quit")
            except Exception:
                pass
            try:
                assert self.p is not None
                self.p.wait(timeout=20)
            except subprocess.TimeoutExpired:
                assert self.p is not None
                self.p.kill()
                self.p.wait(timeout=10)
        for handle_name in ("f", "s", "_log_fh"):
            handle = getattr(self, handle_name, None)
            if handle is not None:
                try:
                    handle.close()
                except Exception:
                    pass
                setattr(self, handle_name, None)

    def shot(self, path: str) -> bool:
        resp = self.ex("screendump", {"filename": path, "format": "png"})
        return "error" not in resp and os.path.isfile(path) and os.path.getsize(path) > 1000

    def keys(self, key_list: list[str]) -> None:
        resp = self.ex("send-key", {"keys": [{"type": "qcode", "data": k} for k in key_list]})
        if "error" in resp:
            raise RuntimeError("QMP send-key failed")
        time.sleep(0.06)

    def combo(self, *ks: str) -> None:
        self.keys(list(ks))

    def type_text(self, text: str, *, secret: bool = False) -> None:
        if secret:
            refuse_locked_credentials(self)
        validate_typeable(text, "secret input" if secret else "guest input", is_secret=secret)
        for ch in text:
            if ch.isalpha():
                self.keys(["shift", ch.lower()] if ch.isupper() else [ch])
            elif ch.isdigit():
                self.keys([ch])
            elif ch in SHIFTED_KEYS:
                self.keys(["shift", SHIFTED_KEYS[ch]])
            elif ch in UNSHIFTED_KEYS:
                self.keys([UNSHIFTED_KEYS[ch]])

    def line(self, text: str, *, secret: bool = False) -> None:
        self.type_text(text, secret=secret)
        self.keys(["ret"])
        time.sleep(0.8)

    def line_secret(self, secret_text: str) -> None:
        """Send a password line over QMP without logging or echoing it (MSC41-C)."""
        refuse_locked_credentials(self)
        self.line(secret_text, secret=True)


def make_proof(path: str, out: str, *, u040_held_pkg: str | None = None) -> None:
    """Create and populate the unmounted ext4 proof image before QEMU starts."""
    held_pkg = validate_u040_held_pkg(u040_held_pkg)
    if os.path.lexists(path):
        if os.path.islink(path):
            raise ValueError("refusing to replace a symlinked proof image")
        shred_file(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.ftruncate(fd, 64 * 1024 * 1024)
    finally:
        os.close(fd)
    run_cmd([MKE2FS, "-q", "-t", "ext4", "-L", "AOSPROOF", path], check=True, timeout=MKE2FS_TIMEOUT)
    with open(os.path.join(out, "tls", "ca.pem"), encoding="ascii") as fh:
        pem = fh.read(16385)
    if len(pem) > 16384 or not re.fullmatch(r"-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+-----END CERTIFICATE-----\n", pem):
        raise ValueError("invalid generated CA certificate")
    scripts = {
        "tls.sh": guest_tls_script(pem),
        "prep-a-install.sh": wrap_guest_script(GUEST_PREP_SET_619_INSTALL, "PREP_A"),
        "prep-a-existing.sh": wrap_guest_script(GUEST_PREP_SET_619_EXISTING, "PREP_A"),
        "prep-b.sh": wrap_guest_script(GUEST_PREP_REMOVE_738, "PREP_B"),
        "collect.sh": wrap_guest_script(GUEST_COLLECT, "COLLECT"),
        "mode-pre.sh": wrap_guest_script(
            "if [ -d \"$P\" ] && [ ! -L \"$P\" ]; then chown root:qa \"$P\"; chmod 1775 \"$P\"; fi\n"
            "if [ -f \"$P/pkexec-pty-driver.py\" ] && [ ! -L \"$P/pkexec-pty-driver.py\" ]; then chmod 0644 \"$P/pkexec-pty-driver.py\"; fi\n"
            "{\n" + build_mode_snapshot("before") + "} > \"$P/MODE_PRE.txt\" 2>&1\n",
            "MODE_PRE",
        ),
        "mode-security.sh": wrap_guest_script(build_guest_mode_script("security"), "AUTOUPDATE"),
        "mode-all.sh": wrap_guest_script(build_guest_mode_script("all"), "AUTOUPDATE"),
        "updateall-pre.sh": wrap_guest_script(build_guest_updateall_pre_script(), "UA_PRE"),
        "updateall-plan.sh": wrap_guest_script(build_guest_updateall_plan_script("UA_PLAN"), "UA_PLAN"),
        "updateall-remediate.sh": wrap_guest_script(build_guest_updateall_remediate_script(), "UA_REMED"),
        "updateall-replan.sh": wrap_guest_script(build_guest_updateall_plan_script("UA_REPLAN"), "UA_REPLAN"),
        "updateall-prep-apply.sh": wrap_guest_script(build_guest_updateall_prepare_apply_script(), "UA_PREP_APPLY"),
        "updateall-apply.sh": wrap_guest_script(build_guest_updateall_apply_script("UA_APPLY"), "UA_APPLY"),
        "updateall-collect.sh": wrap_guest_script(build_guest_updateall_script(), "UPDATE_ALL"),
        "u040-upgrade.sh": wrap_guest_script(build_guest_u040_upgrade_script(held_pkg), "UPG_UPGRADE"),
        "u040-pre.sh": wrap_guest_script(build_guest_u040_pre_script(), "UPG_PRE"),
        "u040-diag1.sh": wrap_guest_script(build_guest_u040_diag_script(False), "UPG_DIAG1"),
        "u040-diag2.sh": wrap_guest_script(build_guest_u040_diag_script(True), "UPG_DIAG2"),
        "u040-sc.sh": wrap_guest_script(build_guest_u040_sc_script(), "UPG_SC"),
        "u040-post.sh": wrap_guest_script(build_guest_u040_post_script(held_pkg), "UPG_POST"),
        "su-prep.sh": wrap_guest_script(build_guest_su_prep_script(), "SU_PREP"),
        "su-set-off.sh": wrap_guest_script(build_guest_autoupdate_set_script("SU_SET_OFF", "off", "set_off_prompt_state"), "SU_SET_OFF"),
        "su-run-off.sh": wrap_guest_script(build_guest_su_run_off_script(), "SU_RUN_OFF"),
        "su-set-sec.sh": wrap_guest_script(build_guest_autoupdate_set_script("SU_SET_SEC", "security", "set_sec_prompt_state"), "SU_SET_SEC"),
        "su-run-sec.sh": wrap_guest_script(build_guest_su_run_mode_script("security", "dnf5-automatic.service", "SEC"), "SU_RUN_SEC"),
        "su-run-sec-dnf.sh": wrap_guest_script(build_guest_su_run_mode_script("security", "dnf-automatic.service", "SECDNF"), "SU_RUN_SECDNF"),
        "su-set-all.sh": wrap_guest_script(build_guest_autoupdate_set_script("SU_SET_ALL", "all", "set_all_prompt_state"), "SU_SET_ALL"),
        "su-run-all.sh": wrap_guest_script(build_guest_su_run_mode_script("all", "dnf-automatic.service", "ALL"), "SU_RUN_ALL"),
        "su-run-all-dnf5.sh": wrap_guest_script(build_guest_su_run_mode_script("all", "dnf5-automatic.service", "ALLDNF5"), "SU_RUN_ALLDNF5"),
        "su-collect.sh": wrap_guest_script(build_guest_su_collect_script(), "SU_COLLECT"),
        "ar-prep.sh": wrap_guest_script(build_guest_ar_prep_script(), "AR_PREP"),
        "ar-set-all.sh": wrap_guest_script(build_guest_autoupdate_set_script("AR_SET_ALL", "all", "ar_set_all_prompt_state"), "AR_SET_ALL"),
        "ar-run-ok.sh": wrap_guest_script(build_guest_ar_run_ok_script(), "AR_RUN_OK"),
        "ar-run-unreach.sh": wrap_guest_script(build_guest_ar_run_unreach_script(), "AR_RUN_UNREACH"),
        "ar-collect.sh": wrap_guest_script(build_guest_ar_collect_script(), "AR_COLLECT"),
        "pkexec-pty-driver.py": build_guest_pkexec_pty_driver(),
        "sc-ui-pty-driver.py": build_guest_sc_ui_pty_driver(),
        "rebaseline-driver.py": build_guest_rebaseline_driver(),
    }
    with tempfile.TemporaryDirectory(prefix="vmproof-") as tmp:
        for name, body in scripts.items():
            source = os.path.join(tmp, name)
            # The guest runs some of these as the unprivileged qa user (bash
            # /mnt/aosproof/<script> under pkexec drivers). main() sets umask
            # 077, and debugfs "write" copies the host mode, so set 0644
            # explicitly (run-045c: "Permission denied"). Scripts carry no
            # secrets; password files are written separately at 0600 qa-owned.
            fd = os.open(source, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
            try:
                os.fchmod(fd, PROOF_SCRIPT_MODE)
                data = body.encode("ascii")
                view = memoryview(data)
                while view:
                    n = os.write(fd, view)
                    view = view[n:]
            finally:
                os.close(fd)
            # The debugfs command language does not safely quote arbitrary paths.
            if not re.fullmatch(r"[A-Za-z0-9_./-]+", source):
                raise ValueError("unsafe temporary path for debugfs")
            proc = run_cmd([DEBUGFS, "-w", "-R", "write %s /%s" % (source, name), path],
                           capture_output=True, text=True, check=True, timeout=DEBUGFS_WRITE_TIMEOUT)
            if not re.fullmatch(r"Allocated inode: [0-9]+\n", proc.stdout) or not re.fullmatch(r"(?:debugfs [^\n]*\n)?", proc.stderr):
                raise RuntimeError("debugfs failed to write proof script")


def write_proof_secret_files(path: str, pw: str, names: tuple[str, ...] = UPDATEALL_PW_FILES) -> None:
    """Write 0600 qa-owned password files onto the unmounted proof image right before update_all (MSC41-C, FIO45-C)."""
    if not pw or "\n" in pw or "\r" in pw or "\x00" in pw:
        raise ValueError("invalid test password")
    pw_bytes = (pw + "\n").encode("utf-8")
    if len(pw_bytes) > MAX_PW_BYTES + 1:
        raise ValueError("test password exceeds size limit")
    for name in names:
        if not PROOF_NAME_RE.fullmatch(name):
            raise ValueError("invalid proof secret filename")
    with tempfile.TemporaryDirectory(prefix="vmproof-pw-") as tmp:
        source = os.path.join(tmp, "pw")
        if not re.fullmatch(r"[A-Za-z0-9_./-]+", source):
            raise ValueError("unsafe temporary path for debugfs")
        fd = os.open(source, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            os.fchmod(fd, 0o600)
            view = memoryview(pw_bytes)
            written = 0
            while written < len(view):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError("short write on temporary password file")
                written += n
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            for name in names:
                proc = run_cmd([DEBUGFS, "-w", "-R", "write %s /%s" % (source, name), path],
                               capture_output=True, text=True, check=True, timeout=DEBUGFS_WRITE_TIMEOUT)
                if (not re.fullmatch(r"Allocated inode: [0-9]+\n", proc.stdout)
                        or not re.fullmatch(r"(?:debugfs [^\n]*\n)?", proc.stderr)):
                    raise RuntimeError("debugfs failed to write proof secret file %s" % name)
                for field, value in (("mode", "0100600"), ("uid", str(QA_UID)), ("gid", str(QA_GID))):
                    sif = run_cmd(
                        [DEBUGFS, "-w", "-R", "set_inode_field /%s %s %s" % (name, field, value), path],
                        capture_output=True, text=True, check=True, timeout=DEBUGFS_WRITE_TIMEOUT,
                    )
                    if not re.fullmatch(r"(?:debugfs [^\n]*\n)?", sif.stderr):
                        raise RuntimeError("debugfs failed to set %s on %s" % (field, name))
        finally:
            try:
                zfd = os.open(source, os.O_WRONLY | os.O_NOFOLLOW)
                try:
                    os.write(zfd, b"\x00" * len(pw_bytes))
                    os.fsync(zfd)
                finally:
                    os.close(zfd)
            except OSError:
                pass


def remove_proof_secret_files(path: str, names: tuple[str, ...] = UPDATEALL_PW_FILES) -> list[str]:
    """Delete any remaining proof password files after VM stop; return list of failure descriptions."""
    failures: list[str] = []
    if not os.path.isfile(path):
        return failures
    for name in names:
        if not PROOF_NAME_RE.fullmatch(name):
            failures.append("proof:%s (ValueError)" % name)
            continue
        try:
            st = run_cmd([DEBUGFS, "-R", "stat /%s" % name, path],
                         capture_output=True, text=True, check=True, timeout=DEBUGFS_READ_TIMEOUT)
            if "File not found by ext2_lookup" in st.stderr:
                continue
            rm_proc = run_cmd([DEBUGFS, "-w", "-R", "rm /%s" % name, path],
                              capture_output=True, text=True, check=True, timeout=DEBUGFS_WRITE_TIMEOUT)
            if not re.fullmatch(r"(?:debugfs [^\n]*\n)?", rm_proc.stderr):
                raise RuntimeError("debugfs rm failed for %s" % name)
            verify = run_cmd([DEBUGFS, "-R", "stat /%s" % name, path],
                             capture_output=True, text=True, check=True, timeout=DEBUGFS_READ_TIMEOUT)
            if "File not found by ext2_lookup" not in verify.stderr:
                raise RuntimeError("proof secret file still present after rm: %s" % name)
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
            failures.append("proof:%s (%s)" % (name, type(exc).__name__))
            log("FAIL: failed to remove proof secret %s: %s" % (name, type(exc).__name__))
    return failures


def write_proof_text_file(path: str, name: str, content: str) -> None:
    """Write a bounded non-secret text file onto the unmounted proof image via debugfs."""
    if not PROOF_NAME_RE.fullmatch(name):
        raise ValueError("invalid proof filename")
    data = content.encode("utf-8")
    if len(data) > MAX_JSON_BYTES:
        raise ValueError("proof text file exceeds size limit")
    with tempfile.TemporaryDirectory(prefix="vmproof-txt-") as tmp:
        source = os.path.join(tmp, name)
        if not re.fullmatch(r"[A-Za-z0-9_./-]+", source):
            raise ValueError("unsafe temporary path for debugfs")
        with open(source, "wb") as fh:
            fh.write(data)
        proc = run_cmd([DEBUGFS, "-w", "-R", "write %s /%s" % (source, name), path],
                       capture_output=True, text=True, check=True, timeout=DEBUGFS_WRITE_TIMEOUT)
        if (not re.fullmatch(r"Allocated inode: [0-9]+\n", proc.stdout)
                or not re.fullmatch(r"(?:debugfs [^\n]*\n)?", proc.stderr)):
            raise RuntimeError("debugfs failed to write proof file %s" % name)


class ProofImageInconsistent(RuntimeError):
    """debugfs could not read the proof image because it is transiently inconsistent.

    A live guest mount often makes the on-disk block-bitmap checksum disagree with
    the bitmap. That is not evidence that a marker is present or oversized.
    """


# debugfs prints one version banner on stderr for a clean read-only command.
_DEBUGFS_BANNER_RE = re.compile(r"(?:debugfs [^\n]{0,120}\n)?\Z")
# Fixed e2fsprogs strings. Alternation is linear and does not scan file contents.
_INCONSISTENT_RE = re.compile(
    r"checksum does not match|Filesystem not open|while reading allocation bitmaps|"
    r"Corrupt group descriptor|bad block for (?:block|inode) bitmap"
)
_STAT_TYPE_RE = re.compile(r"\bType: ([A-Za-z][A-Za-z ]{0,24}?)\s{2}")
_STAT_SIZE_RE = re.compile(
    r"^User:\s+[0-9]+\s+Group:\s+[0-9]+\s+(?:Project:\s+[0-9]+\s+)?Size:\s+([0-9]{1,16})\s*$",
    re.MULTILINE,
)
_NOT_FOUND = "File not found by ext2_lookup"


def _debugfs_read_argv(request: str, image: str, *, catastrophic: bool) -> list[str]:
    """Build a read-only debugfs argv. -c forces read-only catastrophic mode; -w is never passed."""
    if not request or request.startswith("-") or "\n" in request or "\x00" in request:
        raise ValueError("invalid debugfs request")
    argv = [DEBUGFS]
    if catastrophic:
        argv.append("-c")
    argv.extend(["-R", request, image])
    if "-w" in argv:
        raise RuntimeError("proof image reads must be read-only")
    return argv


def _run_debugfs(request: str, image: str, *, catastrophic: bool) -> subprocess.CompletedProcess:
    try:
        return run_cmd(
            _debugfs_read_argv(request, image, catastrophic=catastrophic),
            capture_output=True,
            text=True,
            check=False,
            timeout=DEBUGFS_READ_TIMEOUT,
        )
    except subprocess.TimeoutExpired as exc:
        raise ProofImageInconsistent("debugfs timed out reading the proof image") from exc


def _reject_huge_meta(proc: subprocess.CompletedProcess, name: str) -> None:
    if len(proc.stdout) > _MAX_DEBUGFS_META or len(proc.stderr) > _MAX_DEBUGFS_META:
        raise ProofImageInconsistent(
            "debugfs metadata for %s exceeded %d bytes" % (name, _MAX_DEBUGFS_META)
        )


def read_proof(path: str, name: str, catastrophic: bool = False) -> str | None:
    """Read one size-checked regular file from the proof image.

    Returns None when debugfs reports the file absent. Raises
    ProofImageInconsistent when the image is transiently unreadable, including
    a block-bitmap checksum mismatch that prevents stat from describing the
    inode. Raises ValueError when the inode is present and not a regular file,
    or when its size is above MAX_EVIDENCE_BYTES (the bytes are not read).
    catastrophic=True passes debugfs -c and is only for one post-poweroff fallback.
    """
    if not PROOF_NAME_RE.fullmatch(name):
        raise ValueError("invalid proof disk filename")
    if not isinstance(catastrophic, bool):
        raise ValueError("invalid debugfs mode")
    stat = _run_debugfs("stat /%s" % name, path, catastrophic=catastrophic)
    _reject_huge_meta(stat, name)
    # debugfs writes lookup and bitmap/checksum errors to stderr, never stdout.
    # Scanning stdout would misclassify a fast symlink whose target contains those strings.
    if _INCONSISTENT_RE.search(stat.stderr):
        raise ProofImageInconsistent(
            "debugfs reported an inconsistent proof image while stating %s" % name
        )
    if stat.returncode == 0 and re.fullmatch(
        r"(?:debugfs [^\n]{0,120}\n)?/%s: %s[ \t]*\n"
        % (re.escape(name), re.escape(_NOT_FOUND)),
        stat.stderr,
    ):
        return None
    if stat.returncode != 0:
        raise RuntimeError("debugfs failed to stat proof file %s (rc=%d)" % (name, stat.returncode))
    if not _DEBUGFS_BANNER_RE.fullmatch(stat.stderr):
        raise ProofImageInconsistent("debugfs stat stderr for %s was not a clean banner" % name)
    type_match = _STAT_TYPE_RE.search(stat.stdout)
    size_match = _STAT_SIZE_RE.search(stat.stdout)
    if type_match is None or size_match is None:
        raise ProofImageInconsistent("debugfs stat for %s had no file size" % name)
    if type_match.group(1) != "regular":
        raise ValueError("invalid or oversized proof file %s" % name)
    size = int(size_match.group(1))
    if size > MAX_EVIDENCE_BYTES:
        raise ValueError("invalid or oversized proof file %s" % name)
    proc = _run_debugfs("cat /%s" % name, path, catastrophic=catastrophic)
    if len(proc.stderr) > _MAX_DEBUGFS_META:
        raise ProofImageInconsistent(
            "debugfs cat stderr for %s exceeded %d bytes" % (name, _MAX_DEBUGFS_META)
        )
    if _INCONSISTENT_RE.search(proc.stderr):
        raise ProofImageInconsistent(
            "debugfs reported an inconsistent proof image while reading %s" % name
        )
    if proc.returncode != 0 or not _DEBUGFS_BANNER_RE.fullmatch(proc.stderr):
        raise RuntimeError("debugfs failed to read proof file %s" % name)
    raw = proc.stdout
    # stat already refused a larger inode. This catches a cat that exceeds the cap anyway.
    if len(raw.encode("utf-8")) > MAX_EVIDENCE_BYTES:
        raise ValueError("proof file exceeded size limit")
    return raw


def poll_proof(path: str, name: str) -> str | None:
    """Polling read. Absence and a transient inconsistent image are not ready.

    A present regular file larger than MAX_EVIDENCE_BYTES still raises ValueError.
    Callers sleep between polls (wait_done uses PROOF_POLL_SECONDS). This never
    uses debugfs -c; a torn live image must not be accepted as a marker.
    """
    try:
        return read_proof(path, name)
    except ProofImageInconsistent as exc:
        log("proof image transiently unreadable for %s (%s); retrying" % (name, exc))
        return None


def read_proof_final(path: str, name: str) -> str | None:
    """Read after the VM is powered off.

    Ordinary read-only debugfs runs first. Only a transient inconsistency retries
    once with debugfs -c, which forces read-only catastrophic mode, and that
    fallback is logged. Oversized and non-regular files still fail closed.
    """
    try:
        return read_proof(path, name)
    except ProofImageInconsistent:
        log("proof image inconsistent after poweroff; debugfs -c read-only fallback for %s" % name)
        return read_proof(path, name, True)


def screen(vm: VM) -> None:
    """Save numbered diagnostics without masking an existing failure."""
    vm.screen_number = getattr(vm, "screen_number", 0) + 1
    try:
        if vm.alive() and not vm.shot(os.path.join(vm.out, "screen-%s-%d.png" % (vm.tag, vm.screen_number))):
            log("screenshot failed for %s" % vm.tag)
    except (OSError, RuntimeError, ValueError) as exc:
        log("screenshot failed for %s: %s" % (vm.tag, type(exc).__name__))


def credentials_locked(vm: VM) -> bool:
    """True only for an explicit lock. A missing attribute stays unlocked."""
    return getattr(vm, "credentials_locked", False) is True


def lock_credentials(vm: VM) -> None:
    vm.credentials_locked = True


def refuse_locked_credentials(vm: VM) -> None:
    if credentials_locked(vm):
        raise RuntimeError(CREDENTIAL_LOCK_MESSAGE)


def lock_credentials_on_exception(vm: VM | None) -> None:
    """Lock when a live VM's VT2 state is unverified. Do not replace the active exception."""
    if vm is None:
        return
    try:
        alive = bool(vm.alive())
    except Exception as exc:
        log("credential lock: liveness probe failed (%s)" % type(exc).__name__)
        alive = True
    if alive:
        lock_credentials(vm)


def note_post_check_skipped(err_msg: str) -> str:
    note = POST_CHECK_SKIPPED_MESSAGE
    if not err_msg:
        return note
    if note in err_msg:
        return err_msg
    return err_msg + "; " + note


def begin_post_check(vm: VM, pw: str, command: str, err_msg: str) -> tuple[str, bool]:
    """Run a post-failure sudo script, or skip credential entry when VT2 is unverified.

    Returns (error, started). started is False when no key was sent. Callers still
    take screendumps and power the VM down.
    """
    if (not isinstance(command, str) or not command
            or "\n" in command or "\r" in command or "\x00" in command):
        raise ValueError("invalid post-check command")
    if credentials_locked(vm):
        return note_post_check_skipped(err_msg), False
    sudo_auth_vt(vm, pw)
    vm.line(command)
    return err_msg, True


def _guest_failure(vm: VM, message: str) -> str:
    """Lock before the diagnostic screenshot so a shot failure cannot skip the lock."""
    lock_credentials(vm)
    screen(vm)
    return message


def wait_done(vm: VM, proof: str, marker: str, timeout: int) -> tuple[bool, str]:
    if not isinstance(marker, str) or not MARKER_DONE_RE.fullmatch(marker):
        raise ValueError("invalid marker")
    started = marker[:-5] + ".started"
    start_deadline = time.monotonic() + 300
    deadline = time.monotonic() + timeout
    next_shot = time.monotonic() + 300
    seen = False
    while True:
        now = time.monotonic()
        if not seen:
            seen = poll_proof(proof, started) == "STARTED\n"
        done = poll_proof(proof, marker)
        if done is not None:
            if not seen or not re.fullmatch(r"rc=[0-9]{1,3}\n", done):
                return False, _guest_failure(vm, "invalid script markers")
            if done != "rc=0\n":
                return False, _guest_failure(vm, "guest script failed (" + done.strip() + ")")
            return True, ""
        if not vm.alive():
            return False, _guest_failure(vm, "VM exited unexpectedly before writing %s" % marker)
        if not seen and now >= start_deadline:
            return False, _guest_failure(vm, "guest script never started")
        if now >= deadline:
            return False, _guest_failure(vm, "timed out after %ds waiting for %s" % (timeout, marker))
        if now >= next_shot:
            screen(vm)
            next_shot = now + 300
        time.sleep(PROOF_POLL_SECONDS)


def run_guest(vm: VM, proof: str, script: str, marker: str, timeout: int) -> tuple[bool, str]:
    if not re.fullmatch(r"[a-z0-9-]+\.sh", script):
        raise ValueError("invalid guest script name")
    if not isinstance(marker, str) or not MARKER_DONE_RE.fullmatch(marker):
        raise ValueError("invalid marker")
    try:
        vm.line("sudo mkdir -p /mnt/aosproof")
        vm.line("sudo mount -o sync -L AOSPROOF /mnt/aosproof 2>/dev/null || sudo mount -o sync /dev/disk/by-label/AOSPROOF /mnt/aosproof")
        vm.line("sudo bash /mnt/aosproof/%s" % script)
        screen(vm)
        return wait_done(vm, proof, marker, timeout)
    except Exception:
        lock_credentials_on_exception(vm)
        raise


def run_guest_pkexec(vm: VM, proof: str, script: str, marker: str,
                     timeout: int, *, prompt_png: str | None = None,
                     prompt_wait_timeout: int = UPDATEALL_HOST_PROMPT_WAIT) -> tuple[bool, str, bool, bool]:
    """Run a non-root guest script using the PTY pkexec driver on VT2; screenshot at .waiting and ack without typing pw."""
    if not re.fullmatch(r"[a-z0-9-]+\.sh", script):
        raise ValueError("invalid guest script name")
    if not isinstance(marker, str) or not MARKER_DONE_RE.fullmatch(marker):
        raise ValueError("invalid marker")
    base = marker[:-5]
    started = base + ".started"
    waiting = base + ".waiting"
    noprompt = base + ".noprompt"
    try:
        return _run_guest_pkexec_body(
            vm, proof, script, marker, timeout, base, started, waiting, noprompt,
            prompt_png, prompt_wait_timeout,
        )
    except Exception:
        lock_credentials_on_exception(vm)
        raise


def _run_guest_pkexec_body(
    vm: VM, proof: str, script: str, marker: str, timeout: int,
    base: str, started: str, waiting: str, noprompt: str,
    prompt_png: str | None, prompt_wait_timeout: int,
) -> tuple[bool, str, bool, bool]:
    vm.line("clear")
    time.sleep(1)
    vm.line("bash /mnt/aosproof/%s" % script)
    start_deadline = time.monotonic() + 60
    while time.monotonic() < start_deadline:
        if poll_proof(proof, started) == "STARTED\n":
            break
        if not vm.alive():
            return False, _guest_failure(vm, "VM exited unexpectedly before starting %s" % script), False, False
        time.sleep(1)
    else:
        return False, _guest_failure(vm, "guest script never started"), False, False

    # Wait for the guest PTY driver to verify the exact polkit action line and
    # trailing Password: prompt before capturing the prompt screendump.
    prompt_seen = False
    prompt_deadline = time.monotonic() + prompt_wait_timeout
    while time.monotonic() < prompt_deadline:
        if poll_proof(proof, waiting) == "WAITING\n":
            prompt_seen = True
            break
        if poll_proof(proof, noprompt) == "NO_PROMPT\n" or poll_proof(proof, marker) is not None:
            break
        if not vm.alive():
            return False, _guest_failure(vm, "VM exited unexpectedly while waiting for polkit prompt (%s)" % script), False, False
        time.sleep(0.5)

    prompt_shot_ok = False
    if prompt_seen and poll_proof(proof, marker) is None and poll_proof(proof, waiting) == "WAITING\n" and vm.alive():
        if prompt_png is not None:
            prompt_shot_ok = vm.shot(prompt_png)
        else:
            screen(vm)
        # Re-verify the PTY driver is still waiting at the verified prompt
        # after the screendump, then send a non-secret Enter ack (never pw).
        if poll_proof(proof, marker) is None and poll_proof(proof, waiting) == "WAITING\n" and vm.alive():
            vm.keys(["ret"])
        else:
            prompt_seen = False
            prompt_shot_ok = False
            log("polkit prompt closed during screendump for %s; driver not released" % base)
    else:
        prompt_seen = False
        log("no verified polkit prompt detected for %s" % base)

    got, err_msg = wait_done(vm, proof, marker, timeout)
    return got, err_msg, prompt_shot_ok, prompt_seen


def run_guest_sc_ui(
    vm: VM,
    proof: str,
    script: str,
    marker: str,
    timeout: int,
    stage_pngs: dict[str, str],
) -> tuple[bool, str, dict[str, bool]]:
    """Run the non-root Software Center PTY UI driver on VT2, capturing staged screendumps."""
    if not re.fullmatch(r"[a-z0-9-]+\.sh", script):
        raise ValueError("invalid guest script name")
    if not isinstance(marker, str) or not MARKER_DONE_RE.fullmatch(marker):
        raise ValueError("invalid marker")
    base = marker[:-5]
    started = base + ".started"
    stage_file = base + ".stage"
    shots: dict[str, bool] = {stage: False for stage in stage_pngs}
    acked_stages: set[str] = set()
    try:
        return _run_guest_sc_ui_body(
            vm, proof, script, marker, timeout, stage_pngs, started, stage_file, shots, acked_stages,
        )
    except Exception:
        lock_credentials_on_exception(vm)
        raise


def _run_guest_sc_ui_body(
    vm: VM,
    proof: str,
    script: str,
    marker: str,
    timeout: int,
    stage_pngs: dict[str, str],
    started: str,
    stage_file: str,
    shots: dict[str, bool],
    acked_stages: set[str],
) -> tuple[bool, str, dict[str, bool]]:
    vm.line("clear")
    time.sleep(1)
    vm.line("bash /mnt/aosproof/%s" % script)

    start_deadline = time.monotonic() + 120
    while time.monotonic() < start_deadline:
        if poll_proof(proof, started) == "STARTED\n":
            break
        if not vm.alive():
            return False, _guest_failure(vm, "VM exited unexpectedly before starting %s" % script), shots
        time.sleep(1)
    else:
        return False, _guest_failure(vm, "guest script never started"), shots

    deadline = time.monotonic() + timeout
    next_diag = time.monotonic() + 300
    while True:
        now = time.monotonic()
        done = poll_proof(proof, marker)
        if done is not None:
            if not re.fullmatch(r"rc=[0-9]{1,3}\n", done):
                return False, _guest_failure(vm, "invalid script markers"), shots
            if done != "rc=0\n":
                return False, _guest_failure(vm, "guest script failed (" + done.strip() + ")"), shots
            return True, "", shots

        if not vm.alive():
            return False, _guest_failure(vm, "VM exited unexpectedly before writing %s" % marker), shots

        stage_raw = poll_proof(proof, stage_file)
        if stage_raw is not None:
            m = re.fullmatch(r"STAGE:([a-z0-9_]{1,32})\n", stage_raw)
            if m is not None:
                stage_name = m.group(1)
                if stage_name not in acked_stages:
                    png_path = stage_pngs.get(stage_name)
                    shot_ok = vm.shot(png_path) if png_path else False
                    if stage_name in shots:
                        shots[stage_name] = shot_ok
                    # Re-verify stage still waiting before sending non-secret Enter ack.
                    if (poll_proof(proof, marker) is None
                            and poll_proof(proof, stage_file) == stage_raw
                            and vm.alive()):
                        vm.keys(["ret"])
                        acked_stages.add(stage_name)
                        # Wait briefly for driver to consume ack and clear stage marker.
                        clear_deadline = time.monotonic() + 15
                        while time.monotonic() < clear_deadline:
                            cur = poll_proof(proof, stage_file)
                            if cur != stage_raw or poll_proof(proof, marker) is not None or not vm.alive():
                                break
                            time.sleep(0.5)
                    else:
                        if stage_name in shots:
                            shots[stage_name] = False
                        log("Software Center stage %s closed during screendump" % stage_name)

        if now >= deadline:
            return False, _guest_failure(vm, "timed out after %ds waiting for %s" % (timeout, marker)), shots
        if now >= next_diag:
            screen(vm)
            next_diag = now + 300
        time.sleep(0.5)


# QEMU's P6 screendump is bounded before allocation and parsing (IDS).
VT2_PPM_MAX_BYTES = 32 * 1024 * 1024
# AvalonOS VT palette (measured from run-045e VT2 screendumps): background
# (10,22,40), text (143,191,143). A console counts only when the background
# dominates AND getty/shell text is drawn, so a blank VT, a lock screen or a
# dark wallpaper never receives credentials.
VT2_BG_RGB = (10, 22, 40)
VT2_FG_RGB = (143, 191, 143)
VT2_BG_TOLERANCE = 8
VT2_FG_TOLERANCE = 40
VT2_BG_PERCENT = 85
VT2_FG_PERMILLE = 2
VT2_SWITCH_ATTEMPTS = 6
VT2_RETRY_WAIT = 5

# First-boot TUI palette and thresholds (measured from 1280x800 screendumps):
#   - time-zone page: background ~97.4%, forest green ~0.88%, magenta absent.
#   - user-creation page: background ~91.1%, forest green ~7.9%, magenta absent.
#   - greeter (after first boot): background ~98.2%, forest green ~0.60%,
#     magenta ~0.32% (magenta rejects the greeter on both first-boot predicates).
#   - initrd/boot console: black/grey/white (fails background share).
#   - VT2 getty/shell: background + text, no forest green (fails forest share).
# Thresholds are stored in basis points (100 bps = 1%, 1 bp = 0.01%) so all
# comparisons stay in exact integer arithmetic.
FIRSTBOOT_BG_RGB = VT2_BG_RGB
FIRSTBOOT_FOREST_RGB = (34, 139, 34)
FIRSTBOOT_MAGENTA_RGB = (194, 24, 91)
FIRSTBOOT_COLOR_TOLERANCE = 8
FIRSTBOOT_BPS_SCALE = 10_000
FIRSTBOOT_TZ_BG_MIN_BPS = 8500
FIRSTBOOT_TZ_FOREST_MIN_BPS = 30
FIRSTBOOT_TZ_FOREST_MAX_BPS = 300
FIRSTBOOT_USER_BG_MIN_BPS = 8000
FIRSTBOOT_USER_FOREST_MIN_BPS = 300
FIRSTBOOT_MAGENTA_MAX_BPS = 5
FIRSTBOOT_TZ_WAIT_ATTEMPTS = 60
FIRSTBOOT_USER_WAIT_ATTEMPTS = 24
FIRSTBOOT_POLL_WAIT = 5
FIRSTBOOT_NOT_REACHED_MESSAGE = "first-boot TUI not reached"


def parse_p6_ppm(data: bytes) -> tuple[memoryview, int] | None:
    """Validate a bounded, complete 8-bit P6 PPM image and return (raster, pixels)."""
    if not isinstance(data, bytes) or len(data) > VT2_PPM_MAX_BYTES:
        return None
    # QEMU emits a P6 header; bound the header and dimensions before using them.
    header = re.match(rb"P6[ \t\r\n]+([0-9]{1,5})[ \t\r\n]+([0-9]{1,5})[ \t\r\n]+255[ \t\r\n]", data[:256])
    if header is None:
        return None
    width, height = int(header.group(1)), int(header.group(2))
    pixels = width * height
    if not pixels or pixels > VT2_PPM_MAX_BYTES // 3 or len(data) - header.end() != pixels * 3:
        return None
    return memoryview(data)[header.end():], pixels


def is_text_console_ppm(data: bytes) -> bool:
    """Classify a bounded, complete 8-bit P6 image as the AvalonOS VT with text drawn."""
    parsed = parse_p6_ppm(data)
    if parsed is None:
        return False
    raster, pixels = parsed
    br, bg, bb = VT2_BG_RGB
    fr, fg, fb = VT2_FG_RGB
    bt, ft = VT2_BG_TOLERANCE, VT2_FG_TOLERANCE
    back = text = 0
    for i in range(0, len(raster), 3):
        r, g, b = raster[i], raster[i + 1], raster[i + 2]
        if abs(r - br) <= bt and abs(g - bg) <= bt and abs(b - bb) <= bt:
            back += 1
        elif abs(r - fr) <= ft and abs(g - fg) <= ft and abs(b - fb) <= ft:
            text += 1
    return back * 100 >= pixels * VT2_BG_PERCENT and text * 1000 >= pixels * VT2_FG_PERMILLE


def _count_firstboot_ppm(data: bytes) -> tuple[int, int, int, int] | None:
    """Count (pixels, background, forest_green, magenta) in a bounded P6 image."""
    parsed = parse_p6_ppm(data)
    if parsed is None:
        return None
    raster, pixels = parsed
    br, bg, bb = FIRSTBOOT_BG_RGB
    fr, fg, fb = FIRSTBOOT_FOREST_RGB
    mr, mg, mb = FIRSTBOOT_MAGENTA_RGB
    tol = FIRSTBOOT_COLOR_TOLERANCE
    back = forest = magenta = 0
    for i in range(0, len(raster), 3):
        r, g, b = raster[i], raster[i + 1], raster[i + 2]
        if abs(r - br) <= tol and abs(g - bg) <= tol and abs(b - bb) <= tol:
            back += 1
        elif abs(r - fr) <= tol and abs(g - fg) <= tol and abs(b - fb) <= tol:
            forest += 1
        elif abs(r - mr) <= tol and abs(g - mg) <= tol and abs(b - mb) <= tol:
            magenta += 1
    return pixels, back, forest, magenta


def is_firstboot_tz_ppm(data: bytes) -> bool:
    """Classify a bounded P6 image as the first-boot time-zone selection page."""
    counts = _count_firstboot_ppm(data)
    if counts is None:
        return False
    pixels, back, forest, magenta = counts
    return (
        back * FIRSTBOOT_BPS_SCALE >= pixels * FIRSTBOOT_TZ_BG_MIN_BPS
        and forest * FIRSTBOOT_BPS_SCALE >= pixels * FIRSTBOOT_TZ_FOREST_MIN_BPS
        and forest * FIRSTBOOT_BPS_SCALE < pixels * FIRSTBOOT_TZ_FOREST_MAX_BPS
        and magenta * FIRSTBOOT_BPS_SCALE < pixels * FIRSTBOOT_MAGENTA_MAX_BPS
    )


def is_firstboot_user_page_ppm(data: bytes) -> bool:
    """Classify a bounded P6 image as the first-boot user-creation page."""
    counts = _count_firstboot_ppm(data)
    if counts is None:
        return False
    pixels, back, forest, magenta = counts
    return (
        back * FIRSTBOOT_BPS_SCALE >= pixels * FIRSTBOOT_USER_BG_MIN_BPS
        and forest * FIRSTBOOT_BPS_SCALE >= pixels * FIRSTBOOT_USER_FOREST_MIN_BPS
        and magenta * FIRSTBOOT_BPS_SCALE < pixels * FIRSTBOOT_MAGENTA_MAX_BPS
    )


def _screendump_matches(
    vm: VM,
    classifier: Callable[[bytes], bool],
    *,
    prefix: str,
    label: str,
) -> bool:
    """Capture a private temporary screendump, classify it, and always remove it (FIO/ERR)."""
    # A private directory prevents another user from replacing the path that
    # QEMU must open, while mkstemp creates the file exclusively (no symlinks).
    with tempfile.TemporaryDirectory(prefix=prefix, dir=vm.out) as temp_dir:
        fd, path = tempfile.mkstemp(suffix=".ppm", dir=temp_dir)
        try:
            original = os.fstat(fd)
            response = vm.ex("screendump", {"filename": path, "format": "ppm"})
            if not isinstance(response, dict) or "error" in response:
                raise RuntimeError("%s screendump failed" % label)
            current = os.lstat(path)
            if not stat.S_ISREG(current.st_mode) or (current.st_dev, current.st_ino) != (original.st_dev, original.st_ino):
                raise RuntimeError("%s screendump file changed" % label)
            if current.st_size > VT2_PPM_MAX_BYTES:
                return False
            with os.fdopen(os.dup(fd), "rb") as image:
                return bool(classifier(image.read(VT2_PPM_MAX_BYTES + 1)))
        finally:
            try:
                os.close(fd)
            finally:
                try:
                    os.unlink(path)
                except FileNotFoundError:
                    pass


def vt2_console_visible(vm: VM) -> bool:
    """Capture before credential entry, and always remove the private temporary file."""
    return _screendump_matches(vm, is_text_console_ppm, prefix=".vt2-switch-", label="VT2")


def firstboot_tz_visible(vm: VM) -> bool:
    """Return True iff tty1 currently displays the first-boot time-zone page."""
    return _screendump_matches(vm, is_firstboot_tz_ppm, prefix=".firstboot-", label="first-boot")


def firstboot_user_page_visible(vm: VM) -> bool:
    """Return True iff tty1 currently displays the first-boot user-creation page."""
    return _screendump_matches(vm, is_firstboot_user_page_ppm, prefix=".firstboot-", label="first-boot")


def firstboot_tui(vm: VM, user: str, pw: str, tz: bool = True) -> None:
    """Drive the real first-boot UI on tty1 (root stays locked; GRUB pw set)."""
    refuse_locked_credentials(vm)
    vm.combo("ctrl", "alt", "f1")
    if tz:
        for attempt in range(FIRSTBOOT_TZ_WAIT_ATTEMPTS):
            if attempt:
                log("firstboot wait %d for %s" % (attempt, vm.tag))
                vm.combo("ctrl", "alt", "f1")
            time.sleep(FIRSTBOOT_POLL_WAIT)
            if firstboot_tz_visible(vm):
                break
        else:
            raise RuntimeError(FIRSTBOOT_NOT_REACHED_MESSAGE)
        vm.keys(["ret"])
    for attempt in range(FIRSTBOOT_USER_WAIT_ATTEMPTS):
        if attempt:
            log("firstboot wait %d for %s" % (attempt, vm.tag))
            vm.combo("ctrl", "alt", "f1")
        time.sleep(FIRSTBOOT_POLL_WAIT)
        if firstboot_user_page_visible(vm):
            break
    else:
        raise RuntimeError(FIRSTBOOT_NOT_REACHED_MESSAGE)
    vm.type_text(user)
    vm.keys(["tab"])
    vm.type_text(pw, secret=True)
    vm.keys(["tab"])
    vm.type_text(pw, secret=True)
    vm.keys(["tab"])
    vm.keys(["tab"])
    vm.keys(["tab"])  # root password and confirm stay empty (root locked)
    vm.type_text(pw, secret=True)
    vm.keys(["tab"])
    vm.type_text(pw, secret=True)
    time.sleep(1)  # GRUB password and confirm (required)
    vm.keys(["ret"])
    time.sleep(40)


def sudo_auth_vt(vm: VM, pw: str) -> None:
    """Deterministically authenticate sudo on VT2 with tty echo disabled (MSC41-C).

    Running 'sudo -k && sudo -v' clears any cached timestamp so sudo always
    prompts on /dev/tty with echo off and never lets the password leak to bash
    or to the VT framebuffer.
    """
    refuse_locked_credentials(vm)
    vm.line("sudo -k && sudo -v")
    time.sleep(2)
    vm.line_secret(pw)
    time.sleep(3)


def vt2_login(vm: VM, user: str, pw: str, *, auth_sudo: bool = True) -> None:
    """Verify the VT2 switch before entering credentials, then log in once."""
    refuse_locked_credentials(vm)
    for attempt in range(VT2_SWITCH_ATTEMPTS):
        if attempt:
            log("vt2 switch retry %d for %s" % (attempt, vm.tag))
        vm.combo("ctrl", "alt", "f2")
        time.sleep(4 if attempt == 0 else VT2_RETRY_WAIT)
        if vt2_console_visible(vm):
            break
    else:
        raise RuntimeError("VT2 console not reached")
    vm.keys(["ret"])
    time.sleep(3)
    vm.line(user)
    time.sleep(3)
    vm.line_secret(pw)
    time.sleep(6)
    if auth_sudo:
        sudo_auth_vt(vm, pw)


# ---------------------------------------------------------------------------
# Strict guest output parsers (STR02-C)
# ---------------------------------------------------------------------------

def parse_sections(text: str) -> dict[str, str]:
    """Parse structured guest output into a section dict; fail closed on malformed input."""
    if not isinstance(text, str) or len(text) > MAX_EVIDENCE_BYTES or "\x00" in text:
        return {}
    sections: dict[str, list[str]] = {}
    current: str | None = None
    # Split only on LF, dropping a CR that belongs to CRLF. Do not use
    # str.splitlines(): U+2028/U+2029 and other Unicode separators would be
    # deleted before transcript classification and could hide a forged banner.
    for raw_line in text.split("\n"):
        raw_line = raw_line.rstrip("\r")
        m = SECTION_RE.match(raw_line)
        if m:
            name = m.group(1)
            if name in sections:
                return {}
            current = name
            sections[current] = []
        elif current is not None:
            sections[current].append(raw_line)
    return {k: "\n".join(v).strip() for k, v in sections.items()}


def parse_uuid(text: str) -> str | None:
    for ln in text.splitlines():
        s = ln.strip().lower()
        if s:
            return s if UUID_RE.fullmatch(s) else None
    return None


def parse_rc(text: str, key: str) -> int | None:
    pat = re.compile(r"^%s=(-?[0-9]{1,5})$" % re.escape(key))
    found = None
    for ln in text.splitlines():
        m = pat.match(ln.strip())
        if m:
            found = int(m.group(1))
    return found


def parse_kv_value(text: str, key: str) -> str | None:
    pat = re.compile(r"^%s=([A-Za-z0-9._-]+)$" % re.escape(key))
    found = None
    for ln in text.splitlines():
        m = pat.match(ln.strip())
        if m:
            found = m.group(1)
    return found


def parse_evr_kv(text: str, key: str) -> str | None:
    pat = re.compile(r"^%s=([A-Za-z0-9._+~^:-]{1,128})$" % re.escape(key))
    found = None
    for ln in text.splitlines():
        m = pat.match(ln.strip())
        if m:
            found = m.group(1)
    return found


TRANSCRIPT_TAG_RE = re.compile(r"^--- (UA_PLAN|UA_REPLAN|UA_APPLY) ---$")

# These helpers are the only prompt-match implementation. build_guest_pkexec_pty_driver()
# embeds this source into the guest driver so check_prompt and the evidence
# evaluators cannot drift. Normalization is for matching only; saved transcripts
# stay raw bytes.
#
# Allowlist (fail closed): an OSC body and CSI parameter/intermediate/final bytes
# may contain only printable ASCII (\x20-\x7e). A wrapper that contains any other
# character is not stripped, and that taints the line. After stripping, banner,
# auth-end, and prompt classification accept a core only when it is entirely
# printable ASCII.


def _allowlisted_ansi_re() -> re.Pattern[str]:
    """CSI/OSC whose payload bytes are printable ASCII only.

    CSI is ECMA-48: parameters 0x30-0x3f, intermediates 0x20-0x2f, final
    0x40-0x7e. The OSC body is 0x20-0x7e and ends at BEL or ST (ESC backslash).
    The classes do not overlap and exclude CAN, SUB, C1 ST, BS, and DEL, so
    matching stays linear. A C0/C1 or non-ASCII payload cannot be stripped.
    """
    return re.compile(
        "\x1b"
        + r"(?:\[[\x30-\x3f]*[\x20-\x2f]*[\x40-\x7e]|\][\x20-\x7e]*(?:\x07|\x1b\\))"
    )


def _core_is_printable_ascii(text: str) -> bool:
    """True when every character is printable ASCII (0x20-0x7e), or text is empty."""
    return all("\x20" <= ch <= "\x7e" for ch in text)


def _ansi_wrapper_is_allowlisted(seq: str) -> bool:
    """True when a matched wrapper's CSI bytes or OSC body are printable ASCII.

    ESC and the OSC terminators (BEL, ST) are syntax. Any other byte outside
    0x20-0x7e means the wrapper must not be stripped.
    """
    if len(seq) < 3 or seq[0] != "\x1b":
        return False
    kind = seq[1]
    if kind == "[":
        payload = seq[2:]
    elif kind == "]":
        if seq.endswith("\x07"):
            payload = seq[2:-1]
        elif seq.endswith("\x1b\\"):
            payload = seq[2:-2]
        else:
            return False
    else:
        return False
    return _core_is_printable_ascii(payload)


def _match_allowlisted_ansi(raw: str, pos: int, ansi: re.Pattern[str]) -> int | None:
    """Return the end offset of an allowlisted CSI/OSC at pos, or None."""
    matched = ansi.match(raw, pos)
    if matched is None or not _ansi_wrapper_is_allowlisted(matched.group()):
        return None
    return matched.end()


def normalize_transcript_line(
    line: str,
    _ansi: re.Pattern[str] = _allowlisted_ansi_re(),
) -> str:
    """Strip trailing CRs and allowlisted ANSI CSI/OSC sequences.

    A wrapper whose OSC body or CSI bytes are not printable ASCII is left in
    place. Returns "" for a non-string or a line above 65536 characters so a
    huge line cannot match a banner. Linear in len(line).
    """
    if not isinstance(line, str) or len(line) > 65536:
        return ""
    # A PTY with ONLCR can deliver CR CR LF. Drop every trailing CR.
    line = line.rstrip("\r")

    def _drop(match: re.Match[str]) -> str:
        seq = match.group()
        if _ansi_wrapper_is_allowlisted(seq):
            return ""
        return seq

    return _ansi.sub(_drop, line)


def _strip_edge_ansi(
    raw: str,
    _ansi: re.Pattern[str] = _allowlisted_ansi_re(),
) -> str | None:
    """Strip only outer leading/trailing allowlisted CSI or OSC sequences.

    Returns None if any ESC remains inside the core, a wrapper fails the
    printable-ASCII allowlist, or trailing text follows a trailing escape.
    Linear in len(raw) with no backtracking.
    """
    pos = 0
    n = len(raw)
    while pos < n:
        end = _match_allowlisted_ansi(raw, pos, _ansi)
        if end is None:
            break
        pos = end
    rest = raw[pos:]
    esc_idx = rest.find("\x1b")
    if esc_idx == -1:
        return rest
    tpos = esc_idx
    rn = len(rest)
    while tpos < rn:
        end = _match_allowlisted_ansi(rest, tpos, _ansi)
        if end is None:
            return None
        tpos = end
    return rest[:esc_idx]


def transcript_line_is_tainted(
    raw_line: str,
    _ansi: re.Pattern[str] = _allowlisted_ansi_re(),
) -> bool:
    """Reject a line that is not printable ASCII outside allowlisted edge wrappers.

    OSC bodies and CSI bytes may contain only printable ASCII. Any other byte
    in a wrapper taints the line. After stripping, the core is accepted only
    when every character is printable ASCII, so Cc, Cf, Zl, Zp, Mn,
    default-ignorable, and every other non-ASCII character taint it. A coloured
    Password: line that polkit_line_is_password_prompt accepts (a space or one
    [REDACTED] after the final reset) is not tainted.
    """
    if not isinstance(raw_line, str) or len(raw_line) > 65536:
        return True
    raw = raw_line.rstrip("\r")
    core = _strip_edge_ansi(raw, _ansi)
    if core is None:
        if not polkit_line_is_password_prompt(raw, allow_redacted=True):
            return True
        visible = _ansi.sub(
            lambda match: "" if _ansi_wrapper_is_allowlisted(match.group()) else match.group(),
            raw,
        )
        return not _core_is_printable_ascii(visible)
    return not _core_is_printable_ascii(core)


def polkit_banner_action(
    raw_line: str,
    _action_id_re: re.Pattern[str] = re.compile(r"[A-Za-z0-9._-]+"),
) -> tuple[str, bool] | None:
    """Return (action_id, contiguous) for an AUTHENTICATING FOR banner.

    contiguous is True only for an exact `==== AUTHENTICATING FOR <id> ====`
    banner with a valid action id and optional outer CSI/OSC wrappers that do
    not smuggle banner markers. Any malformed AUTHENTICATING FOR banner (stray
    ESC anywhere, empty or invalid action id, disrupted prefix/suffix, or
    unrecognized `====` banner line) returns (action_id, False) so callers
    taint the prompt instead of ignoring it.
    """
    if not isinstance(raw_line, str) or len(raw_line) > 65536:
        return None
    raw_stripped = raw_line.rstrip("\r")
    raw_no_esc = raw_stripped.replace("\x1b", "")
    prefix = "==== AUTHENTICATING FOR "
    suffix = " ===="
    core = _strip_edge_ansi(raw_stripped)
    if (
        core is not None
        and core.startswith(prefix)
        and core.endswith(suffix)
        and len(core) > len(prefix) + len(suffix)
    ):
        action_id = core[len(prefix):-len(suffix)]
        valid_id = (
            _action_id_re.fullmatch(action_id) is not None
            and action_id[0].isalnum()
            and action_id[-1].isalnum()
            and ".." not in action_id
        )
        clean_outer = (
            raw_no_esc.count("====") == 2
            and raw_no_esc.count("AUTHENTICATING") == core.count("AUTHENTICATING")
        )
        return (action_id, valid_id and clean_outer)
    norm = normalize_transcript_line(raw_line)
    no_esc = norm.replace("\x1b", "")
    if "AUTHENTICATING" in no_esc or "AUTHENTICATING" in raw_no_esc:
        return ("", False)
    if polkit_line_is_auth_end(raw_line):
        return None
    if "====" in no_esc or "====" in raw_no_esc:
        return ("", False)
    return None


def polkit_line_is_auth_end(raw_line: str) -> bool:
    """True when the line is a polkit AUTHENTICATION COMPLETE/FAILED/CANCELED banner."""
    if not isinstance(raw_line, str) or len(raw_line) > 65536:
        return False
    return normalize_transcript_line(raw_line) in (
        "==== AUTHENTICATION COMPLETE ====",
        "==== AUTHENTICATION FAILED ====",
        "==== AUTHENTICATION CANCELED ====",
    )


def polkit_line_is_password_prompt(
    raw_line: str,
    *,
    allow_redacted: bool = False,
    _ansi: re.Pattern[str] = _allowlisted_ansi_re(),
) -> bool:
    """True for a Password: line whose visible text is contiguous printable ASCII.

    Leading and trailing CSI/OSC are ignored only when their payloads are
    printable ASCII. After Password:, only spaces, allowlisted escapes, and
    (when allow_redacted) one [REDACTED] token may appear. A tab or any other
    non-printable byte is not a prompt.
    """
    if not isinstance(raw_line, str) or len(raw_line) > 65536:
        return False
    raw = raw_line.rstrip("\r")
    pos = 0
    n = len(raw)
    while pos < n:
        end = _match_allowlisted_ansi(raw, pos, _ansi)
        if end is None:
            break
        pos = end
    if not raw.startswith("Password:", pos):
        return False
    pos += len("Password:")
    seen_redacted = False
    while pos < n:
        ch = raw[pos]
        if ch == " ":
            pos += 1
            continue
        if ch == "\x1b":
            end = _match_allowlisted_ansi(raw, pos, _ansi)
            if end is None:
                return False
            pos = end
            continue
        if allow_redacted and not seen_redacted and raw.startswith("[REDACTED]", pos):
            pos += len("[REDACTED]")
            seen_redacted = True
            continue
        return False
    visible = _ansi.sub(
        lambda match: "" if _ansi_wrapper_is_allowlisted(match.group()) else match.group(),
        raw,
    )
    return _core_is_printable_ascii(visible)


def split_transcript_lines(text: str) -> list[str]:
    """Split a transcript on CRLF, LF, and bare CR without modifying the caller's raw text.

    Trailing CRs at the end of the transcript stay on the final line so a
    Password: prompt or banner ending in CR remains matchable as that line.
    Internal bare CRs are line separators so guest and host parsers agree.
    """
    if not isinstance(text, str):
        return []
    normalized = text.replace("\r\n", "\n")
    stripped = normalized.rstrip("\r")
    tail_cr = normalized[len(stripped):]
    lines = stripped.replace("\r", "\n").split("\n")
    if tail_cr:
        lines[-1] += tail_cr
    return lines


def _strip_incomplete_ansi_tail(raw: str) -> str | None:
    """Return raw without an unfinished trailing CSI/OSC fragment, or None.

    A PTY read can end inside an escape sequence (ESC, ESC [ params, an OSC
    body without its terminator, or ESC of an ST). Only such a bounded
    trailing fragment of printable ASCII is removed; anything else returns
    None so the caller keeps its fail-closed classification.
    """
    if not isinstance(raw, str):
        return None
    raw = raw.rstrip("\r")
    esc = raw.rfind("\x1b")
    if esc == -1 or len(raw) - esc > 256:
        return None
    frag = raw[esc:]
    if frag == "\x1b":
        # Could also be the ESC of an OSC string terminator.
        prev = raw.rfind("\x1b", 0, esc)
        if prev != -1 and raw.startswith("\x1b]", prev) and esc - prev <= 256 \
                and all(0x20 <= ord(c) <= 0x7e for c in raw[prev + 2:esc]):
            return raw[:prev]
        return raw[:esc]
    body = frag[2:]
    if not all(0x20 <= ord(c) <= 0x7e for c in body):
        return None
    if frag.startswith("\x1b["):
        if all(0x20 <= ord(c) <= 0x3f for c in body):
            return raw[:esc]
        return None
    if frag.startswith("\x1b]"):
        return raw[:esc]
    return None


def check_prompt(text: str, expected_action_id: str) -> str:
    """Classify a pre-password PTY transcript. Ready requires one clean action id.

    Any other action id, a second or malformed banner, an id forged by
    stripping CSI/OSC, an oversized line, or an auth-end line is not ready.
    The password prompt must be the trailing line.
    """
    if not isinstance(text, str) or not isinstance(expected_action_id, str) or not expected_action_id:
        return "wrong_action"
    if "\x00" in text or "\x1b" in expected_action_id:
        return "wrong_action"
    lines = split_transcript_lines(text)
    actions: list[str] = []
    tainted = False
    pending_tail = False
    action_idx = -1
    incomplete_tail = not text.endswith("\n")
    last_idx = len(lines) - 1
    for idx, raw in enumerate(lines):
        if transcript_line_is_tainted(raw):
            if incomplete_tail and idx == last_idx:
                head = _strip_incomplete_ansi_tail(raw)
                if head is not None and not transcript_line_is_tainted(head):
                    # Wrapper still arriving: classify the visible part now
                    # (a foreign action still fails at once), but never
                    # report ready until the line completes.
                    pending_tail = True
                    raw = head
                else:
                    tainted = True
                    continue
            else:
                tainted = True
                continue
        parsed = polkit_banner_action(raw)
        if parsed is None:
            continue
        action_id, contiguous = parsed
        if not contiguous:
            if not actions and not tainted and incomplete_tail and idx == last_idx:
                pending_tail = True
                continue
            tainted = True
        actions.append(action_id)
        action_idx = idx
    if tainted or any(action != expected_action_id for action in actions) or len(actions) > 1:
        return "wrong_action"
    if any(polkit_line_is_auth_end(raw) for raw in lines):
        return "auth_ended"
    if pending_tail:
        return "pending"
    if len(actions) == 1 and action_idx >= 0:
        after = lines[action_idx + 1:]
        if after and polkit_line_is_password_prompt(after[-1]):
            if any(normalize_transcript_line(line).startswith("Password:") for line in after[:-1]):
                return "pending"
            return "ready"
    return "pending"


def parse_labeled_transcripts(text: str, allowed_tags: tuple[str, ...]) -> dict[str, str]:
    """Parse labeled per-call transcripts for allowed_tags; fail closed on duplicates."""
    if not isinstance(text, str) or len(text) > MAX_EVIDENCE_BYTES or "\x00" in text:
        return {}
    if not allowed_tags or not all(re.fullmatch(r"[A-Z0-9_]+", t) for t in allowed_tags):
        return {}
    tag_re = re.compile(r"^--- (%s) ---$" % "|".join(re.escape(t) for t in allowed_tags))
    out: dict[str, list[str]] = {}
    current: str | None = None
    for raw_line in split_transcript_lines(text):
        m = tag_re.match(raw_line.strip())
        if m:
            tag = m.group(1)
            if tag in out:
                return {}
            current = tag
            out[current] = []
        elif current is not None:
            out[current].append(raw_line)
    return {k: "\n".join(v).strip() for k, v in out.items()}


def parse_prompt_transcripts(text: str) -> dict[str, str]:
    """Parse labeled per-call transcripts from the prompt_transcript section; fail closed on duplicates."""
    return parse_labeled_transcripts(text, ("UA_PLAN", "UA_REPLAN", "UA_APPLY"))


def validate_prompt_transcript(transcript: str, expected_action_id: str) -> bool:
    """Verify a redacted PTY transcript shows exactly the expected action and a Password: line.

    Matching uses normalize_transcript_line. The transcript argument is not modified;
    callers keep the raw evidence bytes.
    """
    if not isinstance(transcript, str) or not transcript or "\x00" in transcript:
        return False
    if not isinstance(expected_action_id, str) or not expected_action_id or "\x1b" in expected_action_id:
        return False
    lines = split_transcript_lines(transcript)
    actions: list[tuple[int, str]] = []
    tainted = False
    for idx, raw in enumerate(lines):
        if transcript_line_is_tainted(raw):
            tainted = True
            continue
        parsed = polkit_banner_action(raw)
        if parsed is None:
            continue
        action_id, contiguous = parsed
        if not contiguous:
            tainted = True
        actions.append((idx, action_id))
    if tainted or len(actions) != 1 or actions[0][1] != expected_action_id:
        return False
    action_idx = actions[0][0]
    return any(polkit_line_is_password_prompt(raw, allow_redacted=True) for raw in lines[action_idx + 1:])


# Shared diff validator: build_guest_rebaseline_driver() embeds this exact
# source so guest-side acceptance and host-side evidence evaluation cannot drift.
def validate_rebaseline_diff(
    before_prompt: str,
    expected_kernel: str,
    _kernel_re: re.Pattern[str] = re.compile(r"/boot/vmlinuz-[A-Za-z0-9._+-]{1,200}"),
    _default_re: re.Pattern[str] = re.compile(
        r"^Default kernel: (/boot/vmlinuz-[A-Za-z0-9._+-]{1,200}) -> (/boot/vmlinuz-[A-Za-z0-9._+-]{1,200})$"
    ),
    _saved_re: re.Pattern[str] = re.compile(
        r"^GRUB saved entry: ([A-Za-z0-9._+-]{0,512}) -> ([A-Za-z0-9._+-]{1,512})$"
    ),
) -> tuple[bool, str]:
    """Return (True, 'ok') only if the hardening-recovery diff is limited to the expected default-kernel change."""
    if not isinstance(before_prompt, str) or not isinstance(expected_kernel, str):
        return False, "invalid_input"
    if len(before_prompt) > 65536 or "\x00" in before_prompt or "\r" in before_prompt:
        return False, "invalid_bytes"
    if _kernel_re.fullmatch(expected_kernel) is None:
        return False, "invalid_expected_kernel"
    if not before_prompt or not before_prompt.endswith("\n"):
        return False, "missing_diff_lines"
    expected_kver = expected_kernel[len("/boot/vmlinuz-"):]
    lines = before_prompt[:-1].split("\n")
    if not lines or len(lines) > 3:
        return False, "unexpected_line_count"
    stage = 0
    for line in lines:
        if stage == 0:
            m = _default_re.fullmatch(line)
            if m is None:
                return False, "unexpected_diff_line"
            old_k, new_k = m.group(1), m.group(2)
            if old_k == new_k:
                return False, "unchanged_default_kernel"
            if new_k != expected_kernel:
                return False, "unexpected_default_kernel"
            stage = 1
            continue
        if stage == 1 and line.startswith("GRUB saved entry: "):
            m = _saved_re.fullmatch(line)
            if m is None:
                return False, "invalid_saved_entry"
            old_s, new_s = m.group(1), m.group(2)
            if old_s == new_s:
                return False, "unchanged_saved_entry"
            if new_s != expected_kver and not new_s.endswith("-" + expected_kver):
                return False, "unexpected_saved_entry"
            stage = 2
            continue
        if stage in (1, 2) and line.startswith("Last baseline event: "):
            payload = line[len("Last baseline event: "):]
            if not payload or len(payload) > 65536:
                return False, "invalid_baseline_event"
            try:
                obj = json.loads(payload)
            except ValueError:
                return False, "invalid_baseline_event"
            if not isinstance(obj, dict) or set(obj.keys()) != {"time", "event", "paths"}:
                return False, "invalid_baseline_event"
            ev_time = obj["time"]
            ev_name = obj["event"]
            ev_paths = obj["paths"]
            if isinstance(ev_time, bool) or not isinstance(ev_time, int) or ev_time < 0:
                return False, "invalid_baseline_event"
            if ev_name not in ("initialized", "refreshed", "rebaselined"):
                return False, "refused_baseline_event"
            if not isinstance(ev_paths, list) or not all(isinstance(p, str) for p in ev_paths):
                return False, "invalid_baseline_event"
            stage = 3
            continue
        return False, "unexpected_diff_line"
    if stage < 1:
        return False, "missing_default_kernel_diff"
    return True, "ok"


def validate_rebaseline_section(section_text: str, expected_kernel: str) -> bool:
    """Verify the recorded hardening_rebaseline section has rc=0 and only the expected default-kernel diff."""
    if not isinstance(section_text, str) or "\x00" in section_text:
        return False
    if len(section_text.encode("utf-8", errors="replace")) > REBASELINE_OUTPUT_CAP + 256:
        return False
    lines = section_text.splitlines()
    if not lines:
        return False
    rc_lines = [ln.strip() for ln in lines if ln.strip().startswith("rebaseline_rc=")]
    if len(rc_lines) != 1 or rc_lines[0] != "rebaseline_rc=0":
        return False
    if lines[-1].strip() != "rebaseline_rc=0":
        return False
    body = lines[:-1]
    if body and body[-1] == "":
        body = body[:-1]
    if not body:
        return False
    prompt_line = body[-1]
    if prompt_line not in (REBASELINE_PROMPT, REBASELINE_PROMPT.rstrip(" ")):
        return False
    diff_lines = body[:-1]
    if not diff_lines:
        return False
    before_prompt = "\n".join(diff_lines) + "\n"
    ok, _ = validate_rebaseline_diff(before_prompt, expected_kernel)
    return ok


def parse_uname(text: str) -> str | None:
    for ln in text.splitlines():
        s = ln.strip()
        if s:
            return s if UNAME_RE.fullmatch(s) else None
    return None


def parse_rpm_lines(text: str) -> list[str]:
    out: list[str] = []
    for ln in text.splitlines():
        s = ln.strip()
        if not s:
            continue
        if RPM_NEVRA_RE.fullmatch(s):
            out.append(s)
    return out


def parse_readlink(text: str) -> str | None:
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if len(lines) != 1:
        return None
    return lines[0] if ABS_PATH_RE.fullmatch(lines[0]) else None


def parse_json_object(text: str) -> dict | None:
    if not text or len(text.encode("utf-8", errors="replace")) > MAX_JSON_BYTES:
        return None
    try:
        obj = json.loads(text)
    except ValueError:
        return None
    return obj if isinstance(obj, dict) else None


def parse_list_boots(text: str) -> list[tuple[int, str]] | None:
    """Parse 'journalctl --list-boots' lines into [(offset, boot_id_32hex), ...]."""
    entries: list[tuple[int, str]] = []
    header_seen = False
    for ln in text.splitlines():
        s = ln.strip()
        if not s:
            continue
        if not entries and not header_seen and LIST_BOOTS_HEADER_RE.match(ln):
            header_seen = True
            continue
        m = LIST_BOOTS_RE.match(ln)
        if not m:
            return None
        entries.append((int(m.group(1)), m.group(2).lower()))
    return entries if entries else None


def parse_history_lines(text: str) -> list[dict] | None:
    entries: list[dict] = []
    for ln in text.splitlines():
        s = ln.strip()
        if not s:
            continue
        obj = parse_json_object(s)
        if obj is None:
            return None
        entries.append(obj)
    return entries


def has_kernel_vr(rpm_list: list[str], vr: str) -> bool:
    prefix = "kernel-core-" + vr
    return any(pkg == prefix or pkg.startswith(prefix + ".") for pkg in rpm_list)


def is_missing_hardening_failed(text: str) -> bool:
    return "No such file or directory" in text and "/run/avalonos/hardening.failed" in text


def evaluate_avalonos_repo_config(
    repo_text: str,
    *,
    require_enabled: bool = False,
    require_test_key: bool = True,
) -> bool:
    """Verify [avalonos] repo stanza enforces gpgcheck=1, repo_gpgcheck=1, sslverify=1 (fail closed)."""
    if not isinstance(repo_text, str) or not repo_text or len(repo_text) > MAX_JSON_BYTES or "\x00" in repo_text:
        return False
    in_avalonos = False
    saw_avalonos = False
    kv: dict[str, str] = {}
    for raw_line in repo_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            sec = line[1:-1].strip()
            if sec == "avalonos":
                if saw_avalonos:
                    return False
                saw_avalonos = True
                in_avalonos = True
            else:
                in_avalonos = False
            continue
        if not in_avalonos:
            continue
        if "=" not in line:
            return False
        key, val = line.split("=", 1)
        key = key.strip().lower()
        val = val.strip()
        if not key or key in kv:
            return False
        kv[key] = val
    if not saw_avalonos:
        return False
    if kv.get("gpgcheck") != "1" or kv.get("repo_gpgcheck") != "1" or kv.get("sslverify") != "1":
        return False
    if require_enabled and kv.get("enabled") != "1":
        return False
    if require_test_key and kv.get("gpgkey") != AVALONOS_TEST_GPGKEY:
        return False
    return True


def evaluate_libdnf5_perms(section_text: str) -> bool:
    """Verify /usr/lib/sysimage/libdnf5 is dir 0755 root:root and every direct file is 0644 root:root."""
    if not isinstance(section_text, str) or not section_text or len(section_text) > MAX_JSON_BYTES or "\x00" in section_text:
        return False
    lines = [ln.strip() for ln in section_text.splitlines() if ln.strip()]
    if not lines:
        return False
    root_ok = False
    saw_packages_toml = False
    entry_count = 0
    seen_names: set[str] = set()
    root_re = re.compile(r"^ROOT\s+dir\s+0\s+0\s+0?755\s+/usr/lib/sysimage/libdnf5$")
    entry_re = re.compile(r"^ENTRY\s+(file|dir)\s+([0-9]+)\s+([0-9]+)\s+([0-7]{3,4})\s+([A-Za-z0-9._+-]+)$")
    for ln in lines:
        if ln.startswith("ROOT "):
            if root_ok or root_re.fullmatch(ln) is None:
                return False
            root_ok = True
            continue
        m = entry_re.fullmatch(ln)
        if m is None:
            return False
        kind, uid, gid, mode, name = m.group(1), m.group(2), m.group(3), m.group(4), m.group(5)
        if name in seen_names or name in (".", ".."):
            return False
        seen_names.add(name)
        if uid != "0" or gid != "0":
            return False
        norm_mode = mode.lstrip("0") or "0"
        if kind == "file":
            if norm_mode != "644":
                return False
            if name == "packages.toml":
                saw_packages_toml = True
        elif kind == "dir":
            if norm_mode != "755":
                return False
        else:
            return False
        entry_count += 1
    return root_ok and saw_packages_toml and entry_count > 0


def journal_has_autoupdate_ok(journal: str) -> bool:
    """Accept the structured success record or the legacy success marker."""
    if not isinstance(journal, str) or not journal:
        return False
    return any(re.search(r"(?<![A-Za-z0-9_.-])AVALONOS_AUTOUPDATE_OK(?![A-Za-z0-9_.-])|(?<![A-Za-z0-9_.-])AVALONOS_AUTOUPDATE(?![A-Za-z0-9_.-]) result=ok mode=(?:all|security)(?![A-Za-z0-9_.-])", ln) is not None for ln in journal.splitlines())


def journal_has_autoupdate_fail_avalonos(journal: str) -> bool:
    """Accept the product update failure reasons or a structured repo token."""
    if not isinstance(journal, str) or not journal:
        return False
    for ln in journal.splitlines():
        m = re.search(r"(?<![A-Za-z0-9_.-])AVALONOS_AUTOUPDATE_FAIL(?![A-Za-z0-9_.-])(.*)$", ln)
        if m is not None and re.search(
            r"^ step=update reason=(?:metadata-refresh-refused|avalonos-repository)(?![A-Za-z0-9_.-])",
            m.group(1),
        ):
            return True
        if m is not None and re.search(
            r"(?<![A-Za-z0-9_.-])repo(?:sitory)?[= ]+['\"]?avalonos(?![A-Za-z0-9_.-])",
            m.group(1),
            re.IGNORECASE,
        ):
            return True
    return False


def section_raw_value(text: str, key: str) -> str | None:
    """Return the last key=value payload, or None when the key is absent."""
    if not isinstance(text, str):
        return None
    pat = re.compile(r"^%s=(.*)$" % re.escape(key))
    found = None
    for ln in text.splitlines():
        m = pat.match(ln.strip())
        if m:
            found = m.group(1).strip()
    if found is not None and len(found) > 1024:
        return None
    return found


def _norm_repo_url(url: str) -> str:
    return url.strip().rstrip("/")


def avalonos_controlled_repo_ok(section: str) -> bool:
    """True when repoinfo resolved the controlled avalonos URL and /etc/hosts points at it."""
    if not isinstance(section, str) or not section or len(section) > MAX_JSON_BYTES or "\x00" in section:
        return False
    if parse_rc(section, "repoinfo_rc") != 0:
        return False
    effective = section_raw_value(section, "effective_url")
    if effective is None or not effective or _norm_repo_url(effective) != _norm_repo_url(CONTROLLED_AVALONOS_BASEURL):
        return False
    baseurl = section_raw_value(section, "baseurl")
    metalink = section_raw_value(section, "metalink")
    if baseurl is None or metalink is None:
        return False
    allowed_base = {
        _norm_repo_url(CONTROLLED_AVALONOS_BASEURL),
        _norm_repo_url(CONTROLLED_AVALONOS_BASEURL_TEMPLATE),
    }
    if baseurl:
        if _norm_repo_url(baseurl) not in allowed_base:
            return False
    elif not metalink:
        return False
    if metalink:
        parsed = urllib.parse.urlparse(metalink)
        host = (parsed.hostname or "").lower()
        if parsed.scheme != "https" or host != CONTROLLED_AVALONOS_HOST or parsed.username or parsed.password:
            return False
    hosts = section_raw_value(section, "hosts_line")
    if not hosts:
        return False
    tokens = hosts.split("#", 1)[0].split()
    return tokens == [CONTROLLED_AVALONOS_ADDR, CONTROLLED_AVALONOS_HOST]


def journal_has_stock_refusal(journal: str) -> bool:
    """Return True if stock unit journal records AvalonOS refusal with reason=stock-unit in mode=off."""
    if not isinstance(journal, str) or not journal:
        return False
    pat = re.compile(
        r"\bAVALONOS_AUTOUPDATE(?:_REFUSED)?\b.*(?:result=refused|\bAVALONOS_AUTOUPDATE_REFUSED\b)"
        r".*\breason=stock-unit\b.*\bmode=off\b"
    )
    return any(pat.search(ln) is not None for ln in journal.splitlines())


def journal_has_stock_runner_ok(journal: str, mode: str) -> bool:
    """Return True if stock unit journal records AvalonOS runner ok for mode ('security' or 'all')."""
    if mode not in AUTOUPDATE_TARGETS or not isinstance(journal, str) or not journal:
        return False
    pat = re.compile(
        r"\bAVALONOS_AUTOUPDATE(?: result=ok|_OK)\b.*\bmode=%s\b" % re.escape(mode)
    )
    return any(pat.search(ln) is not None for ln in journal.splitlines())


# ---------------------------------------------------------------------------
# Guest shell scripts (ASCII-only, spaces only, strict PATH/LC_ALL)
# ---------------------------------------------------------------------------

GUEST_COLLECT = r"""
export PATH=/usr/sbin:/usr/bin
export LC_ALL=C
P=/mnt/aosproof; mkdir -p "$P"
mount -L AOSPROOF "$P" || mount "/dev/$(lsblk -rno NAME,LABEL | awk '$2=="AOSPROOF"{print $1; exit}')" "$P"
{
  echo "=== SECTION: uname ==="
  uname -r
  echo "=== SECTION: rpm ==="
  rpm -q avalonos avalonos-integrity avalonos-rs kernel-core
  echo "=== SECTION: greetd ==="
  systemctl is-active greetd
  echo "=== SECTION: run_avalonos ==="
  ls -l /run/avalonos/
  echo "=== SECTION: var_lib_avalonos ==="
  ls -l /var/lib/avalonos/
  echo "=== SECTION: hardening_verified ==="
  cat /run/avalonos/hardening.verified
  echo
  echo "=== SECTION: hardening_failed ==="
  ls -la /run/avalonos/hardening.failed 2>&1
  echo "hf_rc=$?"
  echo "=== SECTION: units ==="
  systemctl --no-pager status avalonos-hardening-verify avalonos-integrity-migrate avalonos-boot-baseline-init 2>&1 | cat
  echo "=== SECTION: journal ==="
  journalctl -b --no-pager -u avalonos-hardening-verify -u avalonos-integrity-migrate -u avalonos-boot-baseline-init -u greetd 2>&1 | cat
  echo "=== SECTION: dnf_config_scan ==="
  /usr/libexec/avalonos/dnf-config-scan --diagnose > "$P/scan.txt" 2>&1
  echo "scan_rc=$?"
  tail -n 30 "$P/scan.txt"
  echo "=== SECTION: boot_baseline ==="
  /usr/libexec/avalonos/boot-baseline verify
  echo "baseline_rc=$?"
  echo "=== SECTION: failed_units ==="
  systemctl --failed --no-pager | cat
} > "$P/EVIDENCE.txt" 2>&1
echo DONE-COLLECT > "$P/COLLECT.done"
sync
umount "$P"
"""

GUEST_PREP_SET_619_INSTALL = r"""
export PATH=/usr/sbin:/usr/bin
export LC_ALL=C
P=/mnt/aosproof; mkdir -p "$P"
mount -L AOSPROOF "$P" || mount "/dev/$(lsblk -rno NAME,LABEL | awk '$2=="AOSPROOF"{print $1; exit}')" "$P"
{
  echo "=== SECTION: vm_tls ==="
  cat /tmp/avalonos-vmproof-tls-result
  echo "=== SECTION: uname_before ==="
  uname -r
  echo "=== SECTION: kernel_core_before ==="
  rpm -q kernel-core
  echo "=== SECTION: install_619 ==="
  if grep -qx "curl_rc=0" /tmp/avalonos-vmproof-tls-result; then
    /usr/bin/dnf5 -y install kernel-core-6.19.10-300.fc44 kernel-modules-core-6.19.10-300.fc44 kernel-modules-6.19.10-300.fc44 </dev/null
    echo "install_rc=$?"
  else echo "install_rc=99"; fi
  echo "=== SECTION: grubby_set_default ==="
  /usr/sbin/grubby --set-default /boot/vmlinuz-6.19.10-300.fc44.x86_64
  echo "grubby_rc=$?"
  echo "=== SECTION: grubby_default_kernel ==="
  /usr/sbin/grubby --default-kernel
  echo "=== SECTION: kernel_core_after ==="
  rpm -q kernel-core
} > "$P/PREP_A.txt" 2>&1
echo DONE-PREP-A > "$P/PREP_A.done"
sync
umount "$P"
/usr/bin/systemctl reboot
"""

GUEST_PREP_SET_619_EXISTING = r"""
export PATH=/usr/sbin:/usr/bin
export LC_ALL=C
P=/mnt/aosproof; mkdir -p "$P"
mount -L AOSPROOF "$P" || mount "/dev/$(lsblk -rno NAME,LABEL | awk '$2=="AOSPROOF"{print $1; exit}')" "$P"
{
  echo "=== SECTION: vm_tls ==="
  cat /tmp/avalonos-vmproof-tls-result
  echo "=== SECTION: uname_before ==="
  uname -r
  echo "=== SECTION: kernel_core_before ==="
  rpm -q kernel-core
  echo "=== SECTION: install_619 ==="
  rpm -q kernel-core-6.19.10-300.fc44
  echo "install_rc=$?"
  echo "=== SECTION: grubby_set_default ==="
  /usr/sbin/grubby --set-default /boot/vmlinuz-6.19.10-300.fc44.x86_64
  grubby_rc=$?
  echo "grubby_rc=$grubby_rc"
  echo "=== SECTION: grubby_default_kernel ==="
  /usr/sbin/grubby --default-kernel
  echo "=== SECTION: hardening_rebaseline ==="
  if [ "$grubby_rc" -eq 0 ]; then
    /usr/bin/python3 "$P/rebaseline-driver.py" /boot/vmlinuz-6.19.10-300.fc44.x86_64 2>&1 | /usr/bin/tail -c 65536
    rebaseline_pipe=("${PIPESTATUS[@]}")
    rebaseline_rc="${rebaseline_pipe[0]}"
    if [ "$rebaseline_rc" -eq 0 ] && [ "${rebaseline_pipe[1]}" -ne 0 ]; then
      rebaseline_rc="${rebaseline_pipe[1]}"
    fi
    echo
    echo "rebaseline_rc=$rebaseline_rc"
  else
    echo "SKIPPED: grubby --set-default failed (grubby_rc=$grubby_rc)"
    echo "rebaseline_rc=99"
  fi
  echo "=== SECTION: kernel_core_after ==="
  rpm -q kernel-core
} > "$P/PREP_A.txt" 2>&1
echo DONE-PREP-A > "$P/PREP_A.done"
sync
umount "$P"
/usr/bin/systemctl reboot
"""

GUEST_PREP_REMOVE_738 = r"""
export PATH=/usr/sbin:/usr/bin
export LC_ALL=C
P=/mnt/aosproof; mkdir -p "$P"
mount -L AOSPROOF "$P" || mount "/dev/$(lsblk -rno NAME,LABEL | awk '$2=="AOSPROOF"{print $1; exit}')" "$P"
{
  echo "=== SECTION: uname ==="
  uname -r
  echo "=== SECTION: hardening_verify_status ==="
  /usr/bin/systemctl status avalonos-hardening-verify --no-pager 2>&1 | /usr/bin/tail -c 65536
  verify_status_pipe=("${PIPESTATUS[@]}")
  echo
  echo "verify_status_rc=${verify_status_pipe[0]} tail_rc=${verify_status_pipe[1]}"
  echo "=== SECTION: hardening_verify_journal ==="
  /usr/bin/journalctl -b -u avalonos-hardening-verify --no-pager 2>&1 | /usr/bin/tail -c 65536
  verify_journal_pipe=("${PIPESTATUS[@]}")
  echo
  echo "verify_journal_rc=${verify_journal_pipe[0]} tail_rc=${verify_journal_pipe[1]}"
  echo "=== SECTION: kernel_core_before ==="
  rpm -q kernel-core
  echo "=== SECTION: remove_738 ==="
  if uname -r | grep -q '^6\.19\.10-300\.fc44'; then
    /usr/bin/dnf5 -y remove 'kernel*-7.3.9-200.fc44*' </dev/null
    echo "remove_rc=$?"
  else
    echo "REFUSED: running kernel is not 6.19.10-300.fc44"
    echo "remove_rc=99"
  fi
  echo "=== SECTION: kernel_core_after ==="
  rpm -q kernel-core
  echo "=== SECTION: boot_baseline ==="
  /usr/libexec/avalonos/boot-baseline verify
  echo "baseline_rc=$?"
} > "$P/PREP_B.txt" 2>&1
echo DONE-PREP-B > "$P/PREP_B.done"
sync
umount "$P"
/usr/bin/systemctl poweroff
"""


def build_guest_rebaseline_driver() -> str:
    """Build the guest-side Python 3 driver for diff-gated hardening-recovery rebaseline.

    Spawns /usr/libexec/avalonos/hardening-recovery rebaseline directly (no shell),
    reads its review output up to the documented 'Type REBASELINE to accept: ' prompt
    under strict byte and time caps, validates via the shared validate_rebaseline_diff
    helper that only the expected default-kernel change is present, and writes
    'REBASELINE\\n' only when that check passes. Otherwise closes stdin without
    confirming and exits nonzero (SP 800-193 Detect/Recover; CERT ERR/IDS/FIO/STR).
    """
    src = r'''#!/usr/bin/env python3
"""Diff-gated driver for hardening-recovery rebaseline (test harness only)."""
from __future__ import annotations

import errno
import json
import os
import re
import select
import subprocess
import sys
import time

HARDENING_RECOVERY_BIN = "/usr/libexec/avalonos/hardening-recovery"
REBASELINE_PROMPT = "Type REBASELINE to accept: "
REBASELINE_CONFIRM = b"REBASELINE\n"
REBASELINE_OUTPUT_CAP = 65536
REBASELINE_TIMEOUT = 120.0
# SHARED_REBASELINE_HELPERS


def parse_args(argv: list[str]) -> tuple[str, str, float]:
    expected_kernel = ""
    recovery_bin = HARDENING_RECOVERY_BIN
    timeout = REBASELINE_TIMEOUT
    i = 0
    while i < len(argv):
        tok = argv[i]
        if tok == "--cmd":
            if i + 1 >= len(argv):
                raise ValueError("missing value for --cmd")
            recovery_bin = argv[i + 1]
            i += 2
        elif tok == "--timeout":
            if i + 1 >= len(argv):
                raise ValueError("missing value for --timeout")
            timeout = float(argv[i + 1])
            i += 2
        elif tok.startswith("-"):
            raise ValueError("unknown option: " + tok)
        elif not expected_kernel:
            expected_kernel = tok
            i += 1
        else:
            raise ValueError("unexpected positional argument")
    if not re.fullmatch(r"/boot/vmlinuz-[A-Za-z0-9._+-]{1,200}", expected_kernel):
        raise ValueError("invalid expected kernel path")
    if not re.fullmatch(r"/[A-Za-z0-9._/-]{1,256}", recovery_bin):
        raise ValueError("invalid recovery binary path")
    if timeout <= 0.0 or timeout > 600.0:
        raise ValueError("timeout out of bounds")
    return expected_kernel, recovery_bin, timeout


def _emit_result(out_buf: bytearray, err_buf: bytearray, refuse_reason: str) -> None:
    if out_buf:
        text = bytes(out_buf).decode("utf-8", errors="replace")
        sys.stdout.write(text)
        if not text.endswith("\n"):
            sys.stdout.write("\n")
    if err_buf:
        err_text = bytes(err_buf).decode("utf-8", errors="replace")
        sys.stdout.write(err_text)
        if not err_text.endswith("\n"):
            sys.stdout.write("\n")
    if refuse_reason:
        sys.stdout.write("rebaseline_refused: %s\n" % refuse_reason)
    sys.stdout.flush()


def run_rebaseline(expected_kernel: str, recovery_bin: str, timeout: float) -> int:
    prompt_bytes = REBASELINE_PROMPT.encode("ascii")
    env = {"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C.UTF-8"}
    try:
        proc = subprocess.Popen(
            [recovery_bin, "rebaseline"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            close_fds=True,
        )
    except OSError as exc:
        _emit_result(bytearray(), bytearray(), "exec_failed_%s" % type(exc).__name__)
        return 127

    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
    stdout_fd = proc.stdout.fileno()
    stderr_fd = proc.stderr.fileno()
    out_buf = bytearray()
    err_buf = bytearray()
    open_fds = {stdout_fd, stderr_fd}
    deadline = time.monotonic() + timeout
    confirmed = False
    confirmed_out_len = 0
    refuse_reason = ""
    exceeded = False

    def close_stdin() -> None:
        if proc.stdin is not None and not proc.stdin.closed:
            try:
                proc.stdin.close()
            except OSError:
                pass

    def terminate_child() -> None:
        close_stdin()
        if proc.poll() is None:
            try:
                proc.terminate()
            except OSError:
                pass
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    pass

    def read_chunk(fd: int) -> None:
        nonlocal exceeded, refuse_reason
        try:
            chunk = os.read(fd, 4096)
        except OSError as exc:
            if exc.errno == errno.EINTR:
                return
            raise
        if not chunk:
            open_fds.discard(fd)
            return
        buf = out_buf if fd == stdout_fd else err_buf
        if len(buf) + len(chunk) > REBASELINE_OUTPUT_CAP:
            room = REBASELINE_OUTPUT_CAP - len(buf)
            if room > 0:
                buf.extend(chunk[:room])
            exceeded = True
            refuse_reason = refuse_reason or "output_cap_exceeded"
            terminate_child()
            open_fds.clear()
            return
        buf.extend(chunk)

    try:
        while open_fds:
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                refuse_reason = refuse_reason or "timeout"
                terminate_child()
                break
            try:
                readable, _, _ = select.select(list(open_fds), [], [], min(0.25, remaining))
            except OSError as exc:
                if exc.errno == errno.EINTR:
                    continue
                raise
            for fd in readable:
                read_chunk(fd)
                if exceeded:
                    break
            if exceeded or refuse_reason:
                break
            if not confirmed and out_buf.endswith(prompt_bytes):
                # Drain any immediately available stderr before deciding.
                if stderr_fd in open_fds:
                    try:
                        r_err, _, _ = select.select([stderr_fd], [], [], 0.05)
                    except OSError as exc:
                        r_err = [] if exc.errno == errno.EINTR else (_ for _ in ()).throw(exc)
                    if r_err:
                        read_chunk(stderr_fd)
                if exceeded:
                    break
                if err_buf:
                    refuse_reason = "unexpected_stderr_before_prompt"
                    close_stdin()
                    break
                try:
                    out_text = bytes(out_buf).decode("utf-8")
                except UnicodeDecodeError:
                    refuse_reason = "invalid_utf8"
                    close_stdin()
                    break
                before_prompt = out_text[:-len(REBASELINE_PROMPT)]
                ok, reason = validate_rebaseline_diff(before_prompt, expected_kernel)
                if not ok:
                    refuse_reason = reason
                    close_stdin()
                    break
                try:
                    proc.stdin.write(REBASELINE_CONFIRM)
                    proc.stdin.flush()
                    proc.stdin.close()
                except OSError:
                    refuse_reason = "stdin_write_failed"
                    break
                confirmed = True
                confirmed_out_len = len(out_buf)

        if refuse_reason and proc.poll() is None:
            close_stdin()
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                terminate_child()

        while open_fds and not exceeded:
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                refuse_reason = refuse_reason or "timeout"
                terminate_child()
                break
            try:
                readable, _, _ = select.select(list(open_fds), [], [], min(0.25, remaining))
            except OSError as exc:
                if exc.errno == errno.EINTR:
                    continue
                raise
            if not readable:
                if proc.poll() is not None:
                    break
                continue
            for fd in readable:
                read_chunk(fd)
                if exceeded:
                    break

        if proc.poll() is None:
            remaining = max(0.1, min(5.0, deadline - time.monotonic()))
            try:
                proc.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                refuse_reason = refuse_reason or "timeout"
                terminate_child()
    finally:
        terminate_child()
        for fh in (proc.stdout, proc.stderr):
            try:
                fh.close()
            except OSError:
                pass

    rc = proc.returncode
    if not refuse_reason:
        if not confirmed:
            refuse_reason = "prompt_not_seen"
        elif rc != 0:
            refuse_reason = ""
        elif err_buf:
            refuse_reason = "unexpected_stderr_after_confirm"
        elif len(out_buf) != confirmed_out_len:
            refuse_reason = "unexpected_stdout_after_confirm"

    if confirmed and not refuse_reason and not exceeded and rc == 0:
        _emit_result(out_buf, bytearray(), "")
        return 0

    _emit_result(out_buf, err_buf, refuse_reason)
    if refuse_reason == "timeout":
        return 124
    if rc is not None and rc != 0:
        return 128 + abs(rc) if rc < 0 else rc
    return 2


def main(argv: list[str]) -> int:
    try:
        expected_kernel, recovery_bin, timeout = parse_args(argv)
    except ValueError as exc:
        sys.stdout.write("rebaseline_refused: bad_args_%s\n" % str(exc).replace(" ", "_"))
        sys.stdout.flush()
        return 2
    return run_rebaseline(expected_kernel, recovery_bin, timeout)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
'''
    marker = "# SHARED_REBASELINE_HELPERS\n"
    if src.count(marker) != 1:
        raise RuntimeError("rebaseline driver missing shared helper marker")
    helper_src = inspect.getsource(validate_rebaseline_diff).rstrip() + "\n"
    return src.replace(marker, helper_src, 1)


def build_mode_snapshot(phase: str) -> str:
    if phase not in {"before", "after"}:
        raise ValueError("invalid snapshot phase")
    commands = [
        ("link_" + phase, "readlink " + AUTOUPDATE_LINK),
        *((name + "_" + phase, "systemctl is-enabled " + unit) for name, unit in (
            ("avalon_timer", "avalonos-autoupdate.timer"),
            ("dnf5_timer", "dnf5-automatic.timer"),
            ("dnf_timer", "dnf-automatic.timer"))),
        ("history_" + phase, "tail -n 100 " + SC_HISTORY_PATH),
    ]
    if phase == "before":
        commands.append(("rpm_pre", "rpm -q dnf5-plugin-automatic systemd"))
    else:
        commands.extend([
            ("timer_status", "systemctl status avalonos-autoupdate.timer --no-pager"),
            ("mode_journal", "journalctl -b --no-pager -o short-iso -t sc-autoupdate -t pkexec -t polkitd -u polkit.service -u avalonos-autoupdate.timer -u avalonos-autoupdate.service | tail -200"),
            *(("curl_" + suffix, "curl -v --max-time 20 -o /dev/null https://avalonwavesoftware.github.io/AvalonOS/repo/44/x86_64/repodata/" + filename + " 2>&1 | tail -40") for suffix, filename in (("asc", "repomd.xml.asc"), ("xml", "repomd.xml"))),
        ])
    output = []
    for name, command in commands:
        output.append("echo '=== SECTION: %s ==='\n" % name)
        output.append("if (set -o pipefail; %s); then rc=0; else rc=$?; fi\n" % command)
        output.append("echo 'snapshot_rc='\"$rc\"\n")
    return "".join(output)


def build_diagnostic_sections(*, mode: bool) -> str:
    """Collect diagnostic evidence only; return codes do not affect proof verdicts."""
    shared = r'''  echo "=== SECTION: avc ==="
  ausearch -m AVC,USER_AVC,SELINUX_ERR -ts recent -i 2>&1 | head -c __AUSEARCH_CAP__
  diagnostic_rc=("${PIPESTATUS[@]}")
  echo
  echo "ausearch_rc=${diagnostic_rc[0]} head_rc=${diagnostic_rc[1]}"
  journalctl -b --no-pager -o short-iso _TRANSPORT=audit 2>&1 | grep -i -E 'avc|denied' | tail -100 | tail -c__SECTION_CAP__
  diagnostic_rc=("${PIPESTATUS[@]}")
  echo
  echo "audit_journal_rc=${diagnostic_rc[0]} grep_rc=${diagnostic_rc[1]} tail_rc=${diagnostic_rc[2]} cap_rc=${diagnostic_rc[3]}"
  echo "=== SECTION: dnf_history ==="
  dnf5 history list </dev/null 2>&1 | head -20 | head -c __SECTION_CAP__
  diagnostic_rc=("${PIPESTATUS[@]}")
  echo
  echo "history_list_rc=${diagnostic_rc[0]} head_rc=${diagnostic_rc[1]} cap_rc=${diagnostic_rc[2]}"
  dnf5 history info last </dev/null 2>&1 | tail -200 | tail -c__SECTION_CAP__
  diagnostic_rc=("${PIPESTATUS[@]}")
  echo
  echo "history_info_rc=${diagnostic_rc[0]} tail_rc=${diagnostic_rc[1]} cap_rc=${diagnostic_rc[2]}"
'''
    if not mode:
        return (
            shared
            .replace("__AUSEARCH_CAP__", str(DIAG_AUSEARCH_CAP))
            .replace("__SECTION_CAP__", str(DIAG_SECTION_CAP))
        )
    return (r'''  echo "=== SECTION: service_journal_verbose ==="
  journalctl -b --no-pager -o short-iso -u avalonos-autoupdate.service 2>&1 | tail -400 | tail -c__SECTION_CAP__
  diagnostic_rc=("${PIPESTATUS[@]}")
  echo
  echo "service_journal_rc=${diagnostic_rc[0]} tail_rc=${diagnostic_rc[1]} cap_rc=${diagnostic_rc[2]}"
''' + shared + r'''  echo "=== SECTION: getenforce ==="
  getenforce 2>&1 | head -c __SECTION_CAP__
  diagnostic_rc=("${PIPESTATUS[@]}")
  echo
  echo "getenforce_rc=${diagnostic_rc[0]} head_rc=${diagnostic_rc[1]}"
  echo "=== SECTION: dnf5_log ==="
  tail -300 /var/log/dnf5.log 2>&1 | tail -c__SECTION_CAP__
  diagnostic_rc=("${PIPESTATUS[@]}")
  echo
  echo "dnf5_log_rc=${diagnostic_rc[0]} cap_rc=${diagnostic_rc[1]}"
  echo "=== SECTION: boot_files ==="
  ls -la /boot /boot/loader/entries 2>&1 | head -c __SECTION_CAP__
  diagnostic_rc=("${PIPESTATUS[@]}")
  echo
  echo "boot_files_rc=${diagnostic_rc[0]} head_rc=${diagnostic_rc[1]}"
  echo "=== SECTION: kernel_install ==="
  journalctl -b --no-pager -o short-iso -t kernel-install -t dracut 2>&1 | tail -100 | tail -c__SECTION_CAP__
  diagnostic_rc=("${PIPESTATUS[@]}")
  echo
  echo "kernel_install_rc=${diagnostic_rc[0]} tail_rc=${diagnostic_rc[1]} cap_rc=${diagnostic_rc[2]}"
  echo "=== SECTION: baseline_state ==="
  ls -la /var/lib/avalonos 2>&1 | head -c __SECTION_CAP__
  diagnostic_rc=("${PIPESTATUS[@]}")
  echo
  echo "baseline_ls_rc=${diagnostic_rc[0]} head_rc=${diagnostic_rc[1]}"
  for diagnostic_file in /var/lib/avalonos/boot-baseline.alarm /var/lib/avalonos/boot-baseline.unreconciled; do
    if [ -L "$diagnostic_file" ]; then
      echo "file=$diagnostic_file symlink"
      ls -ld -- "$diagnostic_file" 2>&1 | head -c __SECTION_CAP__
      diagnostic_rc=("${PIPESTATUS[@]}")
      echo
      echo "baseline_file_rc=${diagnostic_rc[0]} head_rc=${diagnostic_rc[1]}"
    elif [ -f "$diagnostic_file" ]; then
      echo "file=$diagnostic_file"
      head -c __BASELINE_CAP__ -- "$diagnostic_file" 2>&1
      baseline_file_rc=$?
      echo
      echo "baseline_file_rc=$baseline_file_rc"
    elif [ -e "$diagnostic_file" ]; then
      echo "file=$diagnostic_file nonregular"
      ls -ld -- "$diagnostic_file" 2>&1 | head -c __SECTION_CAP__
      diagnostic_rc=("${PIPESTATUS[@]}")
      echo
      echo "baseline_file_rc=${diagnostic_rc[0]} head_rc=${diagnostic_rc[1]}"
    else
      echo "file=$diagnostic_file absent"
    fi
  done
''').replace("__AUSEARCH_CAP__", str(DIAG_AUSEARCH_CAP)).replace("__BASELINE_CAP__", str(DIAG_BASELINE_CAP)).replace("__SECTION_CAP__", str(DIAG_SECTION_CAP))


def build_guest_mode_script(mode: str) -> str:
    """Build the guest script that triggers avalonos-autoupdate.service and records proof."""
    if mode not in AUTOUPDATE_TARGETS:
        raise ValueError("invalid autoupdate mode: %r" % (mode,))
    return (
        "export PATH=/usr/sbin:/usr/bin\n"
        "export LC_ALL=C\n"
        "P=/mnt/aosproof; mkdir -p \"$P\"\n"
        "mount -L AOSPROOF \"$P\" || mount \"/dev/$(lsblk -rno NAME,LABEL | awk '$2==\"AOSPROOF\"{print $1; exit}')\" \"$P\"\n"
        "for _i in $(seq 1 30); do [ -f /tmp/pkexec-%s.rc ] && break; sleep 1; done\n"
        "{\n"
        "  echo \"=== SECTION: pkexec_rc ===\"\n"
        "  if [ -f /tmp/pkexec-%s.rc ]; then echo \"pkexec_rc=$(cat /tmp/pkexec-%s.rc)\"; else echo \"pkexec_rc=-1\"; fi\n"
        "  echo \"=== SECTION: pkexec_out ===\"\n"
        "  cat /tmp/pkexec-%s.out 2>&1\n"
        "  echo \"=== SECTION: pkexec_stderr ===\"\n"
        "  cat /tmp/pkexec-%s.err 2>&1 || echo stderr_read_failed\n"
        "  cat \"$P/MODE_PRE.txt\" || echo pre_snapshot_read_failed\n"
        + build_mode_snapshot("after") +
        "  if [ \"$(cat /tmp/pkexec-%s.rc 2>/dev/null)\" != 0 ]; then exit 0; fi\n"
        "  echo \"=== SECTION: boot_id_before ===\"\n"
        "  cat /proc/sys/kernel/random/boot_id\n"
        "  echo \"=== SECTION: uname_before ===\"\n"
        "  uname -r\n"
        "  echo \"=== SECTION: kernel_core_before ===\"\n"
        "  rpm -q kernel-core\n"
        "  echo \"=== SECTION: autoupdate_symlink ===\"\n"
        "  readlink %s 2>&1\n"
        "  echo \"=== SECTION: timer_enabled ===\"\n"
        "  systemctl is-enabled avalonos-autoupdate.timer 2>&1\n"
        "  echo \"=== SECTION: list_boots_before ===\"\n"
        "  journalctl --list-boots --no-pager 2>&1\n"
        "  echo \"=== SECTION: service_start ===\"\n"
        "  systemctl start avalonos-autoupdate.service 2>&1\n"
        "  echo \"service_rc=$?\"\n"
        + build_diagnostic_sections(mode=True) +
        "  echo \"=== SECTION: journal_autoupdate ===\"\n"
        "  journalctl -b -u avalonos-autoupdate --no-pager 2>&1\n"
        "  echo \"=== SECTION: boot_id_after ===\"\n"
        "  cat /proc/sys/kernel/random/boot_id\n"
        "  echo \"=== SECTION: uname_after ===\"\n"
        "  uname -r\n"
        "  echo \"=== SECTION: last_reboot_shutdown ===\"\n"
        "  last -x reboot shutdown | head\n"
        "  echo \"=== SECTION: list_boots_after ===\"\n"
        "  journalctl --list-boots --no-pager 2>&1\n"
        "  echo \"=== SECTION: list_boots_tail ===\"\n"
        "  journalctl --list-boots --no-pager | tail -3\n"
        "  echo \"=== SECTION: needs_restarting ===\"\n"
        "  /usr/bin/timeout " + str(U040_CU_TIMEOUT) + " /usr/bin/dnf5 needs-restarting -r </dev/null 2>&1\n"
        "  echo \"nr_rc=$?\"\n"
        "  echo \"=== SECTION: status_json ===\"\n"
        "  cat %s 2>&1\n"
        "  echo\n"
        "  echo \"=== SECTION: history_tail ===\"\n"
        "  tail -n 3 %s 2>&1\n"
        "  echo \"=== SECTION: kernel_core_after ===\"\n"
        "  rpm -q kernel-core\n"
        "  echo \"=== SECTION: boot_baseline ===\"\n"
        "  /usr/libexec/avalonos/boot-baseline verify 2>&1\n"
        "  echo \"baseline_rc=$?\"\n"
        "  echo \"=== SECTION: hardening_failed ===\"\n"
        "  ls -la /run/avalonos/hardening.failed 2>&1\n"
        "  echo \"hf_rc=$?\"\n"
        "  echo \"=== SECTION: notifier_journal ===\"\n"
        "  journalctl -b --no-pager _SYSTEMD_USER_UNIT=avalonos-update-center-notify.service + _SYSTEMD_USER_UNIT=avalonos-update-center-notify.path + SYSLOG_IDENTIFIER=update-center-notify 2>&1 || true\n"
        "} > \"$P/AUTOUPDATE.txt\" 2>&1\n"
        "echo DONE-AUTOUPDATE > \"$P/AUTOUPDATE.done\"\n"
        "sync\n"
        "umount \"$P\"\n"
    ) % (mode, mode, mode, mode, mode, mode, AUTOUPDATE_LINK, AUTOUPDATE_STATUS_PATH, SC_HISTORY_PATH)


def build_guest_updateall_pre_script() -> str:
    """Build the guest pre-check script that records initial boot state and stock scan."""
    return (
        "export PATH=/usr/sbin:/usr/bin\n"
        "export LC_ALL=C\n"
        "P=/mnt/aosproof; mkdir -p \"$P\"\n"
        "chown root:qa \"$P\"\n"
        "chmod 1775 \"$P\"\n"
        "if [ -f \"$P/pkexec-pty-driver.py\" ] && [ ! -L \"$P/pkexec-pty-driver.py\" ]; then\n"
        "  chmod 0644 \"$P/pkexec-pty-driver.py\"\n"
        "fi\n"
        "for pwf in UA_PLAN.pw UA_REPLAN.pw UA_APPLY.pw; do\n"
        "  if [ -f \"$P/$pwf\" ] && [ ! -L \"$P/$pwf\" ]; then\n"
        "    chown qa:qa \"$P/$pwf\"\n"
        "    chmod 0600 \"$P/$pwf\"\n"
        "  fi\n"
        "done\n"
        "{\n"
        "  cat /proc/sys/kernel/random/boot_id > \"$P/UA_BOOT_BEFORE.txt\"\n"
        "  journalctl --list-boots --no-pager > \"$P/UA_LIST_BOOTS_BEFORE.txt\" 2>&1\n"
        "  \"" + DNF_CONFIG_SCAN_BIN + "\" --diagnose > \"$P/UA_STOCK_SCAN.out\" 2>&1\n"
        "  stock_rc=$?\n"
        "  printf 'scan_rc=%s\\n' \"$stock_rc\" > \"$P/UA_STOCK_SCAN.rc\"\n"
        "  printf 'none\\n' > \"$P/UA_REMEDIATION.txt\"\n"
        "  printf 'none\\n' > \"$P/UA_FIXTURE.txt\"\n"
        "  boot_before=$(cat \"$P/UA_BOOT_BEFORE.txt\")\n"
        "  printf 'boot_before=%s\\n' \"$boot_before\"\n"
        "  printf 'initial_stock_scan_rc=%s\\n' \"$stock_rc\"\n"
        "} > \"$P/UA_PRE.txt\" 2>&1\n"
    )


def build_guest_pkexec_pty_driver() -> str:
    """Build the standalone guest-side Python 3 PTY driver for prompt-gated pkexec calls.

    Uses only Python stdlib (pty/os/select/etc.), executes pkexec via os.execve with
    an argv list (no shell), redirects stdin from the request JSON file while giving
    pkexec a fresh controlling PTY for polkit's textual agent, verifies the exact
    expected action id line and trailing 'Password:' prompt before writing the
    password once. Polkit color and other ANSI CSI/OSC sequences are stripped
    only for that match, by the same helpers the host evidence evaluator uses.
    The password is redacted from all output/transcripts. Raw transcript bytes
    are saved unchanged. The driver fails closed within bounded timeouts.
    """
    src = r'''#!/usr/bin/env python3
"""Prompt-gated PTY driver for AvalonOS update-all pkexec calls (test harness only)."""
from __future__ import annotations

import errno
import fcntl
import os
import pty
import re
import select
import signal
import stat
import sys
import termios
import time

MAX_PW_BYTES = 256
MAX_TRANSCRIPT_BYTES = 65536
ACTION_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")
KEY_RE = re.compile(r"^[a-z_]+$")
# SHARED_PROMPT_HELPERS


def sync_parent_dir(path: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    if not parent:
        return
    try:
        dfd = os.open(parent, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass
    if hasattr(os, "sync"):
        try:
            os.sync()
        except OSError:
            pass


def write_text_file(path: str, content: str, *, sync_fs: bool = False) -> None:
    data = content.encode("utf-8")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
    try:
        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write")
            written += n
        if sync_fs:
            os.fsync(fd)
    finally:
        os.close(fd)
    if sync_fs:
        sync_parent_dir(path)


def unlink_sync(path: str, *, sync_fs: bool = False) -> None:
    """Remove path. FileNotFoundError means it is already gone. Other OSError propagates."""
    try:
        os.unlink(path)
    except FileNotFoundError:
        return
    if sync_fs:
        sync_parent_dir(path)


def unlink_owned_pw(pw_path: str) -> None:
    try:
        st = os.lstat(pw_path)
    except FileNotFoundError:
        return
    if stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid():
        unlink_sync(pw_path, sync_fs=True)


def read_and_delete_pw(pw_path: str) -> str:
    fd = -1
    raw = b""
    should_unlink = False
    try:
        fd = os.open(pw_path, os.O_RDONLY | os.O_NOFOLLOW)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("pw file is not a regular file")
        if st.st_uid != os.geteuid():
            raise ValueError("pw file owner mismatch")
        should_unlink = True
        if stat.S_IMODE(st.st_mode) != 0o600:
            raise ValueError("pw file mode is not 0600")
        if st.st_size <= 0 or st.st_size > MAX_PW_BYTES + 2:
            raise ValueError("pw file size out of bounds")
        chunks = []
        total = 0
        while total <= MAX_PW_BYTES + 2:
            chunk = os.read(fd, 512)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        raw = b"".join(chunks)
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if should_unlink:
            # Removal failure must propagate so the caller does not submit.
            try:
                unlink_sync(pw_path, sync_fs=True)
            except OSError:
                raw = b""
                raise
    text = raw.decode("utf-8").rstrip("\r\n")
    if not text or len(text.encode("utf-8")) > MAX_PW_BYTES or "\n" in text or "\r" in text or "\x00" in text:
        raise ValueError("invalid password content")
    return text


def redact_bytes(data: bytes, secret: str) -> bytes:
    if not secret:
        return data
    sb = secret.encode("utf-8")
    return data.replace(sb, b"[REDACTED]") if sb in data else data


def redact_text(text: str, secret: str) -> str:
    if secret and secret in text:
        return text.replace(secret, "[REDACTED]")
    return text


def status_to_rc(status: int) -> int:
    if os.WIFEXITED(status):
        return os.WEXITSTATUS(status)
    if os.WIFSIGNALED(status):
        return 128 + os.WTERMSIG(status)
    return 1


def write_all_fd(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(view):
        try:
            n = os.write(fd, view[written:])
        except OSError as exc:
            if exc.errno == errno.EINTR:
                continue
            raise
        if n <= 0:
            raise OSError("short write on pty")
        written += n


def append_bounded(buf: bytearray, chunk: bytes, current_total: int) -> bool:
    rem = MAX_TRANSCRIPT_BYTES - current_total
    if rem > 0:
        buf.extend(chunk[:rem])
    return len(chunk) > rem


def drain_master(master_fd: int, buf: bytearray, existing_len: int, max_wait: float = 0.25) -> bool:
    truncated = False
    deadline = time.monotonic() + max_wait
    while time.monotonic() < deadline:
        rem = max(0.0, deadline - time.monotonic())
        try:
            r, _, _ = select.select([master_fd], [], [], min(0.05, rem))
        except OSError:
            break
        if not r:
            break
        try:
            chunk = os.read(master_fd, 4096)
        except OSError as exc:
            if exc.errno == errno.EINTR:
                continue
            break
        if not chunk:
            break
        if append_bounded(buf, chunk, existing_len + len(buf)):
            truncated = True
    return truncated


def terminate_child(pid: int, master_fd: int | None, slave_fd: int | None) -> tuple[int | None, int | None]:
    if master_fd is not None:
        try:
            os.write(master_fd, b"\x03")
        except OSError:
            pass
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(pid, sig)
        except OSError:
            try:
                os.kill(pid, sig)
            except OSError:
                pass
        wait_until = time.monotonic() + (3.0 if sig == signal.SIGTERM else 2.0)
        while time.monotonic() < wait_until:
            try:
                wpid, _ = os.waitpid(pid, os.WNOHANG)
                if wpid == pid:
                    return master_fd, slave_fd
            except ChildProcessError:
                return master_fd, slave_fd
            time.sleep(0.05)
        if sig == signal.SIGTERM:
            if slave_fd is not None:
                try:
                    os.close(slave_fd)
                except OSError:
                    pass
                slave_fd = None
            if master_fd is not None:
                try:
                    os.close(master_fd)
                except OSError:
                    pass
                master_fd = None
    return master_fd, slave_fd


def parse_args(argv: list[str]) -> tuple[dict[str, object], list[str]]:
    if "--" not in argv:
        raise ValueError("missing -- command separator")
    sep = argv.index("--")
    opt_args = argv[:sep]
    cmd_argv = argv[sep + 1:]
    if not cmd_argv or not cmd_argv[0].startswith("/"):
        raise ValueError("command must start with fixed absolute path")
    opts: dict[str, object] = {
        "prompt_timeout": 60.0,
        "ack_timeout": 30.0,
        "exec_timeout": 750.0,
        "wait_ack": False,
    }
    i = 0
    value_flags = {
        "--action-id": "action_id",
        "--pw-file": "pw_file",
        "--req-file": "req_file",
        "--out-file": "out_file",
        "--err-file": "err_file",
        "--waiting-file": "waiting_file",
        "--noprompt-file": "noprompt_file",
        "--prompt-file": "prompt_file",
        "--prompt-key": "prompt_key",
        "--transcript-file": "transcript_file",
        "--prompt-timeout": "prompt_timeout",
        "--ack-timeout": "ack_timeout",
        "--exec-timeout": "exec_timeout",
    }
    while i < len(opt_args):
        tok = opt_args[i]
        if tok == "--wait-ack":
            opts["wait_ack"] = True
            i += 1
        elif tok in value_flags:
            if i + 1 >= len(opt_args):
                raise ValueError("missing value for " + tok)
            key = value_flags[tok]
            val = opt_args[i + 1]
            if key in ("prompt_timeout", "ack_timeout", "exec_timeout"):
                fval = float(val)
                if fval <= 0.0 or fval > 7200.0:
                    raise ValueError("timeout out of bounds: " + key)
                opts[key] = fval
            else:
                opts[key] = val
            i += 2
        else:
            raise ValueError("unknown option: " + tok)
    required = (
        "action_id", "pw_file", "req_file", "out_file", "err_file",
        "waiting_file", "noprompt_file", "prompt_file", "prompt_key", "transcript_file",
    )
    for req in required:
        if req not in opts or not isinstance(opts[req], str) or not opts[req]:
            raise ValueError("missing required option: " + req)
    if not ACTION_ID_RE.fullmatch(str(opts["action_id"])):
        raise ValueError("invalid action_id")
    if not KEY_RE.fullmatch(str(opts["prompt_key"])):
        raise ValueError("invalid prompt_key")
    return opts, cmd_argv


def main(argv: list[str]) -> int:
    try:
        opts, cmd_argv = parse_args(argv)
    except ValueError as exc:
        sys.stderr.write("pkexec-pty-driver: %s\n" % exc)
        return 2

    action_id = str(opts["action_id"])
    pw_file = str(opts["pw_file"])
    req_file = str(opts["req_file"])
    out_file = str(opts["out_file"])
    err_file = str(opts["err_file"])
    waiting_file = str(opts["waiting_file"])
    noprompt_file = str(opts["noprompt_file"])
    prompt_file = str(opts["prompt_file"])
    prompt_key = str(opts["prompt_key"])
    transcript_file = str(opts["transcript_file"])
    prompt_timeout = float(opts["prompt_timeout"])
    ack_timeout = float(opts["ack_timeout"])
    exec_timeout = float(opts["exec_timeout"])
    wait_ack = bool(opts["wait_ack"])

    pw = ""
    report_success = False
    master_fd: int | None = None
    slave_fd: int | None = None
    pid: int | None = None
    pre_bytes = bytearray()
    post_bytes = bytearray()
    truncated = False

    def record_failure(state: str, note: str = "") -> None:
        try:
            unlink_sync(waiting_file, sync_fs=True)
        except OSError as exc:
            extra = "unlink_error: %s" % type(exc).__name__
            note = (note + "\n" + extra) if note else extra
        write_text_file(noprompt_file, "NO_PROMPT\n", sync_fs=True)
        write_text_file(prompt_file, "%s=%s\n" % (prompt_key, state), sync_fs=True)
        raw = bytes(pre_bytes) + bytes(post_bytes)
        txt = redact_text(redact_bytes(raw, pw).decode("utf-8", errors="replace"), pw)
        if truncated:
            txt += "\n[TRUNCATED]\n"
        if note:
            if txt and not txt.endswith("\n"):
                txt += "\n"
            txt += note + "\n"
        write_text_file(transcript_file, txt, sync_fs=True)

    try:
        unlink_sync(waiting_file)
        unlink_sync(noprompt_file)

        try:
            pw = read_and_delete_pw(pw_file)
        except (OSError, ValueError):
            record_failure("pw_file_error", "driver_error: pw_file_error")
            return 2

        try:
            req_st = os.lstat(req_file)
            if not stat.S_ISREG(req_st.st_mode):
                raise ValueError("req file not regular")
        except (OSError, ValueError):
            record_failure("req_file_error", "driver_error: req_file_error")
            return 2

        master_fd, slave_fd = pty.openpty()
        pid = os.fork()
        if pid == 0:
            try:
                os.close(master_fd)
                os.setsid()
                fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)
                fd0 = os.open(req_file, os.O_RDONLY | os.O_NOFOLLOW)
                if not stat.S_ISREG(os.fstat(fd0).st_mode):
                    os._exit(126)
                fd1 = os.open(out_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
                fd2 = os.open(err_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
                os.dup2(fd0, 0)
                os.dup2(fd1, 1)
                os.dup2(fd2, 2)
                for extra_fd in (fd0, fd1, fd2, slave_fd):
                    if extra_fd > 2:
                        os.close(extra_fd)
                clean_env = {"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"}
                os.execve(cmd_argv[0], cmd_argv, clean_env)
            except OSError:
                try:
                    os.write(2, b"pkexec-pty-driver: exec failed\n")
                except OSError:
                    pass
                os._exit(127)

        # Phase 1: wait for exact action id line + trailing Password: prompt.
        prompt_deadline = time.monotonic() + prompt_timeout
        prompt_ready = False
        while time.monotonic() < prompt_deadline:
            rem = min(0.25, max(0.0, prompt_deadline - time.monotonic()))
            try:
                r, _, _ = select.select([master_fd], [], [], rem)
            except OSError as exc:
                if exc.errno == errno.EINTR:
                    continue
                raise
            if master_fd in r:
                try:
                    chunk = os.read(master_fd, 4096)
                except OSError as exc:
                    if exc.errno == errno.EINTR:
                        continue
                    chunk = b""
                if chunk:
                    if append_bounded(pre_bytes, chunk, len(pre_bytes)):
                        truncated = True
                    safe_chunk = redact_text(redact_bytes(chunk, pw).decode("utf-8", errors="replace"), pw)
                    sys.stdout.write(safe_chunk)
                    sys.stdout.flush()
                    pre_text = pre_bytes.decode("utf-8", errors="replace")
                    state = check_prompt(pre_text, action_id)
                    if state == "ready":
                        prompt_ready = True
                        break
                    if state in ("wrong_action", "auth_ended"):
                        master_fd, slave_fd = terminate_child(pid, master_fd, slave_fd)
                        pid = None
                        record_failure(state, "driver_error: " + state)
                        return 125
            wpid, _ = os.waitpid(pid, os.WNOHANG)
            if wpid == pid:
                pid = None
                if slave_fd is not None:
                    os.close(slave_fd)
                    slave_fd = None
                if drain_master(master_fd, pre_bytes, len(pre_bytes)):
                    truncated = True
                record_failure("no_prompt", "driver_error: child exited before prompt")
                return 126

        if not prompt_ready:
            master_fd, slave_fd = terminate_child(pid, master_fd, slave_fd)
            pid = None
            if master_fd is not None and slave_fd is not None:
                os.close(slave_fd)
                slave_fd = None
                if drain_master(master_fd, pre_bytes, len(pre_bytes)):
                    truncated = True
            record_failure("prompt_timeout", "driver_error: prompt not seen within %ds" % int(prompt_timeout))
            return 124

        # Phase 2: write .waiting marker only after exact prompt seen, hold for
        # host screendump ack if requested, then remove .waiting right before writing pw.
        if wait_ack and os.isatty(0):
            try:
                termios.tcflush(0, termios.TCIFLUSH)
            except termios.error:
                pass
        write_text_file(waiting_file, "WAITING\n", sync_fs=True)

        if wait_ack:
            ack_deadline = time.monotonic() + ack_timeout
            acked = False
            while time.monotonic() < ack_deadline:
                rem = min(0.25, max(0.0, ack_deadline - time.monotonic()))
                try:
                    r, _, _ = select.select([master_fd, 0], [], [], rem)
                except OSError as exc:
                    if exc.errno == errno.EINTR:
                        continue
                    raise
                if master_fd in r:
                    try:
                        chunk = os.read(master_fd, 4096)
                    except OSError as exc:
                        if exc.errno == errno.EINTR:
                            continue
                        chunk = b""
                    if chunk:
                        if append_bounded(pre_bytes, chunk, len(pre_bytes)):
                            truncated = True
                    pre_text = pre_bytes.decode("utf-8", errors="replace")
                    if check_prompt(pre_text, action_id) != "ready":
                        master_fd, slave_fd = terminate_child(pid, master_fd, slave_fd)
                        pid = None
                        record_failure("prompt_lost", "driver_error: prompt changed while waiting")
                        return 125
                wpid, _ = os.waitpid(pid, os.WNOHANG)
                if wpid == pid:
                    pid = None
                    if slave_fd is not None:
                        os.close(slave_fd)
                        slave_fd = None
                    if drain_master(master_fd, pre_bytes, len(pre_bytes)):
                        truncated = True
                    record_failure("prompt_closed", "driver_error: child exited while waiting")
                    return 125
                if 0 in r:
                    try:
                        ack_bytes = os.read(0, 64)
                    except OSError as exc:
                        if exc.errno == errno.EINTR:
                            continue
                        ack_bytes = b""
                    if ack_bytes == b"":
                        master_fd, slave_fd = terminate_child(pid, master_fd, slave_fd)
                        pid = None
                        record_failure("ack_eof", "driver_error: stdin closed before host ack")
                        return 124
                    if b"\n" in ack_bytes or b"\r" in ack_bytes:
                        acked = True
                        break
            if not acked:
                master_fd, slave_fd = terminate_child(pid, master_fd, slave_fd)
                pid = None
                record_failure("ack_timeout", "driver_error: host screendump ack timed out")
                return 124

        # Final re-verification immediately before removing .waiting and sending pw.
        wpid, _ = os.waitpid(pid, os.WNOHANG)
        if wpid == pid:
            pid = None
            if slave_fd is not None:
                os.close(slave_fd)
                slave_fd = None
            if drain_master(master_fd, pre_bytes, len(pre_bytes)):
                truncated = True
            record_failure("prompt_closed", "driver_error: child exited before password write")
            return 125
        r0, _, _ = select.select([master_fd], [], [], 0.0)
        if master_fd in r0:
            try:
                extra = os.read(master_fd, 4096)
            except OSError:
                extra = b""
            if extra:
                if append_bounded(pre_bytes, extra, len(pre_bytes)):
                    truncated = True
            if check_prompt(pre_bytes.decode("utf-8", errors="replace"), action_id) != "ready":
                master_fd, slave_fd = terminate_child(pid, master_fd, slave_fd)
                pid = None
                record_failure("prompt_lost", "driver_error: prompt lost right before password write")
                return 125

        unlink_sync(waiting_file, sync_fs=True)
        write_all_fd(master_fd, (pw + "\n").encode("utf-8"))

        # Phase 3: read PTY output until child exits (bounded time, bounded output).
        exec_deadline = time.monotonic() + exec_timeout
        exit_rc: int | None = None
        while time.monotonic() < exec_deadline:
            rem = min(0.25, max(0.0, exec_deadline - time.monotonic()))
            try:
                r, _, _ = select.select([master_fd], [], [], rem)
            except OSError as exc:
                if exc.errno == errno.EINTR:
                    continue
                raise
            if master_fd in r:
                try:
                    chunk = os.read(master_fd, 4096)
                except OSError as exc:
                    if exc.errno == errno.EINTR:
                        continue
                    chunk = b""
                if chunk:
                    if append_bounded(post_bytes, chunk, len(pre_bytes) + len(post_bytes)):
                        truncated = True
            wpid, status = os.waitpid(pid, os.WNOHANG)
            if wpid == pid:
                pid = None
                exit_rc = status_to_rc(status)
                if slave_fd is not None:
                    os.close(slave_fd)
                    slave_fd = None
                if drain_master(master_fd, post_bytes, len(pre_bytes)):
                    truncated = True
                break

        if exit_rc is None:
            master_fd, slave_fd = terminate_child(pid, master_fd, slave_fd)
            pid = None
            record_failure("exec_timeout", "driver_error: pkexec exceeded %ds" % int(exec_timeout))
            return 124

        safe_post = redact_text(redact_bytes(bytes(post_bytes), pw).decode("utf-8", errors="replace"), pw)
        if safe_post:
            sys.stdout.write(safe_post)
            sys.stdout.flush()

        full_raw = bytes(pre_bytes) + bytes(post_bytes)
        full_text = redact_text(redact_bytes(full_raw, pw).decode("utf-8", errors="replace"), pw)
        if truncated:
            full_text += "\n[TRUNCATED]\n"
        write_text_file(prompt_file, "%s=prompt_seen\n" % prompt_key, sync_fs=True)
        write_text_file(transcript_file, full_text, sync_fs=True)
        report_success = True
        return exit_rc
    except Exception as exc:
        if pid is not None:
            master_fd, slave_fd = terminate_child(pid, master_fd, slave_fd)
            pid = None
        try:
            record_failure("driver_error", "driver_error: %s" % type(exc).__name__)
        except OSError:
            pass
        return 2
    finally:
        pw = ""
        pw_unlink_failed = False
        try:
            unlink_sync(waiting_file, sync_fs=True)
        except OSError as exc:
            sys.stderr.write("pkexec-pty-driver: waiting-file unlink failed: %s\n" % type(exc).__name__)
        try:
            unlink_owned_pw(pw_file)
        except OSError as exc:
            pw_unlink_failed = True
            sys.stderr.write("pkexec-pty-driver: password unlink failed: %s\n" % type(exc).__name__)
        if slave_fd is not None:
            try:
                os.close(slave_fd)
            except OSError:
                pass
        if master_fd is not None:
            try:
                os.close(master_fd)
            except OSError:
                pass
        # A password file that is still present on the success path must not
        # be reported as success. An already-failing path keeps its return code.
        if pw_unlink_failed and report_success:
            raise OSError("password unlink failed")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
'''
    marker = "# SHARED_PROMPT_HELPERS\n"
    if src.count(marker) != 1:
        raise RuntimeError("pkexec pty driver missing shared helper marker")
    helpers = (
        _allowlisted_ansi_re,
        _core_is_printable_ascii,
        _ansi_wrapper_is_allowlisted,
        _match_allowlisted_ansi,
        normalize_transcript_line,
        _strip_edge_ansi,
        transcript_line_is_tainted,
        polkit_banner_action,
        polkit_line_is_auth_end,
        polkit_line_is_password_prompt,
        split_transcript_lines,
        _strip_incomplete_ansi_tail,
        check_prompt,
    )
    helper_src = "\n".join(inspect.getsource(fn).rstrip() for fn in helpers) + "\n"
    return src.replace(marker, helper_src, 1)


def _build_pkexec_pty_invocation(
    marker: str,
    prompt_key: str,
    rc_var: str,
    req_name: str,
    out_name: str,
    err_name: str,
    verb: str,
    exec_timeout: int,
    indent: str = "",
) -> str:
    """Generate the non-root shell invocation of pkexec-pty-driver.py for a single update_all call."""
    if not isinstance(marker, str) or not MARKER_NAME_RE.fullmatch(marker):
        raise ValueError("invalid marker name")
    if not re.fullmatch(r"[a-z_]+", prompt_key) or not re.fullmatch(r"[a-z_]+", rc_var):
        raise ValueError("invalid shell identifier")
    for fname in (req_name, out_name, err_name):
        if not PROOF_NAME_RE.fullmatch(fname):
            raise ValueError("invalid proof filename: %r" % (fname,))
    if verb not in ("update-all-plan", "update-all"):
        raise ValueError("invalid sc-update-all verb: %r" % (verb,))
    lines = [
        "/usr/bin/python3 \"$P/pkexec-pty-driver.py\" \\",
        "  --action-id \"" + UPDATEALL_POLKIT_ACTION + "\" \\",
        "  --pw-file \"$P/%s.pw\" \\" % marker,
        "  --req-file \"$P/%s\" \\" % req_name,
        "  --out-file \"$P/%s\" \\" % out_name,
        "  --err-file \"$P/%s\" \\" % err_name,
        "  --waiting-file \"$P/%s.waiting\" \\" % marker,
        "  --noprompt-file \"$P/%s.noprompt\" \\" % marker,
        "  --prompt-file \"$P/%s.prompt\" \\" % marker,
        "  --prompt-key \"%s\" \\" % prompt_key,
        "  --transcript-file \"$P/%s.transcript\" \\" % marker,
        "  --prompt-timeout %d \\" % UPDATEALL_PKEXEC_PROMPT_TIMEOUT,
        "  --ack-timeout %d \\" % UPDATEALL_PKEXEC_ACK_TIMEOUT,
        "  --exec-timeout %d \\" % exec_timeout,
        "  --wait-ack \\",
        "  -- /usr/bin/pkexec \"" + SC_UPDATE_ALL_BIN + "\" " + verb,
        "%s=$?" % rc_var,
    ]
    return "".join(indent + ln + "\n" for ln in lines)


def build_guest_updateall_plan_script(marker: str = "UA_PLAN") -> str:
    """Build the non-root guest script that invokes pkexec sc-update-all update-all-plan via PTY driver."""
    if marker not in ("UA_PLAN", "UA_REPLAN"):
        raise ValueError("invalid update-all plan marker")
    prompt_key = "replan_prompt_state" if marker == "UA_REPLAN" else "plan_prompt_state"
    return (
        "export PATH=/usr/sbin:/usr/bin\n"
        "export LC_ALL=C\n"
        "P=/mnt/aosproof; mkdir -p \"$P\"\n"
        "rm -f \"$P/%s.waiting\" \"$P/%s.noprompt\" \"$P/%s.prompt\" \"$P/%s.transcript\"\n"
        % (marker, marker, marker, marker)
        + "printf '{}' > \"$P/UA_PLAN_EMPTY.json\"\n"
        + _build_pkexec_pty_invocation(
            marker, prompt_key, "plan_rc",
            "UA_PLAN_EMPTY.json", "UA_PLAN.out", "UA_PLAN.err",
            "update-all-plan", UPDATEALL_PLAN_EXEC_TIMEOUT,
        )
        + "printf 'plan_rc=%s\\n' \"$plan_rc\" > \"$P/UA_PLAN.rc\" || exit 1\n"
        + "sync || exit 1\n"
    )


def build_guest_updateall_remediate_script() -> str:
    """Build the test-only root script that makes one harmless update available when the plan is empty."""
    return (
        "export PATH=/usr/sbin:/usr/bin\n"
        "export LC_ALL=C\n"
        "P=/mnt/aosproof; mkdir -p \"$P\"\n"
        "remed_rc=1\n"
        "{\n"
        "  stock_rc=\"\"\n"
        "  if [ -f \"$P/UA_STOCK_SCAN.rc\" ]; then\n"
        "    stock_rc=$(/usr/bin/sed -n 's/^scan_rc=\\([0-9][0-9]*\\)$/\\1/p' \"$P/UA_STOCK_SCAN.rc\" | /usr/bin/head -n 1)\n"
        "  fi\n"
        "  if [ \"$stock_rc\" != \"0\" ] && [ \"$stock_rc\" != \"1\" ]; then\n"
        "    msg=\"REFUSED: initial stock dnf-config-scan rc=${stock_rc:-missing} is not 0 or 1\"\n"
        "    printf '%s\\n' \"$msg\" > \"$P/UA_REMEDIATION.txt\"\n"
        "    printf '%s\\n' \"$msg\"\n"
        "    exit 1\n"
        "  fi\n"
        "  /usr/bin/python3 - \"$P/UA_REMEDIATION.txt\" <<'PYEOF'\n"
        "import fnmatch\n"
        "import subprocess\n"
        "import sys\n"
        "import time\n"
        "\n"
        "out_path = sys.argv[1]\n"
        "env = {\"PATH\": \"/usr/sbin:/usr/bin\", \"LC_ALL\": \"C\"}\n"
        + ("overall_budget = %d.0\n" % UPDATEALL_REMED_OVERALL_TIMEOUT)
        + "deadline = time.monotonic() + overall_budget\n"
        "timed_out = False\n"
        "preferred = [\n"
        "    \"tzdata\", \"nano\", \"less\", \"file\", \"which\", \"diffutils\",\n"
        "    \"sed\", \"grep\", \"gzip\", \"tar\", \"curl\", \"vim-minimal\",\n"
        "    \"tree\", \"man-db\", \"words\", \"bc\", \"ed\", \"hostname\", \"findutils\",\n"
        "]\n"
        "excluded = (\n"
        "    \"kernel*\", \"avalonos*\", \"systemd*\", \"glibc*\", \"dnf*\", \"libdnf*\",\n"
        "    \"rpm*\", \"polkit*\", \"sudo*\", \"pam*\", \"grub*\", \"shim*\", \"selinux*\",\n"
        "    \"openssl*\", \"bash\", \"coreutils*\", \"filesystem\", \"setup\", \"flatpak*\",\n"
        "    \"greetd*\", \"python3*\", \"dbus*\", \"util-linux*\", \"shadow-utils*\",\n"
        "    \"authselect*\", \"openssh*\", \"NetworkManager*\", \"ca-certificates*\",\n"
        ")\n"
        "\n"
        "def remaining():\n"
        "    return max(0.0, deadline - time.monotonic())\n"
        "\n"
        "def run(argv, max_timeout=180.0, *, allow_grace=False):\n"
        "    global timed_out\n"
        "    rem = remaining()\n"
        "    if not allow_grace:\n"
        "        if rem < 1.0:\n"
        "            timed_out = True\n"
        "            return None\n"
        "        eff = min(float(max_timeout), rem)\n"
        "    else:\n"
        "        eff = min(float(max_timeout), max(rem, 15.0))\n"
        "    try:\n"
        "        return subprocess.run(argv, env=env, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=eff, check=False)\n"
        "    except subprocess.TimeoutExpired:\n"
        "        if remaining() < 1.0:\n"
        "            timed_out = True\n"
        "        return None\n"
        "\n"
        "def installed_nevra(pkg, *, allow_grace=False):\n"
        "    p = run([\"/usr/bin/rpm\", \"-q\", \"--\", pkg], max_timeout=30.0, allow_grace=allow_grace)\n"
        "    if p is None or p.returncode != 0:\n"
        "        return None\n"
        "    lines = [ln.strip() for ln in p.stdout.splitlines() if ln.strip()]\n"
        "    return lines[0] if len(lines) == 1 else None\n"
        "\n"
        "def try_downgrade(pkg):\n"
        "    global timed_out\n"
        "    if remaining() < 15.0:\n"
        "        timed_out = True\n"
        "        return None\n"
        "    before = installed_nevra(pkg)\n"
        "    if not before:\n"
        "        return None\n"
        "    if remaining() < 15.0:\n"
        "        timed_out = True\n"
        "        return None\n"
        "    p = run([\n"
        "        \"/usr/bin/dnf5\", \"-y\",\n"
        "        \"--setopt=skip_if_unavailable=0\",\n"
        "        \"--setopt=avalonos.skip_if_unavailable=0\",\n"
        "        \"--setopt=sslverify=1\",\n"
        "        \"downgrade\", \"--\", pkg,\n"
        "    ], max_timeout=180.0)\n"
        "    if p is None or p.returncode != 0:\n"
        "        return None\n"
        "    after = installed_nevra(pkg, allow_grace=True)\n"
        "    if after and after != before:\n"
        "        return \"TEST-ONLY empty-plan remediation: downgraded %s from %s to %s\" % (pkg, before, after)\n"
        "    return None\n"
        "\n"
        "def build_fallback_candidates():\n"
        "    global timed_out\n"
        "    if remaining() < 20.0:\n"
        "        timed_out = True\n"
        "        return []\n"
        "    inst = run([\"/usr/bin/dnf5\", \"repoquery\", \"--installed\", \"--queryformat=%{name}\\t%{from_repo}\\n\"], max_timeout=90.0)\n"
        "    if inst is None or inst.returncode != 0:\n"
        "        return []\n"
        "    from_updates = set()\n"
        "    for ln in inst.stdout.splitlines():\n"
        "        parts = ln.strip().split(\"\\t\")\n"
        "        if len(parts) == 2 and parts[1] == \"updates\":\n"
        "            from_updates.add(parts[0])\n"
        "    if not from_updates:\n"
        "        return []\n"
        "    if remaining() < 20.0:\n"
        "        timed_out = True\n"
        "        return []\n"
        "    avail = run([\"/usr/bin/dnf5\", \"repoquery\", \"--available\", \"--repo=fedora\", \"--queryformat=%{name}\\n\"], max_timeout=90.0)\n"
        "    if avail is None or avail.returncode != 0:\n"
        "        return []\n"
        "    in_fedora = {ln.strip() for ln in avail.stdout.splitlines() if ln.strip()}\n"
        "    cands = sorted(from_updates & in_fedora)\n"
        "    safe = [c for c in cands if c not in preferred and not any(fnmatch.fnmatch(c, pat) for pat in excluded)]\n"
        "    return safe[:10]\n"
        "\n"
        "result = None\n"
        "for pkg in preferred:\n"
        "    if remaining() < 15.0:\n"
        "        timed_out = True\n"
        "        break\n"
        "    result = try_downgrade(pkg)\n"
        "    if result:\n"
        "        break\n"
        "\n"
        "if not result and not timed_out:\n"
        "    for pkg in build_fallback_candidates():\n"
        "        if remaining() < 15.0:\n"
        "            timed_out = True\n"
        "            break\n"
        "        result = try_downgrade(pkg)\n"
        "        if result:\n"
        "            break\n"
        "\n"
        "if result:\n"
        "    msg = result\n"
        "elif timed_out:\n"
        "    msg = \"FAILED: remediation exceeded %ds overall deadline\" % int(overall_budget)\n"
        "else:\n"
        "    msg = \"FAILED: no downgradable package found in configured repos\"\n"
        "with open(out_path, \"w\", encoding=\"utf-8\") as fh:\n"
        "    fh.write(msg + \"\\n\")\n"
        "print(msg)\n"
        "if not result:\n"
        "    sys.exit(1)\n"
        "PYEOF\n"
        "  remed_rc=$?\n"
        "} > \"$P/UA_REMED.txt\" 2>&1\n"
        "exit \"$remed_rc\"\n"
    )


def build_guest_updateall_prepare_apply_script() -> str:
    """Build the root script that validates the plan, extracts the request JSON, and applies a WARN fixture only if needed."""
    return (
        "export PATH=/usr/sbin:/usr/bin\n"
        "export LC_ALL=C\n"
        "P=/mnt/aosproof; mkdir -p \"$P\"\n"
        "{\n"
        "  /usr/bin/python3 - \"$P/UA_PLAN.out\" \"$P/UA_PLAN_REQ.json\" \"$P/UA_PLAN_PKGS.txt\" <<'PYEOF'\n"
        "import json, sys\n"
        "src, dst_req, dst_pkgs = sys.argv[1], sys.argv[2], sys.argv[3]\n"
        "try:\n"
        "    with open(src, 'r', encoding='utf-8') as fh:\n"
        "        raw = fh.read(65537)\n"
        "    if len(raw.encode('utf-8')) > 65536:\n"
        "        raise ValueError('plan_json exceeded 65536 bytes')\n"
        "    obj = json.loads(raw)\n"
        "    if not (isinstance(obj, dict) and obj.get('type') == 'result' and obj.get('ok') is True and obj.get('code') == 'ok'):\n"
        "        raise ValueError('plan result not ok')\n"
        "    detail = obj.get('detail')\n"
        "    if not (isinstance(detail, dict) and isinstance(detail.get('rpm'), list) and isinstance(detail.get('flatpak'), list)):\n"
        "        raise ValueError('invalid plan detail')\n"
        "    if not (detail['rpm'] or detail['flatpak']):\n"
        "        raise ValueError('empty plan')\n"
        "    with open(dst_req, 'w', encoding='utf-8') as out:\n"
        "        json.dump(detail, out, separators=(',', ':'))\n"
        "    lines = []\n"
        "    for item in detail['rpm']:\n"
        "        if isinstance(item, dict):\n"
        "            lines.append('rpm %s %s %s' % (item.get('action', ''), item.get('nevra', ''), item.get('repo', '')))\n"
        "    for item in detail['flatpak']:\n"
        "        if isinstance(item, dict):\n"
        "            lines.append('flatpak %s %s' % (item.get('ref', ''), item.get('remote', '')))\n"
        "    with open(dst_pkgs, 'w', encoding='utf-8') as out:\n"
        "        out.write('\\n'.join(lines) + '\\n')\n"
        "except Exception as exc:\n"
        "    with open(dst_pkgs, 'w', encoding='utf-8') as out:\n"
        "        out.write('plan_extract_error: %s\\n' % type(exc).__name__)\n"
        "    sys.exit(1)\n"
        "PYEOF\n"
        "  extract_rc=$?\n"
        "  printf 'extract_rc=%s\\n' \"$extract_rc\" > \"$P/UA_PLAN_EXTRACT.rc\"\n"
        "  if [ \"$extract_rc\" -eq 0 ]; then\n"
        "    chown qa:qa \"$P/UA_PLAN_REQ.json\"\n"
        "    chmod 0644 \"$P/UA_PLAN_REQ.json\"\n"
        "  fi\n"
        "  stock_rc=\"\"\n"
        "  if [ -f \"$P/UA_STOCK_SCAN.rc\" ]; then\n"
        "    stock_rc=$(/usr/bin/sed -n 's/^scan_rc=\\([0-9][0-9]*\\)$/\\1/p' \"$P/UA_STOCK_SCAN.rc\" | /usr/bin/head -n 1)\n"
        "  fi\n"
        "  \"" + DNF_CONFIG_SCAN_BIN + "\" --diagnose > \"$P/UA_PRE_APPLY_SCAN.out\" 2>&1\n"
        "  pre_apply_rc=$?\n"
        "  printf 'scan_rc=%s\\n' \"$pre_apply_rc\" > \"$P/UA_PRE_APPLY_SCAN.rc\"\n"
        "  FIXTURE_FILE=\"" + UPDATEALL_WARN_FIXTURE_PATH + "\"\n"
        "  if [ \"$stock_rc\" = \"1\" ] && [ \"$pre_apply_rc\" -eq 1 ]; then\n"
        "    printf 'none\\n' > \"$P/UA_FIXTURE.txt\"\n"
        "    cp \"$P/UA_PRE_APPLY_SCAN.out\" \"$P/UA_SCAN.out\"\n"
        "    printf 'scan_rc=%s\\n' \"$pre_apply_rc\" > \"$P/UA_SCAN.rc\"\n"
        "  elif [ \"$stock_rc\" = \"0\" ] && [ \"$pre_apply_rc\" -eq 0 ]; then\n"
        "    mkdir -p -m 0755 /etc/dnf/repos.override.d\n"
        "    printf '[avalonos-proof-warn-fixture]\\nenabled=0\\n' > \"$FIXTURE_FILE\"\n"
        "    chown root:root \"$FIXTURE_FILE\"\n"
        "    chmod 0644 \"$FIXTURE_FILE\"\n"
        "    printf '%s\\n' \"" + UPDATEALL_FIXTURE_HEADER + "\" > \"$P/UA_FIXTURE.txt\"\n"
        "    \"" + DNF_CONFIG_SCAN_BIN + "\" --diagnose > \"$P/UA_SCAN.out\" 2>&1\n"
        "    scan_rc=$?\n"
        "    printf 'scan_rc=%s\\n' \"$scan_rc\" > \"$P/UA_SCAN.rc\"\n"
        "  else\n"
        "    printf 'none\\n' > \"$P/UA_FIXTURE.txt\"\n"
        "    cp \"$P/UA_PRE_APPLY_SCAN.out\" \"$P/UA_SCAN.out\"\n"
        "    printf 'scan_rc=%s\\n' \"$pre_apply_rc\" > \"$P/UA_SCAN.rc\"\n"
        "  fi\n"
        "  if [ -f \"" + SC_HISTORY_PATH + "\" ]; then\n"
        "    if ! hist_before=$(/usr/bin/awk 'END{print NR+0}' \"" + SC_HISTORY_PATH + "\"); then hist_before=-1; fi\n"
        "  else\n"
        "    hist_before=0\n"
        "  fi\n"
        "  printf 'history_count_before=%s\\n' \"${hist_before:--1}\" > \"$P/UA_HISTORY_BEFORE.count\"\n"
        "  printf 'extract_rc=%s stock_rc=%s pre_apply_rc=%s hist_before=%s\\n' \"$extract_rc\" \"${stock_rc:-missing}\" \"$pre_apply_rc\" \"$hist_before\"\n"
        "} > \"$P/UA_PREP_APPLY.txt\" 2>&1\n"
    )


def build_guest_updateall_apply_script(marker: str = "UA_APPLY") -> str:
    """Build the non-root guest script that invokes pkexec sc-update-all update-all via PTY driver."""
    if marker != "UA_APPLY":
        raise ValueError("invalid update-all apply marker")
    return (
        "export PATH=/usr/sbin:/usr/bin\n"
        "export LC_ALL=C\n"
        "P=/mnt/aosproof; mkdir -p \"$P\"\n"
        "rm -f \"$P/UA_APPLY.waiting\" \"$P/UA_APPLY.noprompt\" \"$P/UA_APPLY.prompt\" \"$P/UA_APPLY.transcript\"\n"
        "if [ -f \"$P/UA_PLAN_REQ.json\" ]; then\n"
        + _build_pkexec_pty_invocation(
            "UA_APPLY", "apply_prompt_state", "update_rc",
            "UA_PLAN_REQ.json", "UA_APPLY.out", "UA_APPLY.err",
            "update-all", UPDATEALL_APPLY_EXEC_TIMEOUT, indent="  ",
        )
        + "else\n"
        "  rm -f \"$P/UA_APPLY.pw\"\n"
        "  printf 'NO_PROMPT\\n' > \"$P/UA_APPLY.noprompt\"\n"
        "  /usr/bin/sync\n"
        "  printf 'apply_prompt_state=missing_plan\\n' > \"$P/UA_APPLY.prompt\"\n"
        "  printf 'missing UA_PLAN_REQ.json\\n' > \"$P/UA_APPLY.err\"\n"
        "  printf 'driver_error: missing_plan\\n' > \"$P/UA_APPLY.transcript\"\n"
        "  update_rc=2\n"
        "fi\n"
        "printf 'update_rc=%s\\n' \"$update_rc\" > \"$P/UA_APPLY.rc\" || exit 1\n"
        "sync || exit 1\n"
    )


def build_guest_updateall_script() -> str:
    """Build the guest script that removes any WARN fixture/pw files and collects Update all evidence."""
    return (
        "export PATH=/usr/sbin:/usr/bin\n"
        "export LC_ALL=C\n"
        "P=/mnt/aosproof; mkdir -p \"$P\"\n"
        "FIXTURE_FILE=\"" + UPDATEALL_WARN_FIXTURE_PATH + "\"\n"
        "rm -f \"$FIXTURE_FILE\" \"$P/UA_PLAN.pw\" \"$P/UA_REPLAN.pw\" \"$P/UA_APPLY.pw\"\n"
        "{\n"
        "  echo \"=== SECTION: boot_id_before ===\"\n"
        "  if [ -f \"$P/UA_BOOT_BEFORE.txt\" ]; then cat \"$P/UA_BOOT_BEFORE.txt\"; echo; fi\n"
        "  echo \"=== SECTION: list_boots_before ===\"\n"
        "  if [ -f \"$P/UA_LIST_BOOTS_BEFORE.txt\" ]; then cat \"$P/UA_LIST_BOOTS_BEFORE.txt\"; echo; fi\n"
        "  echo \"=== SECTION: vm_tls ===\"\n"
        "  if [ -f \"$P/TLS.txt\" ]; then cat \"$P/TLS.txt\"; echo; fi\n"
        "  echo \"=== SECTION: remediation ===\"\n"
        "  if [ -f \"$P/UA_REMEDIATION.txt\" ]; then cat \"$P/UA_REMEDIATION.txt\"; echo; else echo \"none\"; fi\n"
        "  echo \"=== SECTION: stock_dnf_config_scan ===\"\n"
        "  if [ -f \"$P/UA_STOCK_SCAN.rc\" ]; then cat \"$P/UA_STOCK_SCAN.rc\"; echo; else echo \"scan_rc=-1\"; fi\n"
        "  if [ -f \"$P/UA_STOCK_SCAN.out\" ]; then tail -n 30 \"$P/UA_STOCK_SCAN.out\"; echo; fi\n"
        "  echo \"=== SECTION: scan_after_remediation ===\"\n"
        "  if [ -f \"$P/UA_PRE_APPLY_SCAN.rc\" ]; then cat \"$P/UA_PRE_APPLY_SCAN.rc\"; echo; else echo \"scan_rc=-1\"; fi\n"
        "  if [ -f \"$P/UA_PRE_APPLY_SCAN.out\" ]; then tail -n 30 \"$P/UA_PRE_APPLY_SCAN.out\"; echo; fi\n"
        "  echo \"=== SECTION: fixture ===\"\n"
        "  if [ -f \"$P/UA_FIXTURE.txt\" ]; then cat \"$P/UA_FIXTURE.txt\"; echo; else echo \"none\"; fi\n"
        "  echo \"=== SECTION: dnf_config_scan ===\"\n"
        "  if [ -f \"$P/UA_SCAN.rc\" ]; then cat \"$P/UA_SCAN.rc\"; echo; else echo \"scan_rc=-1\"; fi\n"
        "  if [ -f \"$P/UA_SCAN.out\" ]; then tail -n 30 \"$P/UA_SCAN.out\"; echo; fi\n"
        "  echo \"=== SECTION: pkexec_prompt ===\"\n"
        "  if [ -f \"$P/UA_PLAN.prompt\" ]; then cat \"$P/UA_PLAN.prompt\"; else echo \"plan_prompt_state=not_run\"; fi\n"
        "  if [ -f \"$P/UA_REPLAN.prompt\" ]; then cat \"$P/UA_REPLAN.prompt\"; else echo \"replan_prompt_state=not_run\"; fi\n"
        "  if [ -f \"$P/UA_APPLY.prompt\" ]; then cat \"$P/UA_APPLY.prompt\"; else echo \"apply_prompt_state=not_run\"; fi\n"
        "  echo \"=== SECTION: prompt_transcript ===\"\n"
        "  if [ -f \"$P/UA_PLAN.transcript\" ]; then echo \"--- UA_PLAN ---\"; cat \"$P/UA_PLAN.transcript\"; echo; fi\n"
        "  if [ -f \"$P/UA_REPLAN.transcript\" ]; then echo \"--- UA_REPLAN ---\"; cat \"$P/UA_REPLAN.transcript\"; echo; fi\n"
        "  if [ -f \"$P/UA_APPLY.transcript\" ]; then echo \"--- UA_APPLY ---\"; cat \"$P/UA_APPLY.transcript\"; echo; fi\n"
        "  echo \"=== SECTION: plan_rc ===\"\n"
        "  if [ -f \"$P/UA_PLAN.rc\" ]; then cat \"$P/UA_PLAN.rc\"; echo; else echo \"plan_rc=-1\"; fi\n"
        "  echo \"=== SECTION: plan_json ===\"\n"
        "  if [ -f \"$P/UA_PLAN.out\" ]; then cat \"$P/UA_PLAN.out\"; echo; fi\n"
        "  echo \"=== SECTION: plan_stderr ===\"\n"
        "  if [ -f \"$P/UA_PLAN.err\" ]; then cat \"$P/UA_PLAN.err\"; echo; fi\n"
        "  echo \"=== SECTION: plan_packages ===\"\n"
        "  if [ -f \"$P/UA_PLAN_PKGS.txt\" ]; then cat \"$P/UA_PLAN_PKGS.txt\"; echo; fi\n"
        "  echo \"=== SECTION: update_rc ===\"\n"
        "  if [ -f \"$P/UA_APPLY.rc\" ]; then cat \"$P/UA_APPLY.rc\"; echo; else echo \"update_rc=-1\"; fi\n"
        "  echo \"=== SECTION: update_json ===\"\n"
        "  if [ -f \"$P/UA_APPLY.out\" ]; then cat \"$P/UA_APPLY.out\"; echo; fi\n"
        "  echo \"=== SECTION: update_stderr ===\"\n"
        "  if [ -f \"$P/UA_APPLY.err\" ]; then cat \"$P/UA_APPLY.err\"; echo; fi\n"
        "  echo \"=== SECTION: history_before ===\"\n"
        "  if [ -f \"$P/UA_HISTORY_BEFORE.count\" ]; then cat \"$P/UA_HISTORY_BEFORE.count\"; echo; else echo \"history_count_before=-1\"; fi\n"
        "  echo \"=== SECTION: history_after ===\"\n"
        "  if [ -f \"" + SC_HISTORY_PATH + "\" ]; then\n"
        "    if ! hist_after=$(/usr/bin/awk 'END{print NR+0}' \"" + SC_HISTORY_PATH + "\"); then hist_after=-1; fi\n"
        "    printf 'history_count_after=%s\\n' \"${hist_after:--1}\"\n"
        "  else\n"
        "    printf 'history_count_after=0\\n'\n"
        "  fi\n"
        "  echo \"=== SECTION: history_tail ===\"\n"
        "  if [ -f \"" + SC_HISTORY_PATH + "\" ]; then tail -n 5 \"" + SC_HISTORY_PATH + "\" 2>&1; fi\n"
        "  echo\n"
        "  echo \"=== SECTION: journal ===\"\n"
        "  journalctl -b --no-pager -o short-iso -t sc-autoupdate -t sc-update-all -t pkexec -t polkitd 2>&1 | tail -n 100 || true\n"
        + build_diagnostic_sections(mode=False) +
        "  echo \"=== SECTION: boot_id_after ===\"\n"
        "  cat /proc/sys/kernel/random/boot_id\n"
        "  echo \"=== SECTION: last_x ===\"\n"
        "  last -x 2>&1 | head -n 20 || true\n"
        "  echo \"=== SECTION: list_boots_after ===\"\n"
        "  journalctl --list-boots --no-pager 2>&1\n"
        "  echo \"=== SECTION: needs_restarting ===\"\n"
        "  /usr/bin/timeout " + str(U040_CU_TIMEOUT) + " /usr/bin/dnf5 needs-restarting -r </dev/null 2>&1\n"
        "  echo \"nr_rc=$?\"\n"
        "  echo \"=== SECTION: boot_baseline ===\"\n"
        "  /usr/libexec/avalonos/boot-baseline verify 2>&1\n"
        "  echo \"baseline_rc=$?\"\n"
        "} > \"$P/UPDATE_ALL.txt\" 2>&1\n"
        "clear || true\n"
        "printf '=== Update all final state ===\\n'\n"
        "if [ -f \"$P/UA_SCAN.rc\" ]; then cat \"$P/UA_SCAN.rc\"; fi\n"
        "if [ -f \"$P/UA_PLAN.rc\" ]; then cat \"$P/UA_PLAN.rc\"; fi\n"
        "if [ -f \"$P/UA_APPLY.rc\" ]; then cat \"$P/UA_APPLY.rc\"; fi\n"
        "if [ -f \"$P/UA_APPLY.out\" ]; then tail -n 2 \"$P/UA_APPLY.out\"; fi\n"
        "printf 'boot_id_after: '\n"
        "cat /proc/sys/kernel/random/boot_id\n"
    )


def build_guest_sc_ui_pty_driver() -> str:
    """Build the standalone guest-side Python 3 PTY driver for AvalonOS Software Center TUI.

    Drives /usr/bin/avalonos-software-center headless on a controlling PTY while
    mirroring redacted output to stdout (VT2) so QEMU screendumps capture the real
    Software Center UI screens (Updates before/during/after, Review, Confirm, Result)
    and polkit prompts. Reads each per-call 0600 password file once and deletes it
    immediately; verifies polkit banners with the same shared helpers used by
    pkexec-pty-driver.py and evaluate_updateall_evidence.
    """
    src = r'''#!/usr/bin/env python3
"""Staged PTY driver for AvalonOS Software Center TUI (test harness only)."""
from __future__ import annotations

import codecs
import errno
import fcntl
import json
import os
import pty
import re
import select
import signal
import stat
import struct
import sys
import termios
import time

MAX_PW_BYTES = 256
MAX_TRANSCRIPT_BYTES = 65536
ACTION_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")
SC_UPDATES_SUMMARY_RE = re.compile(
    r"\b([0-9]{1,6}) updates,\s+(?:([0-9]{1,6}) security|advisory data unavailable),\s+([0-9]{1,6}) selected\b"
)
SC_RESULT_RPM_RE = re.compile(r"RPM:\s+updated\s+([0-9]{1,6}),\s+failed\s+([0-9]{1,6})")
# SHARED_PROMPT_HELPERS


class MiniScreen:
    """Minimal VT100/ANSI screen tracker for ratatui alt-screen text extraction."""

    def __init__(self, rows: int = 30, cols: int = 120) -> None:
        self.rows = max(10, min(rows, 120))
        self.cols = max(40, min(cols, 240))
        self.main_grid = [[" "] * self.cols for _ in range(self.rows)]
        self.alt_grid = [[" "] * self.cols for _ in range(self.rows)]
        self.in_alt = False
        self.r = 0
        self.c = 0
        self._state = "text"
        self._buf = ""
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")

    def _grid(self) -> list[list[str]]:
        return self.alt_grid if self.in_alt else self.main_grid

    def _clear_grid(self) -> None:
        grid = self._grid()
        for row in range(self.rows):
            grid[row] = [" "] * self.cols

    def _handle_csi(self, params: str, final: str) -> None:
        private = params.startswith("?")
        clean = params[1:] if private else params
        nums: list[int] = []
        if clean:
            for part in clean.split(";"):
                if part.isdigit():
                    nums.append(int(part))
                else:
                    nums.append(0)
        if private and final in ("h", "l"):
            if any(n in (47, 1047, 1049) for n in nums):
                self.in_alt = (final == "h")
                if self.in_alt:
                    self._clear_grid()
                self.r = 0
                self.c = 0
            return
        if final in ("H", "f"):
            row = (nums[0] if len(nums) >= 1 and nums[0] > 0 else 1) - 1
            col = (nums[1] if len(nums) >= 2 and nums[1] > 0 else 1) - 1
            self.r = max(0, min(self.rows - 1, row))
            self.c = max(0, min(self.cols - 1, col))
        elif final == "A":
            self.r = max(0, self.r - (nums[0] if nums and nums[0] > 0 else 1))
        elif final == "B":
            self.r = min(self.rows - 1, self.r + (nums[0] if nums and nums[0] > 0 else 1))
        elif final == "C":
            self.c = min(self.cols - 1, self.c + (nums[0] if nums and nums[0] > 0 else 1))
        elif final == "D":
            self.c = max(0, self.c - (nums[0] if nums and nums[0] > 0 else 1))
        elif final == "G":
            col = (nums[0] if nums and nums[0] > 0 else 1) - 1
            self.c = max(0, min(self.cols - 1, col))
        elif final == "J":
            mode = nums[0] if nums else 0
            if mode in (2, 3):
                self._clear_grid()
            elif mode == 0:
                grid = self._grid()
                for x in range(self.c, self.cols):
                    grid[self.r][x] = " "
                for y in range(self.r + 1, self.rows):
                    grid[y] = [" "] * self.cols
        elif final == "K":
            mode = nums[0] if nums else 0
            grid = self._grid()
            if mode == 0:
                for x in range(self.c, self.cols):
                    grid[self.r][x] = " "
            elif mode == 1:
                for x in range(0, min(self.c + 1, self.cols)):
                    grid[self.r][x] = " "
            elif mode == 2:
                grid[self.r] = [" "] * self.cols

    def feed(self, raw: bytes) -> None:
        text = self._decoder.decode(raw, final=False)
        for ch in text:
            if self._state == "text":
                if ch == "\x1b":
                    self._state = "esc"
                    self._buf = ""
                elif ch == "\r":
                    self.c = 0
                elif ch == "\n":
                    if self.r < self.rows - 1:
                        self.r += 1
                    else:
                        grid = self._grid()
                        grid.pop(0)
                        grid.append([" "] * self.cols)
                elif ch == "\b":
                    self.c = max(0, self.c - 1)
                elif ch == "\t":
                    self.c = min(self.cols - 1, ((self.c // 8) + 1) * 8)
                elif ch >= " ":
                    grid = self._grid()
                    if 0 <= self.r < self.rows and 0 <= self.c < self.cols:
                        grid[self.r][self.c] = ch
                        if self.c < self.cols - 1:
                            self.c += 1
            elif self._state == "esc":
                if ch == "[":
                    self._state = "csi"
                    self._buf = ""
                elif ch == "]":
                    self._state = "osc"
                    self._buf = ""
                else:
                    self._state = "text"
            elif self._state == "csi":
                if "@" <= ch <= "~":
                    self._handle_csi(self._buf, ch)
                    self._state = "text"
                    self._buf = ""
                else:
                    if len(self._buf) < 64:
                        self._buf += ch
                    else:
                        self._state = "text"
                        self._buf = ""
            elif self._state == "osc":
                if ch == "\x07":
                    self._state = "text"
                    self._buf = ""
                elif ch == "\x1b":
                    self._state = "osc_esc"
                elif len(self._buf) < 256:
                    self._buf += ch
            elif self._state == "osc_esc":
                self._state = "text" if ch == "\\" else "osc"

    def text(self) -> str:
        grid = self.alt_grid if self.in_alt else self.main_grid
        return "\n".join("".join(row).rstrip() for row in grid).strip()


def sync_parent_dir(path: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    if not parent:
        return
    try:
        dfd = os.open(parent, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass
    if hasattr(os, "sync"):
        try:
            os.sync()
        except OSError:
            pass


def write_text_file(path: str, content: str, *, sync_fs: bool = False) -> None:
    data = content.encode("utf-8")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
    try:
        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write")
            written += n
        if sync_fs:
            os.fsync(fd)
    finally:
        os.close(fd)
    if sync_fs:
        sync_parent_dir(path)


def unlink_sync(path: str, *, sync_fs: bool = False) -> None:
    try:
        os.unlink(path)
    except FileNotFoundError:
        return
    if sync_fs:
        sync_parent_dir(path)


def unlink_owned_pw(pw_path: str) -> None:
    try:
        st = os.lstat(pw_path)
    except FileNotFoundError:
        return
    if stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid():
        unlink_sync(pw_path, sync_fs=True)


def read_and_delete_pw(pw_path: str) -> str:
    fd = -1
    raw = b""
    should_unlink = False
    try:
        fd = os.open(pw_path, os.O_RDONLY | os.O_NOFOLLOW)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("pw file is not a regular file")
        if st.st_uid != os.geteuid():
            raise ValueError("pw file owner mismatch")
        should_unlink = True
        if stat.S_IMODE(st.st_mode) != 0o600:
            raise ValueError("pw file mode is not 0600")
        if st.st_size <= 0 or st.st_size > MAX_PW_BYTES + 2:
            raise ValueError("pw file size out of bounds")
        chunks = []
        total = 0
        while total <= MAX_PW_BYTES + 2:
            chunk = os.read(fd, 512)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        raw = b"".join(chunks)
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if should_unlink:
            try:
                unlink_sync(pw_path, sync_fs=True)
            except OSError:
                raw = b""
                raise
    text = raw.decode("utf-8").rstrip("\r\n")
    if not text or len(text.encode("utf-8")) > MAX_PW_BYTES or "\n" in text or "\r" in text or "\x00" in text:
        raise ValueError("invalid password content")
    return text


def redact_bytes(data: bytes, secrets: list[str]) -> bytes:
    out = data
    for secret in secrets:
        if secret:
            sb = secret.encode("utf-8")
            if sb in out:
                out = out.replace(sb, b"[REDACTED]")
    return out


def redact_text(text: str, secrets: list[str]) -> str:
    out = text
    for secret in secrets:
        if secret and secret in out:
            out = out.replace(secret, "[REDACTED]")
    return out


def write_all_fd(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(view):
        try:
            n = os.write(fd, view[written:])
        except OSError as exc:
            if exc.errno == errno.EINTR:
                continue
            raise
        if n <= 0:
            raise OSError("short write on pty")
        written += n


def status_to_rc(status: int) -> int:
    if os.WIFEXITED(status):
        return os.WEXITSTATUS(status)
    if os.WIFSIGNALED(status):
        return 128 + os.WTERMSIG(status)
    return 1


def terminate_child(pid: int, master_fd: int | None, slave_fd: int | None) -> tuple[int | None, int | None]:
    if master_fd is not None:
        try:
            os.write(master_fd, b"\x03")
        except OSError:
            pass
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(pid, sig)
        except OSError:
            try:
                os.kill(pid, sig)
            except OSError:
                pass
        wait_until = time.monotonic() + (3.0 if sig == signal.SIGTERM else 2.0)
        while time.monotonic() < wait_until:
            try:
                wpid, _ = os.waitpid(pid, os.WNOHANG)
                if wpid == pid:
                    return master_fd, slave_fd
            except ChildProcessError:
                return master_fd, slave_fd
            time.sleep(0.05)
        if sig == signal.SIGTERM:
            if slave_fd is not None:
                try:
                    os.close(slave_fd)
                except OSError:
                    pass
                slave_fd = None
            if master_fd is not None:
                try:
                    os.close(master_fd)
                except OSError:
                    pass
                master_fd = None
    return master_fd, slave_fd


def detect_winsize() -> tuple[int, int]:
    try:
        packed = fcntl.ioctl(1, termios.TIOCGWINSZ, b"\x00" * 8)
        rows, cols, _, _ = struct.unpack("HHHH", packed)
        if 20 <= rows <= 120 and 80 <= cols <= 240:
            return rows, cols
    except OSError:
        pass
    return 30, 120


_ALT_SCREEN_RE = re.compile(rb"\x1b\[\?([0-9;]{1,64})([hl])")
_ANY_ESC_RE = re.compile(r"\x1b(?:\[[\x20-\x3f]*[\x40-\x7e]?|\][^\x07\x1b]*(?:\x07|\x1b\\)?|[^\[\]])")


def _line_has_auth_signal(raw_line: str) -> bool:
    if not raw_line:
        return False
    if polkit_banner_action(raw_line) is not None or polkit_line_is_auth_end(raw_line):
        return True
    if polkit_line_is_password_prompt(raw_line, allow_redacted=True):
        return True
    raw_stripped = raw_line.rstrip("\r")
    raw_no_esc = raw_stripped.replace("\x1b", "")
    norm = normalize_transcript_line(raw_line)
    norm_no_esc = norm.replace("\x1b", "")
    esc_stripped = _ANY_ESC_RE.sub("", raw_stripped)
    for candidate in (raw_no_esc, norm, norm_no_esc, esc_stripped):
        if "====" in candidate or "AUTHENTICAT" in candidate or "Password:" in candidate:
            return True
    return False


def _find_last_alt_transitions(raw: bytes) -> tuple[tuple[int, int] | None, tuple[int, int] | None]:
    last_leave: tuple[int, int] | None = None
    last_enter: tuple[int, int] | None = None
    for m in _ALT_SCREEN_RE.finditer(raw):
        params = m.group(1).split(b";")
        if any(p in (b"47", b"1047", b"1049") for p in params):
            span = (m.start(), m.end())
            if m.group(2) == b"l":
                last_leave = span
            else:
                last_enter = span
    return last_leave, last_enter


class BoundedTranscriptBuffer:
    """Bounded prompt-interval transcript buffer with explicit fail-closed overflow flag."""

    def __init__(self, limit: int = MAX_TRANSCRIPT_BYTES) -> None:
        if limit <= 0:
            raise ValueError("transcript buffer limit must be positive")
        self.limit = limit
        self.buf = bytearray()
        self.overflowed = False

    def append(self, chunk: bytes) -> bool:
        """Append up to self.limit bytes; set overflowed if any byte exceeds self.limit."""
        if not chunk:
            return self.overflowed
        room = self.limit - len(self.buf)
        if len(chunk) > room:
            if room > 0:
                self.buf.extend(chunk[:room])
            self.overflowed = True
            return True
        self.buf.extend(chunk)
        return self.overflowed

    def raw_bytes(self) -> bytes:
        return bytes(self.buf)

    def __bool__(self) -> bool:
        return bool(self.buf) or self.overflowed

    def __len__(self) -> int:
        return len(self.buf)


def extract_polkit_segment(raw: bytes, *, in_alt: bool = False) -> str:
    if not raw:
        return ""
    if b"\x00" in raw:
        return raw.decode("utf-8", errors="replace")
    last_leave, last_enter = _find_last_alt_transitions(raw)

    # Case 1: Left alternate screen after the last EnterAlternateScreen.
    # Never discard authentication-like output that appeared before the exit;
    # preserve it so check_prompt rejects foreign, malformed, duplicate, or
    # screen-transition-split prompts (fail closed).
    if last_leave is not None and (last_enter is None or last_leave[0] > last_enter[0]):
        prefix_text = raw[:last_leave[0]].decode("utf-8", errors="replace")
        tail_text = raw[last_leave[1]:].decode("utf-8", errors="replace")
        prior_auth = [ln for ln in split_transcript_lines(prefix_text) if _line_has_auth_signal(ln)]
        if not prior_auth:
            return tail_text
        return "\n".join(prior_auth) + "\n==== SCREEN TRANSITION AFTER POLKIT BANNER ====\n" + tail_text

    # Case 2: In alternate screen (or entered alternate screen after last leave).
    if in_alt or last_enter is not None:
        prior_auth: list[str] = []
        if last_enter is not None:
            prefix_text = raw[:last_enter[0]].decode("utf-8", errors="replace")
            prior_auth = [ln for ln in split_transcript_lines(prefix_text) if _line_has_auth_signal(ln)]
            body_text = raw[last_enter[1]:].decode("utf-8", errors="replace")
        else:
            body_text = raw.decode("utf-8", errors="replace")
        body_lines = split_transcript_lines(body_text)
        first_idx = -1
        for idx, ln in enumerate(body_lines):
            if _line_has_auth_signal(ln):
                first_idx = idx
                break
        tail_text = ""
        if first_idx >= 0:
            kept = list(body_lines[first_idx:])
            first_line = kept[0]
            bidx = first_line.find("====")
            if bidx > 0 and not _line_has_auth_signal(first_line[:bidx]):
                kept[0] = first_line[bidx:]
            tail_text = "\n".join(kept)
        if not prior_auth:
            return tail_text
        return "\n".join(prior_auth) + "\n==== SCREEN TRANSITION AFTER POLKIT BANNER ====\n" + tail_text

    # Case 3: Plain main-screen output with no alternate-screen transitions.
    return raw.decode("utf-8", errors="replace")


def parse_args(argv: list[str]) -> tuple[dict[str, object], list[str]]:
    if "--" not in argv:
        raise ValueError("missing -- command separator")
    sep = argv.index("--")
    opt_args = argv[:sep]
    cmd_argv = argv[sep + 1:]
    if not cmd_argv or not cmd_argv[0].startswith("/"):
        raise ValueError("command must start with fixed absolute path")
    opts: dict[str, object] = {
        "load_timeout": 300.0,
        "prompt_timeout": 60.0,
        "ack_timeout": 30.0,
        "apply_timeout": 1800.0,
        "wait_ack": False,
    }
    value_flags = {
        "--action-id": "action_id",
        "--list-action-id": "list_action_id",
        "--list-pw-file": "list_pw_file",
        "--list-post-pw-file": "list_post_pw_file",
        "--plan-pw-file": "plan_pw_file",
        "--apply-pw-file": "apply_pw_file",
        "--stage-file": "stage_file",
        "--result-file": "result_file",
        "--screens-file": "screens_file",
        "--transcript-file": "transcript_file",
        "--load-timeout": "load_timeout",
        "--prompt-timeout": "prompt_timeout",
        "--ack-timeout": "ack_timeout",
        "--apply-timeout": "apply_timeout",
    }
    i = 0
    while i < len(opt_args):
        tok = opt_args[i]
        if tok == "--wait-ack":
            opts["wait_ack"] = True
            i += 1
        elif tok in value_flags:
            if i + 1 >= len(opt_args):
                raise ValueError("missing value for " + tok)
            key = value_flags[tok]
            val = opt_args[i + 1]
            if key.endswith("_timeout"):
                fval = float(val)
                if fval <= 0.0 or fval > 7200.0:
                    raise ValueError("timeout out of bounds: " + key)
                opts[key] = fval
            else:
                opts[key] = val
            i += 2
        else:
            raise ValueError("unknown option: " + tok)
    required = (
        "action_id", "list_action_id", "list_pw_file", "list_post_pw_file",
        "plan_pw_file", "apply_pw_file",
        "stage_file", "result_file", "screens_file", "transcript_file",
    )
    for req in required:
        if req not in opts or not isinstance(opts[req], str) or not opts[req]:
            raise ValueError("missing required option: " + req)
    if not ACTION_ID_RE.fullmatch(str(opts["action_id"])):
        raise ValueError("invalid action_id")
    if not ACTION_ID_RE.fullmatch(str(opts["list_action_id"])):
        raise ValueError("invalid list_action_id")
    return opts, cmd_argv


def main(argv: list[str]) -> int:
    try:
        opts, cmd_argv = parse_args(argv)
    except ValueError as exc:
        sys.stderr.write("sc-ui-pty-driver: %s\n" % exc)
        return 2

    action_id = str(opts["action_id"])
    list_action_id = str(opts["list_action_id"])
    list_pw_file = str(opts["list_pw_file"])
    list_post_pw_file = str(opts["list_post_pw_file"])
    plan_pw_file = str(opts["plan_pw_file"])
    apply_pw_file = str(opts["apply_pw_file"])
    stage_file = str(opts["stage_file"])
    result_file = str(opts["result_file"])
    screens_file = str(opts["screens_file"])
    transcript_file = str(opts["transcript_file"])
    load_timeout = float(opts["load_timeout"])
    prompt_timeout = float(opts["prompt_timeout"])
    ack_timeout = float(opts["ack_timeout"])
    apply_timeout = float(opts["apply_timeout"])
    wait_ack = bool(opts["wait_ack"])

    secrets: list[str] = []
    report_success = False
    master_fd: int | None = None
    slave_fd: int | None = None
    pid: int | None = None
    rows, cols = detect_winsize()
    scr = MiniScreen(rows, cols)
    captured_screens: list[str] = []
    transcripts: dict[str, str] = {}
    result: dict[str, object] = {
        "status": "fail",
        "error": "",
        "ui_count_before": None,
        "ui_summary_before": "",
        "ui_count_after": None,
        "ui_summary_after": "",
        "result_complete": False,
        "rpm_updated": None,
        "rpm_failed": None,
        "list_prompt_state": "not_run",
        "plan_prompt_state": "not_run",
        "apply_prompt_state": "not_run",
        "list_post_prompt_state": "not_run",
        "app_exit_rc": None,
        "stages_completed": [],
    }

    def emit_stdout(chunk: bytes) -> None:
        safe = redact_bytes(chunk, secrets)
        try:
            sys.stdout.buffer.write(safe)
            sys.stdout.buffer.flush()
        except OSError:
            pass

    def pump_once(
        timeout_s: float, raw_sink: BoundedTranscriptBuffer | None = None,
    ) -> tuple[bool, int | None]:
        nonlocal pid
        assert master_fd is not None
        try:
            r, _, _ = select.select([master_fd], [], [], timeout_s)
        except OSError as exc:
            if exc.errno == errno.EINTR:
                return False, None
            raise
        got_data = False
        if master_fd in r:
            try:
                chunk = os.read(master_fd, 4096)
            except OSError as exc:
                if exc.errno == errno.EINTR:
                    return False, None
                chunk = b""
            if chunk:
                got_data = True
                scr.feed(chunk)
                emit_stdout(chunk)
                if raw_sink is not None:
                    raw_sink.append(chunk)
        if pid is not None:
            wpid, status = os.waitpid(pid, os.WNOHANG)
            if wpid == pid:
                pid = None
                return got_data, status_to_rc(status)
        return got_data, None

    def fail_transcript_overflow(
        tag: str,
        prompt_key: str,
        raw_buf: BoundedTranscriptBuffer,
        context: str,
    ) -> None:
        result[prompt_key] = "transcript_overflow"
        if tag not in transcripts:
            transcripts[tag] = redact_text(
                extract_polkit_segment(raw_buf.raw_bytes(), in_alt=scr.in_alt), secrets,
            )
        raise RuntimeError("polkit transcript buffer overflowed (%s) for %s" % (context, tag))

    def hold_stage(stage_name: str, *, polkit_sink: BoundedTranscriptBuffer | None = None) -> None:
        captured_screens.append("=== STAGE: %s ===\n%s\n" % (stage_name, redact_text(scr.text(), secrets)))
        if polkit_sink is not None and polkit_sink.overflowed:
            return
        if not wait_ack:
            result["stages_completed"].append(stage_name)
            return
        if os.isatty(0):
            try:
                termios.tcflush(0, termios.TCIFLUSH)
            except termios.error:
                pass
        write_text_file(stage_file, "STAGE:%s\n" % stage_name, sync_fs=True)
        deadline = time.monotonic() + ack_timeout
        acked = False
        while time.monotonic() < deadline:
            rem = min(0.25, max(0.0, deadline - time.monotonic()))
            assert master_fd is not None
            try:
                r, _, _ = select.select([master_fd, 0], [], [], rem)
            except OSError as exc:
                if exc.errno == errno.EINTR:
                    continue
                raise
            if master_fd in r:
                try:
                    chunk = os.read(master_fd, 4096)
                except OSError as exc:
                    if exc.errno == errno.EINTR:
                        continue
                    chunk = b""
                if chunk:
                    scr.feed(chunk)
                    emit_stdout(chunk)
                    if polkit_sink is not None:
                        polkit_sink.append(chunk)
                        if polkit_sink.overflowed:
                            unlink_sync(stage_file, sync_fs=True)
                            return
            if pid is not None:
                wpid, status = os.waitpid(pid, os.WNOHANG)
                if wpid == pid:
                    result["app_exit_rc"] = status_to_rc(status)
                    raise RuntimeError("app exited while waiting at stage " + stage_name)
            if 0 in r:
                try:
                    ack_bytes = os.read(0, 64)
                except OSError:
                    ack_bytes = b""
                if ack_bytes == b"":
                    raise RuntimeError("stdin closed before host ack at stage " + stage_name)
                if b"\n" in ack_bytes or b"\r" in ack_bytes:
                    acked = True
                    break
        unlink_sync(stage_file, sync_fs=True)
        if not acked:
            raise RuntimeError("host screendump ack timed out at stage " + stage_name)
        result["stages_completed"].append(stage_name)

    def answer_ready_polkit_prompt(
        tag: str,
        stage_name: str,
        prompt_key: str,
        pw_path: str,
        expected_action_id: str,
        raw_buf: BoundedTranscriptBuffer,
    ) -> None:
        if raw_buf.overflowed:
            fail_transcript_overflow(tag, prompt_key, raw_buf, "before hold")
        hold_stage(stage_name, polkit_sink=raw_buf)
        if raw_buf.overflowed:
            fail_transcript_overflow(tag, prompt_key, raw_buf, "during hold")
        # Drain any immediately-readable PTY bytes before the second check so queued
        # transitions/banners or overflows cannot be missed right before credential write.
        while not raw_buf.overflowed:
            got_data, exited = pump_once(0.0, raw_buf)
            if exited is not None:
                result["app_exit_rc"] = exited
                if raw_buf.overflowed:
                    fail_transcript_overflow(tag, prompt_key, raw_buf, "before credential write")
                result[prompt_key] = "prompt_lost"
                transcripts[tag] = redact_text(
                    extract_polkit_segment(raw_buf.raw_bytes(), in_alt=scr.in_alt), secrets,
                )
                raise RuntimeError("app exited before polkit credential write for " + tag)
            if not got_data:
                break
        if raw_buf.overflowed:
            fail_transcript_overflow(tag, prompt_key, raw_buf, "before credential write")
        if check_prompt(extract_polkit_segment(raw_buf.raw_bytes(), in_alt=scr.in_alt), expected_action_id) != "ready":
            result[prompt_key] = "prompt_lost"
            transcripts[tag] = redact_text(
                extract_polkit_segment(raw_buf.raw_bytes(), in_alt=scr.in_alt), secrets,
            )
            raise RuntimeError("polkit prompt lost during screendump for " + tag)
        try:
            pw = read_and_delete_pw(pw_path)
        except (OSError, ValueError):
            result[prompt_key] = "pw_file_error"
            transcripts[tag] = redact_text(
                extract_polkit_segment(raw_buf.raw_bytes(), in_alt=scr.in_alt), secrets,
            )
            raise
        secrets.append(pw)
        assert master_fd is not None
        write_all_fd(master_fd, (pw + "\n").encode("utf-8"))
        result[prompt_key] = "prompt_seen"
        transcripts[tag] = redact_text(
            extract_polkit_segment(raw_buf.raw_bytes(), in_alt=scr.in_alt), secrets,
        )

    def wait_polkit_and_auth(
        tag: str,
        stage_name: str,
        prompt_key: str,
        pw_path: str,
        expected_action_id: str,
    ) -> None:
        raw_buf = BoundedTranscriptBuffer(MAX_TRANSCRIPT_BYTES)
        deadline = time.monotonic() + prompt_timeout
        prompt_ready = False
        while time.monotonic() < deadline:
            rem = min(0.2, max(0.0, deadline - time.monotonic()))
            _, exited = pump_once(rem, raw_buf)
            if raw_buf.overflowed:
                fail_transcript_overflow(tag, prompt_key, raw_buf, "before prompt check")
            text = extract_polkit_segment(raw_buf.raw_bytes(), in_alt=scr.in_alt)
            state = check_prompt(text, expected_action_id)
            if state == "ready":
                prompt_ready = True
                break
            if state in ("wrong_action", "auth_ended"):
                result[prompt_key] = state
                transcripts[tag] = redact_text(text, secrets)
                raise RuntimeError("polkit prompt rejected (%s) for %s" % (state, tag))
            if exited is not None:
                result["app_exit_rc"] = exited
                result[prompt_key] = "no_prompt"
                transcripts[tag] = redact_text(text, secrets)
                raise RuntimeError("app exited before polkit prompt for " + tag)
        if not prompt_ready:
            result[prompt_key] = "prompt_timeout"
            transcripts[tag] = redact_text(
                extract_polkit_segment(raw_buf.raw_bytes(), in_alt=scr.in_alt), secrets,
            )
            raise RuntimeError("polkit prompt timed out for " + tag)

        answer_ready_polkit_prompt(
            tag, stage_name, prompt_key, pw_path, expected_action_id, raw_buf,
        )

    def write_artifacts() -> None:
        write_text_file(result_file, json.dumps(result, indent=2) + "\n", sync_fs=True)
        write_text_file(screens_file, redact_text("\n".join(captured_screens), secrets), sync_fs=True)
        t_parts = []
        for tag_name in ("UPG_LIST", "UPG_PLAN", "UPG_APPLY", "UPG_LIST_POST"):
            if tag_name in transcripts:
                t_parts.append("--- %s ---\n%s\n" % (tag_name, redact_text(transcripts[tag_name], secrets)))
        write_text_file(transcript_file, "\n".join(t_parts), sync_fs=True)

    try:
        unlink_sync(stage_file)
        master_fd, slave_fd = pty.openpty()
        try:
            fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
        except OSError:
            pass
        pid = os.fork()
        if pid == 0:
            try:
                os.close(master_fd)
                os.setsid()
                fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)
                os.dup2(slave_fd, 0)
                os.dup2(slave_fd, 1)
                os.dup2(slave_fd, 2)
                if slave_fd > 2:
                    os.close(slave_fd)
                term = os.environ.get("TERM", "linux")
                if not re.fullmatch(r"[A-Za-z0-9._+-]{1,40}", term):
                    term = "linux"
                clean_env = {
                    "PATH": "/usr/sbin:/usr/bin",
                    "LC_ALL": "C.UTF-8",
                    "TERM": term,
                    "HOME": os.environ.get("HOME", "/home/qa"),
                    "USER": os.environ.get("USER", "qa"),
                }
                os.execve(cmd_argv[0], cmd_argv, clean_env)
            except OSError:
                try:
                    os.write(2, b"sc-ui-pty-driver: exec failed\n")
                except OSError:
                    pass
                os._exit(127)

        # Stage 1a: Wait for and answer initial update-list polkit prompt (Option 2 HelperBackend).
        wait_polkit_and_auth(
            "UPG_LIST", "polkit_list", "list_prompt_state", list_pw_file, list_action_id,
        )

        # Stage 1b: Wait for Updates tab to finish loading.
        deadline = time.monotonic() + load_timeout
        loaded_before = False
        while time.monotonic() < deadline:
            _, exited = pump_once(min(0.2, max(0.0, deadline - time.monotonic())))
            txt = scr.text()
            if ("Backend worker stopped." in txt or "Unexpected error:" in txt
                    or "authentication was cancelled" in txt):
                raise RuntimeError("Software Center backend error during load")
            m = SC_UPDATES_SUMMARY_RE.search(txt)
            if m and ("Updates loaded." in txt or ("Progress: 0%" in txt and "Progress: \u2026" not in txt and "AvalonOS Software Center" in txt)):
                if "Updates loaded." in txt or time.monotonic() > (deadline - load_timeout + 3.0):
                    result["ui_count_before"] = int(m.group(1))
                    result["ui_summary_before"] = m.group(0)
                    loaded_before = True
                    break
            if exited is not None:
                result["app_exit_rc"] = exited
                raise RuntimeError("Software Center exited before Updates loaded (rc=%d)" % exited)
        if not loaded_before:
            raise RuntimeError("timed out waiting for Software Center Updates tab to load")
        hold_stage("updates_before")

        # Stage 2: Press 'U' to launch Update all plan, handle polkit prompt.
        assert master_fd is not None
        write_all_fd(master_fd, b"U")
        wait_polkit_and_auth("UPG_PLAN", "polkit_plan", "plan_prompt_state", plan_pw_file, action_id)

        # Stage 3: Wait for Review update all screen.
        deadline = time.monotonic() + load_timeout
        review_seen = False
        while time.monotonic() < deadline:
            _, exited = pump_once(min(0.2, max(0.0, deadline - time.monotonic())))
            txt = scr.text()
            if "Could not check updates." in txt or "Update all failed" in txt or "authentication was cancelled" in txt:
                raise RuntimeError("Update all plan failed in Software Center UI")
            if "Review update all" in txt and ">[Cancel]" in txt and "[Update all]" in txt:
                review_seen = True
                break
            if exited is not None:
                result["app_exit_rc"] = exited
                raise RuntimeError("Software Center exited before Review screen (rc=%d)" % exited)
        if not review_seen:
            raise RuntimeError("timed out waiting for Review update all screen")
        hold_stage("review")

        # Stage 4: Press Tab to highlight [Update all] confirm button.
        write_all_fd(master_fd, b"\t")
        deadline = time.monotonic() + 30.0
        confirm_seen = False
        while time.monotonic() < deadline:
            _, exited = pump_once(min(0.2, max(0.0, deadline - time.monotonic())))
            txt = scr.text()
            if "Review update all" in txt and ">[Update all]" in txt:
                confirm_seen = True
                break
            if exited is not None:
                result["app_exit_rc"] = exited
                raise RuntimeError("Software Center exited before Confirm highlight (rc=%d)" % exited)
        if not confirm_seen:
            raise RuntimeError("timed out waiting for >[Update all] selection")
        hold_stage("confirm")

        # Stage 5: Press Enter to confirm Update all, handle polkit prompt.
        write_all_fd(master_fd, b"\r")
        wait_polkit_and_auth("UPG_APPLY", "polkit_apply", "apply_prompt_state", apply_pw_file, action_id)

        # Stage 6: Wait for Result screen.
        deadline = time.monotonic() + apply_timeout
        result_seen = False
        while time.monotonic() < deadline:
            _, exited = pump_once(min(0.2, max(0.0, deadline - time.monotonic())))
            txt = scr.text()
            if ("Partly updated or failed" in txt or "Update failed" in txt
                    or "Update all failed" in txt or "Updates changed" in txt
                    or "authentication was cancelled" in txt):
                captured_screens.append("=== STAGE: result_error ===\n%s\n" % redact_text(txt, secrets))
                raise RuntimeError("Software Center Update all reported failure in UI")
            if "Update complete" in txt:
                rm = SC_RESULT_RPM_RE.search(txt)
                if rm is not None:
                    result["result_complete"] = True
                    result["rpm_updated"] = int(rm.group(1))
                    result["rpm_failed"] = int(rm.group(2))
                    result_seen = True
                    break
            if exited is not None:
                result["app_exit_rc"] = exited
                raise RuntimeError("Software Center exited before Result screen (rc=%d)" % exited)
        if not result_seen:
            raise RuntimeError("timed out waiting for Update complete Result screen")
        hold_stage("result")

        # Stage 7: Close Result overlay (Enter), refresh Updates tab ('r'), capture Updates after.
        # Accept both cached (no prompt) and uncached/expired (update-list polkit prompt)
        # paths across both Result overlay close and post-update refresh.
        post_raw_buf = BoundedTranscriptBuffer(MAX_TRANSCRIPT_BYTES)
        post_after_buf = BoundedTranscriptBuffer(MAX_TRANSCRIPT_BYTES)
        post_prompt_answered = False
        post_prompt_started_at: float | None = None

        def poll_post_polkit() -> bool:
            nonlocal post_prompt_answered, post_prompt_started_at
            if post_prompt_answered:
                if post_after_buf.overflowed:
                    fail_transcript_overflow(
                        "UPG_LIST_POST", "list_post_prompt_state", post_after_buf, "post-answer monitoring",
                    )
                if post_after_buf:
                    after_text = post_after_buf.raw_bytes().decode("utf-8", errors="replace")
                    for ln in split_transcript_lines(after_text):
                        if polkit_banner_action(ln) is not None:
                            result["list_post_prompt_state"] = "unexpected_second_prompt"
                            raise RuntimeError("unexpected second polkit prompt during post-update refresh")
                        norm_ln = normalize_transcript_line(ln)
                        if norm_ln in ("==== AUTHENTICATION FAILED ====", "==== AUTHENTICATION CANCELED ===="):
                            result["list_post_prompt_state"] = "auth_ended"
                            raise RuntimeError("post-update polkit authentication failed")
                return False
            if post_raw_buf.overflowed:
                fail_transcript_overflow(
                    "UPG_LIST_POST", "list_post_prompt_state", post_raw_buf, "before post-update prompt check",
                )
            seg = extract_polkit_segment(post_raw_buf.raw_bytes(), in_alt=scr.in_alt)
            if not seg:
                return False
            if post_prompt_started_at is None:
                post_prompt_started_at = time.monotonic()
            state = check_prompt(seg, list_action_id)
            if state == "ready":
                answer_ready_polkit_prompt(
                    "UPG_LIST_POST",
                    "polkit_list_post",
                    "list_post_prompt_state",
                    list_post_pw_file,
                    list_action_id,
                    post_raw_buf,
                )
                post_prompt_answered = True
                post_prompt_started_at = None
                return True
            if state in ("wrong_action", "auth_ended"):
                result["list_post_prompt_state"] = state
                transcripts["UPG_LIST_POST"] = redact_text(seg, secrets)
                raise RuntimeError("polkit prompt rejected (%s) for UPG_LIST_POST" % state)
            if (time.monotonic() - post_prompt_started_at) >= prompt_timeout:
                result["list_post_prompt_state"] = "prompt_timeout"
                transcripts["UPG_LIST_POST"] = redact_text(seg, secrets)
                raise RuntimeError("polkit prompt timed out for UPG_LIST_POST")
            return True

        write_all_fd(master_fd, b"\r")
        close_deadline = time.monotonic() + max(30.0, prompt_timeout)
        overlay_closed = False
        while time.monotonic() < close_deadline:
            sink = post_after_buf if post_prompt_answered else post_raw_buf
            _, exited = pump_once(0.15, sink)
            was_answered = post_prompt_answered
            prompt_active = poll_post_polkit()
            if post_prompt_answered and not was_answered:
                close_deadline = max(close_deadline, time.monotonic() + load_timeout)
            txt = scr.text()
            if not prompt_active and "AvalonOS Software Center" in txt and "Update complete" not in txt:
                overlay_closed = True
                break
            if exited is not None:
                result["app_exit_rc"] = exited
                raise RuntimeError("Software Center exited after closing Result overlay (rc=%d)" % exited)
        if not overlay_closed:
            raise RuntimeError("timed out closing Result overlay")
        pre_refresh_txt = scr.text()
        saw_loading = ("Progress: \u2026" in pre_refresh_txt or "Refreshing" in pre_refresh_txt)
        if not post_prompt_answered and not saw_loading:
            write_all_fd(master_fd, b"r")
        refresh_sent = time.monotonic()
        deadline = refresh_sent + load_timeout
        loaded_after = False
        while time.monotonic() < deadline:
            sink = post_after_buf if post_prompt_answered else post_raw_buf
            _, exited = pump_once(min(0.2, max(0.0, deadline - time.monotonic())), sink)
            was_answered = post_prompt_answered
            prompt_active = poll_post_polkit()
            if post_prompt_answered and not was_answered:
                refresh_sent = time.monotonic()
                deadline = max(deadline, refresh_sent + load_timeout)
                pre_refresh_txt = scr.text()
                saw_loading = False
                continue
            txt = scr.text()
            if ("Backend worker stopped." in txt or "Unexpected error:" in txt
                    or "authentication was cancelled" in txt or "Authentication failed" in txt
                    or "Not authorized" in txt):
                raise RuntimeError("Software Center backend error during post-update refresh")
            if "Progress: \u2026" in txt or "Refreshing" in txt:
                saw_loading = True
            if not prompt_active:
                m = SC_UPDATES_SUMMARY_RE.search(txt)
                if m and "Updates loaded." in txt and "Progress: \u2026" not in txt and "Update complete" not in txt:
                    cnt = int(m.group(1))
                    if (
                        cnt == 0
                        or (saw_loading and (time.monotonic() - refresh_sent) >= 0.5)
                        or (txt != pre_refresh_txt and (time.monotonic() - refresh_sent) >= 3.0)
                    ):
                        result["ui_count_after"] = cnt
                        result["ui_summary_after"] = m.group(0)
                        if not post_prompt_answered:
                            result["list_post_prompt_state"] = "not_needed_cached"
                        loaded_after = True
                        break
            if exited is not None:
                result["app_exit_rc"] = exited
                raise RuntimeError("Software Center exited before post-update refresh finished (rc=%d)" % exited)
        if not loaded_after:
            if not post_prompt_answered:
                seg = extract_polkit_segment(post_raw_buf.raw_bytes(), in_alt=scr.in_alt)
                if seg:
                    result["list_post_prompt_state"] = "prompt_timeout"
                    transcripts["UPG_LIST_POST"] = redact_text(seg, secrets)
            raise RuntimeError("timed out waiting for post-update Updates tab refresh")
        hold_stage("updates_after")

        # Stage 8: Quit cleanly with 'q'.
        write_all_fd(master_fd, b"q")
        quit_deadline = time.monotonic() + 30.0
        exit_rc: int | None = None
        while time.monotonic() < quit_deadline:
            _, exited = pump_once(0.15)
            if exited is not None:
                exit_rc = exited
                break
        if exit_rc is None:
            master_fd, slave_fd = terminate_child(pid, master_fd, slave_fd)
            pid = None
            raise RuntimeError("Software Center did not exit cleanly after q")
        result["app_exit_rc"] = exit_rc
        if exit_rc != 0:
            raise RuntimeError("Software Center exited with rc=%d" % exit_rc)
        result["status"] = "ok"
        write_artifacts()
        report_success = True
        return 0
    except Exception as exc:
        result["status"] = "fail"
        result["error"] = redact_text("%s: %s" % (type(exc).__name__, exc), secrets)
        if pid is not None:
            master_fd, slave_fd = terminate_child(pid, master_fd, slave_fd)
            pid = None
        try:
            write_artifacts()
        except OSError:
            pass
        return 1
    finally:
        secrets.clear()
        pw_unlink_failed = False
        try:
            unlink_sync(stage_file, sync_fs=True)
        except OSError as exc:
            sys.stderr.write("sc-ui-pty-driver: stage-file unlink failed: %s\n" % type(exc).__name__)
        for pwf in (list_pw_file, list_post_pw_file, plan_pw_file, apply_pw_file):
            try:
                unlink_owned_pw(pwf)
            except OSError as exc:
                pw_unlink_failed = True
                sys.stderr.write("sc-ui-pty-driver: password unlink failed: %s\n" % type(exc).__name__)
        if slave_fd is not None:
            try:
                os.close(slave_fd)
            except OSError:
                pass
        if master_fd is not None:
            try:
                os.close(master_fd)
            except OSError:
                pass
        if pw_unlink_failed and report_success:
            raise OSError("password unlink failed")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
'''
    marker = "# SHARED_PROMPT_HELPERS\n"
    if src.count(marker) != 1:
        raise RuntimeError("sc-ui pty driver missing shared helper marker")
    helpers = (
        _allowlisted_ansi_re,
        _core_is_printable_ascii,
        _ansi_wrapper_is_allowlisted,
        _match_allowlisted_ansi,
        normalize_transcript_line,
        _strip_edge_ansi,
        transcript_line_is_tainted,
        polkit_banner_action,
        polkit_line_is_auth_end,
        polkit_line_is_password_prompt,
        split_transcript_lines,
        _strip_incomplete_ansi_tail,
        check_prompt,
    )
    helper_src = "\n".join(inspect.getsource(fn).rstrip() for fn in helpers) + "\n"
    return src.replace(marker, helper_src, 1)


def validate_u040_held_pkg(pkg: str | None = None) -> str:
    """Resolve and validate the package held back during upgraded_040 CLI upgrade (IDS00)."""
    name = DEFAULT_U040_HELD_PKG if pkg is None else pkg
    if not isinstance(name, str) or not RPM_NAME_RE.fullmatch(name):
        raise ValueError("invalid package name for upgraded_040 held-back package")
    return name


def validate_u040_held_old_version(version: str | None = None) -> str:
    """Resolve and validate the pre-upgrade version of the held-back package (IDS00).

    Compared in Python only. Never interpolated into a shell command.
    """
    ver = DEFAULT_U040_HELD_OLD_VERSION if version is None else version
    if (
        not isinstance(ver, str)
        or len(ver) > U040_HELD_OLD_VERSION_MAX
        or U040_HELD_OLD_VERSION_RE.fullmatch(ver) is None
    ):
        raise ValueError("invalid old version for upgraded_040 held-back package")
    return ver


def _sh_single_quote(value: str) -> str:
    """Single-quote a string for POSIX sh / bash (IDS00)."""
    return "'" + value.replace("'", "'\"'\"'") + "'"


def _build_bounded_rpm_query_shell(
    pkgs: list[str] | tuple[str, ...],
    prefix: str,
    *,
    cap: int = RPM_QUERY_OUTPUT_CAP,
) -> str:
    """Build a bash snippet running `rpm -q -- <pkgs>` through a bounded reader with PIPESTATUS and truncation detection."""
    if not pkgs:
        raise ValueError("pkgs must not be empty for bounded RPM query")
    for name in pkgs:
        if not isinstance(name, str) or not RPM_NAME_RE.fullmatch(name):
            raise ValueError("invalid package name for bounded RPM query")
    if not isinstance(prefix, str) or not RPM_QUERY_PREFIX_RE.fullmatch(prefix):
        raise ValueError("invalid prefix for bounded RPM query")
    if not isinstance(cap, int) or isinstance(cap, bool) or cap <= 0:
        raise ValueError("invalid cap for bounded RPM query")
    q_pkgs = " ".join(_sh_single_quote(name) for name in pkgs)
    q_reader = _sh_single_quote(_BOUNDED_READER_PY)
    q_cap = _sh_single_quote(str(cap))
    q_trunc_key = _sh_single_quote(prefix + "_truncated")
    pipe_var = prefix + "_pipe"
    return (
        "  rpm -q -- " + q_pkgs + " 2>&1 | /usr/bin/python3 -c " + q_reader + " " + q_cap + " " + q_trunc_key + "\n"
        "  " + pipe_var + "=(\"" + "${PIPESTATUS[@]}" + "\")\n"
        "  echo\n"
        "  echo \"" + prefix + "_rc=${" + pipe_var + "[0]:--1}\"\n"
        "  echo \"" + prefix + "_reader_rc=${" + pipe_var + "[1]:--1}\"\n"
    )


def build_guest_u040_upgrade_script(held_pkg: str | None = None) -> str:
    """Enable the 0.4.5-b test repo (gpgcheck=1, repo_gpgcheck=1) and CLI-upgrade avalonos* packages, holding back one leaf package."""
    pkg = validate_u040_held_pkg(held_pkg)
    q_exclude = _sh_single_quote("--exclude=" + pkg)
    return (
        "export PATH=/usr/sbin:/usr/bin\n"
        "export LC_ALL=C\n"
        "P=/mnt/aosproof; mkdir -p \"$P\"\n"
        "{\n"
        "  echo \"=== SECTION: vm_tls ===\"\n"
        "  if [ -f \"$P/TLS.txt\" ]; then cat \"$P/TLS.txt\"; echo; fi\n"
        "  echo \"=== SECTION: avalonos_before ===\"\n"
        "  rpm -q avalonos avalonos-rs avalonos-integrity 2>&1\n"
        "  echo \"=== SECTION: held_pkg_before ===\"\n"
        + _build_bounded_rpm_query_shell((pkg,), "held_before")
        + "  echo \"=== SECTION: avalonos_repo_before ===\"\n"
        "  cat " + AVALONOS_REPO_PATH + " 2>&1\n"
        "  echo \"=== SECTION: cli_upgrade ===\"\n"
        "  if [ -f \"$P/TLS.txt\" ] && grep -qx \"curl_rc=0\" \"$P/TLS.txt\"; then\n"
        "    /usr/bin/timeout " + str(U040_CU_TIMEOUT) + " /usr/bin/dnf5 config-manager setopt avalonos.enabled=1 </dev/null >/dev/null 2>&1 || true\n"
        "    /usr/bin/dnf5 -y --refresh --enablerepo=avalonos \\\n"
        "      --setopt=avalonos.skip_if_unavailable=0 \\\n"
        "      --setopt=avalonos.gpgcheck=1 \\\n"
        "      --setopt=avalonos.repo_gpgcheck=1 \\\n"
        "      --setopt=avalonos.sslverify=1 \\\n"
        "      " + q_exclude + " \\\n"
        "      upgrade 'avalonos*' </dev/null 2>&1 | /usr/bin/tail -c 262144\n"
        "    upg_pipe=(\"${PIPESTATUS[@]}\")\n"
        "    upgrade_rc=\"${upg_pipe[0]}\"\n"
        "    echo\n"
        "    echo \"upgrade_rc=$upgrade_rc\"\n"
        "  else\n"
        "    echo \"REFUSED: TLS probe did not succeed\"\n"
        "    echo \"upgrade_rc=99\"\n"
        "  fi\n"
        "  echo \"=== SECTION: avalonos_after ===\"\n"
        "  rpm -q avalonos avalonos-rs avalonos-integrity 2>&1\n"
        "  echo \"=== SECTION: held_pkg_after ===\"\n"
        + _build_bounded_rpm_query_shell((pkg,), "held_after")
        + "  echo \"=== SECTION: avalonos_repo_after ===\"\n"
        "  cat " + AVALONOS_REPO_PATH + " 2>&1\n"
        "  echo \"=== SECTION: boot_baseline ===\"\n"
        "  /usr/libexec/avalonos/boot-baseline verify 2>&1\n"
        "  echo \"baseline_rc=$?\"\n"
        "} > \"$P/UPG_UPGRADE.txt\" 2>&1\n"
    )


_U040_FILE_RE = re.compile(r"\A[A-Z][A-Za-z0-9._]{0,63}\Z")
_U040_RC_VAR_RE = re.compile(r"\A[a-z][a-z0-9_]{0,31}\Z")
_U040_SECTION_RE = re.compile(r"\A[a-z][a-z0-9_]{0,31}\Z")
_U040_CMD_RE = re.compile(r"\A/usr/(?:bin|sbin)/[A-Za-z0-9._/= -]+\Z")
_U040_CU_AWK = (
    "  /usr/bin/awk 'NF >= 3 && $1 ~ /\\./ && $1 !~ /^Obsoleting/ && $1 !~ /^Security:/ { print $1 }' "
)


def _u040_ident(value: str, pattern: re.Pattern[str], what: str) -> str:
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise ValueError("invalid upgraded-040 %s" % what)
    return value


def _u040_bounded_dnf(rc_var: str, command: str, *, outfile: str | None, errfile: str) -> str:
    """Run one dnf5 under timeout with stdin from /dev/null and record its rc."""
    rc_var = _u040_ident(rc_var, _U040_RC_VAR_RE, "rc variable")
    errfile = _u040_ident(errfile, _U040_FILE_RE, "stderr file")
    if not isinstance(command, str) or _U040_CMD_RE.fullmatch(command) is None:
        raise ValueError("invalid upgraded-040 dnf5 command")
    if outfile is None:
        redir = "</dev/null >/dev/null 2> \"$P/" + errfile + "\""
    else:
        outfile = _u040_ident(outfile, _U040_FILE_RE, "stdout file")
        redir = "</dev/null > \"$P/" + outfile + "\" 2> \"$P/" + errfile + "\""
    return (
        "  /usr/bin/timeout " + str(U040_CU_TIMEOUT) + " " + command + " " + redir + "\n"
        "  " + rc_var + "=$?\n"
    )


def _u040_stderr_tail(errfile: str) -> str:
    errfile = _u040_ident(errfile, _U040_FILE_RE, "stderr file")
    return (
        "  if [ -f \"$P/" + errfile + "\" ]; then\n"
        "    /usr/bin/tail -n " + str(U040_CU_STDERR_LINES) + " \"$P/" + errfile
        + "\" | /usr/bin/head -c " + str(U040_CU_STDERR_CAP) + "\n"
        "    echo\n"
        "  else\n"
        "    printf '%s\\n' 'stderr_missing=1'\n"
        "  fi\n"
    )


def _u040_stderr_section(section: str, errfile: str) -> str:
    section = _u040_ident(section, _U040_SECTION_RE, "section")
    return "  echo \"=== SECTION: " + section + " ===\"\n" + _u040_stderr_tail(errfile)


def _u040_rc_fail_closed(*rc_vars: str) -> str:
    """Exit 124 on timeout and 1 when an rc is missing or not numeric. Other rcs stay recorded."""
    parts: list[str] = []
    for var in rc_vars:
        var = _u040_ident(var, _U040_RC_VAR_RE, "rc variable")
        parts.append(
            "  case \"${" + var + "-}\" in\n"
            "    \"\"|*[!0-9]*) exit 1 ;;\n"
            "  esac\n"
            "  if [ \"$" + var + "\" -eq 124 ]; then exit 124; fi\n"
        )
    return "".join(parts)


def build_guest_u040_pre_script() -> str:
    """Post-reboot pre-check on upgraded 0.4.0 VM: root dnf5 check-update count + proof pw perms."""
    pw_list = " ".join(U040_PW_FILES)
    return (
        "export PATH=/usr/sbin:/usr/bin\n"
        "export LC_ALL=C\n"
        "P=/mnt/aosproof; mkdir -p \"$P\"\n"
        "chown root:qa \"$P\"\n"
        "chmod 1775 \"$P\"\n"
        "if [ -f \"$P/sc-ui-pty-driver.py\" ] && [ ! -L \"$P/sc-ui-pty-driver.py\" ]; then\n"
        "  chmod 0644 \"$P/sc-ui-pty-driver.py\"\n"
        "fi\n"
        "for pwf in " + pw_list + "; do\n"
        "  if [ -f \"$P/$pwf\" ] && [ ! -L \"$P/$pwf\" ]; then\n"
        "    chown qa:qa \"$P/$pwf\"\n"
        "    chmod 0600 \"$P/$pwf\"\n"
        "  fi\n"
        "done\n"
        "{\n"
        "  cat /proc/sys/kernel/random/boot_id > \"$P/UPG_BOOT_BEFORE.txt\"\n"
        "  journalctl --list-boots --no-pager > \"$P/UPG_LIST_BOOTS_BEFORE.txt\" 2>&1\n"
        "  if [ -f \"" + SC_HISTORY_PATH + "\" ]; then\n"
        "    if ! hist_before=$(/usr/bin/awk 'END{print NR+0}' \"" + SC_HISTORY_PATH + "\"); then hist_before=-1; fi\n"
        "  else\n"
        "    hist_before=0\n"
        "  fi\n"
        "  printf 'history_count_before=%s\\n' \"${hist_before:--1}\" > \"$P/UPG_HISTORY_BEFORE.count\"\n"
        + _u040_bounded_dnf(
            "repolist_rc", "/usr/bin/dnf5 -q repolist --enabled",
            outfile="UPG_REPOLIST.out", errfile="UPG_REPOLIST.err",
        )
        + _u040_bounded_dnf(
            "root_rc", "/usr/bin/dnf5 -q check-update",
            outfile="UPG_ROOT_CU.out", errfile="UPG_ROOT_CU.err",
        )
        + _U040_CU_AWK + "\"$P/UPG_ROOT_CU.out\" | /usr/bin/sort -u > \"$P/UPG_ROOT_CU.keys\"\n"
        "  root_count=$(/usr/bin/wc -l < \"$P/UPG_ROOT_CU.keys\")\n"
        "  printf 'root_rc=%s\\nroot_count=%s\\nrepolist_rc=%s\\n' "
        "\"$root_rc\" \"$root_count\" \"$repolist_rc\" > \"$P/UPG_PRE_COUNTS.txt\"\n"
        "  echo \"=== SECTION: repolist_enabled ===\"\n"
        "  printf 'repolist_rc=%s\\n' \"${repolist_rc-}\"\n"
        "  if [ -f \"$P/UPG_REPOLIST.out\" ]; then /usr/bin/tail -n " + str(U040_CU_STDERR_LINES)
        + " \"$P/UPG_REPOLIST.out\" | /usr/bin/head -c " + str(U040_CU_STDERR_CAP) + "; echo; fi\n"
        + _u040_stderr_tail("UPG_REPOLIST.err")
        + "  echo \"=== SECTION: pre_counts ===\"\n"
        "  cat \"$P/UPG_PRE_COUNTS.txt\"\n"
        "  echo\n"
        + _u040_stderr_section("root_cu_stderr", "UPG_ROOT_CU.err")
        + _u040_rc_fail_closed("repolist_rc", "root_rc")
        + "} > \"$P/UPG_PRE.txt\" 2>&1\n"
    )


def build_guest_u040_diag_script(after: bool) -> str:
    """Build bounded diagnostics. The second script changes cache modes only when needed."""
    if not isinstance(after, bool):
        raise ValueError("invalid diagnostic phase")
    common = r"""
section() { printf '=== SECTION: %s ===\n' "$1"; }
paths() {
  for dir in /var/cache/libdnf5/avalonos*; do
    [ -d "$dir" ] || continue
    /usr/bin/find "$dir" -type f \( -name repomd.xml -o -name repomd.xml.asc -o -path '*/pubring/*' -o -name '*.gpg' -o -name '*key*' \) -print
  done | /usr/bin/head -n 20
}
count_unreadable() {
  /usr/bin/find /var/cache/libdnf5 ! -perm -o+r -print > "$P/UPG_DIAG_COUNT.out" 2>/dev/null || return 1
  /usr/bin/wc -l < "$P/UPG_DIAG_COUNT.out"
}
qa_readable() {
  for dir in /var/cache/libdnf5 /var/cache/libdnf5/avalonos*; do
    [ -d "$dir" ] || continue
    if /usr/sbin/runuser -u qa -- /usr/bin/test -x "$dir"; then result=x; else result=-; fi
    printf '%s %s\n' "$result" "$dir"
  done
  while IFS= read -r path; do
    if /usr/sbin/runuser -u qa -- /usr/bin/test -r "$path"; then result=r; else result=-; fi
    printf '%s %s\n' "$result" "$path"
  done < "$P/UPG_DIAG_PATHS.out"
}
cu() {
  who=$1
  if [ "$who" = qa ]; then
    /usr/bin/timeout 300 /usr/sbin/runuser -u qa -- /usr/bin/dnf5 -q check-update </dev/null >"$P/UPG_DIAG_CMD.out" 2>"$P/UPG_DIAG_CMD.err"
  else
    /usr/bin/timeout 300 /usr/bin/dnf5 -q check-update </dev/null >"$P/UPG_DIAG_CMD.out" 2>"$P/UPG_DIAG_CMD.err"
  fi
  rc=$?; printf 'rc=%s\n' "$rc"
  /usr/bin/head -n 20 "$P/UPG_DIAG_CMD.out" | /usr/bin/head -c 16384
  /usr/bin/tail -n 80 "$P/UPG_DIAG_CMD.err" | /usr/bin/head -c 16384
}
helper() {
  uid=$(/usr/bin/id -u qa) || return 1
  printf '{}' | /usr/bin/env "PKEXEC_UID=$uid" /usr/bin/timeout 600 /usr/libexec/avalonos/sc-update-list list-updates >"$P/UPG_DIAG_CMD.out" 2>"$P/UPG_DIAG_CMD.err"
  rc=$?; printf 'rc=%s\n' "$rc"
  /usr/bin/head -c 8192 "$P/UPG_DIAG_CMD.out"; printf '\n'
  /usr/bin/tail -n 40 "$P/UPG_DIAG_CMD.err" | /usr/bin/head -c 16384
}
daemon() {
  if [ -x /usr/bin/dnf5daemon-client ]; then
    /usr/bin/timeout 300 /usr/bin/dnf5daemon-client repo list --all </dev/null >"$P/UPG_DIAG_CMD.out" 2>"$P/UPG_DIAG_CMD.err"
    rc=$?; printf 'rc=%s\n' "$rc"
    /usr/bin/head -n 80 "$P/UPG_DIAG_CMD.out" | /usr/bin/head -c 16384
    /usr/bin/tail -n 80 "$P/UPG_DIAG_CMD.err" | /usr/bin/head -c 16384
  else printf 'dnf5daemon-client absent\n'; fi
}
paths > "$P/UPG_DIAG_PATHS.out" || exit 1
"""
    baseline = r"""
section ids
/usr/bin/id qa; umask; /usr/sbin/getenforce
section stat_top
/usr/bin/stat -c '%A %U:%G %C %n' /var/cache /var/cache/libdnf5 /usr/lib/sysimage/libdnf5 /etc/yum.repos.d/avalonos.repo /etc/pki/rpm-gpg/RPM-GPG-KEY-avalonos-test 2>&1 | /usr/bin/head -c 16384
section namei
/usr/bin/namei -l /var/cache/libdnf5
while IFS= read -r path; do /usr/bin/namei -l "$path"; done < "$P/UPG_DIAG_PATHS.out" | /usr/bin/head -c 16384
section cache_tree
/usr/bin/find /var/cache/libdnf5 -maxdepth 5 -printf '%M %u:%g %s %p\n' 2>&1 | /usr/bin/head -n 400 | /usr/bin/head -c 16384
count=$(count_unreadable) || count=error
printf 'not_world_readable=%s\n' "$count"
printf 'directories_without_o_x=%s\n' "$(/usr/bin/find /var/cache/libdnf5 -type d ! -perm -o+x -print 2>/dev/null | /usr/bin/wc -l)"
printf 'total_entries=%s\n' "$(/usr/bin/find /var/cache/libdnf5 -print 2>/dev/null | /usr/bin/wc -l)"
section qa_readable; qa_readable
for who in root qa; do
  section "maincfg_$who"
  if [ "$who" = qa ]; then
    /usr/bin/timeout 300 /usr/sbin/runuser -u qa -- /usr/bin/dnf5 --dump-main-config </dev/null >"$P/UPG_DIAG_CMD.out" 2>"$P/UPG_DIAG_CMD.err"
  else
    /usr/bin/timeout 300 /usr/bin/dnf5 --dump-main-config </dev/null >"$P/UPG_DIAG_CMD.out" 2>"$P/UPG_DIAG_CMD.err"
  fi
  rc=$?; printf 'main_rc=%s\n' "$rc"
  /usr/bin/grep -E '^(cachedir|system_cachedir|persistdir|reposdir|keepcache|metadata_expire|logdir|cacheonly)' "$P/UPG_DIAG_CMD.out" | /usr/bin/head -c 16384
  /usr/bin/tail -n 40 "$P/UPG_DIAG_CMD.err" | /usr/bin/head -c 16384
  if [ "$who" = qa ]; then
    /usr/bin/timeout 300 /usr/sbin/runuser -u qa -- /usr/bin/dnf5 --dump-repo-config=avalonos </dev/null >"$P/UPG_DIAG_CMD.out" 2>"$P/UPG_DIAG_CMD.err"
  else
    /usr/bin/timeout 300 /usr/bin/dnf5 --dump-repo-config=avalonos </dev/null >"$P/UPG_DIAG_CMD.out" 2>"$P/UPG_DIAG_CMD.err"
  fi
  rc=$?; printf 'repo_rc=%s\n' "$rc"
  /usr/bin/grep -E '^(gpgcheck|repo_gpgcheck|gpgkey|baseurl|skip_if_unavailable|name|cachedir)' "$P/UPG_DIAG_CMD.out" | /usr/bin/head -c 16384
  /usr/bin/tail -n 40 "$P/UPG_DIAG_CMD.err" | /usr/bin/head -c 16384
done
section qa_home_cache
/usr/sbin/runuser -u qa -- /usr/bin/env | /usr/bin/grep -E '^(HOME|USER|XDG_CACHE_HOME)=' | /usr/bin/head -c 16384
qa_home=$(/usr/bin/getent passwd qa | /usr/bin/cut -d: -f6)
if [ -n "$qa_home" ]; then /usr/bin/find "$qa_home/.cache/libdnf5" -maxdepth 3 -printf '%M %u:%g %s %p\n' 2>&1 | /usr/bin/head -n 100 | /usr/bin/head -c 16384; fi
section rpm_keys
/usr/bin/rpm -qa 'gpg-pubkey*' --qf '%{NAME}-%{VERSION}-%{RELEASE} %{SUMMARY}\n' | /usr/bin/head -c 16384
section root_cu; cu root
section qa_cu; cu qa
section helper_list; helper
section daemon_baseline; daemon
/usr/bin/journalctl -u dnf5daemon-server --no-pager -o cat -n 120 | /usr/bin/head -c 16384
/usr/bin/tail -n 200 /var/log/dnf5.log 2>/dev/null | /usr/bin/grep -iE 'avalonos|key|gpg|signature|pubring|cachedir|error|permission' | /usr/bin/head -n 120 | /usr/bin/head -c 16384
section avc
if [ -x /usr/sbin/ausearch ]; then /usr/sbin/ausearch -m avc -ts boot | /usr/bin/tail -n 40 | /usr/bin/head -c 16384; fi
"""
    experiment = r"""
section before
count=$(count_unreadable) || exit 1
case "$count" in ''|*[!0-9[:space:]]*) exit 1;; esac
printf 'not_world_readable=%s\n' "$count"
needs=0
while IFS= read -r path; do
  if ! /usr/sbin/runuser -u qa -- /usr/bin/test -r "$path"; then needs=1; fi
done < "$P/UPG_DIAG_PATHS.out"
for dir in /var/cache/libdnf5/avalonos*; do
  [ -d "$dir" ] || continue
  if ! /usr/sbin/runuser -u qa -- /usr/bin/test -r "$dir" || ! /usr/sbin/runuser -u qa -- /usr/bin/test -x "$dir"; then needs=1; fi
done
section action
if [ "$count" -gt 0 ] || [ "$needs" -eq 1 ]; then
  printf 'experiment: chmod -R go+rX /var/cache/libdnf5\n'
  /usr/bin/chmod -R go+rX /var/cache/libdnf5 || exit 1
  count=$(count_unreadable) || count=error
  printf 'not_world_readable=%s\n' "$count"
else printf 'experiment: no-op (cache already world-readable)\n'; fi
section qa_readable_after; qa_readable
section qa_cu_after; cu qa
section root_cu_after; cu root
section helper_list_after; helper
section daemon_baseline_after; daemon
"""
    output = "UPG_DIAG2.txt" if after else "UPG_DIAG1.txt"
    return common + "{\n" + (experiment if after else baseline) + "\n} > \"$P/" + output + "\" 2>&1\n"


def build_guest_u040_sc_script() -> str:
    """Non-root guest script driving /usr/bin/avalonos-software-center via sc-ui-pty-driver.py."""
    return (
        "export PATH=/usr/sbin:/usr/bin\n"
        "export LC_ALL=C.UTF-8\n"
        "P=/mnt/aosproof; mkdir -p \"$P\"\n"
        "rm -f \"$P/UPG_SC.stage\" \"$P/UPG_SC_RESULT.json\" \"$P/UPG_SC_SCREENS.txt\" \"$P/UPG_SC.transcript\"\n"
        "/usr/bin/python3 \"$P/sc-ui-pty-driver.py\" \\\n"
        "  --action-id \"" + UPDATEALL_POLKIT_ACTION + "\" \\\n"
        "  --list-action-id \"" + UPDATELIST_POLKIT_ACTION + "\" \\\n"
        "  --list-pw-file \"$P/UPG_LIST.pw\" \\\n"
        "  --list-post-pw-file \"$P/UPG_LIST_POST.pw\" \\\n"
        "  --plan-pw-file \"$P/UPG_PLAN.pw\" \\\n"
        "  --apply-pw-file \"$P/UPG_APPLY.pw\" \\\n"
        "  --stage-file \"$P/UPG_SC.stage\" \\\n"
        "  --result-file \"$P/UPG_SC_RESULT.json\" \\\n"
        "  --screens-file \"$P/UPG_SC_SCREENS.txt\" \\\n"
        "  --transcript-file \"$P/UPG_SC.transcript\" \\\n"
        "  --load-timeout " + str(U040_SC_LOAD_TIMEOUT) + " \\\n"
        "  --prompt-timeout " + str(UPDATEALL_PKEXEC_PROMPT_TIMEOUT) + " \\\n"
        "  --ack-timeout " + str(UPDATEALL_PKEXEC_ACK_TIMEOUT) + " \\\n"
        "  --apply-timeout " + str(U040_SC_APPLY_TIMEOUT) + " \\\n"
        "  --wait-ack \\\n"
        "  -- \"" + SC_UI_BIN + "\"\n"
        "sc_rc=$?\n"
        "printf 'sc_driver_rc=%s\\n' \"$sc_rc\" > \"$P/UPG_SC.rc\" || exit 1\n"
        "sync || exit 1\n"
        "exit \"$sc_rc\"\n"
    )


def build_guest_u040_post_script(held_pkg: str | None = None) -> str:
    """Collect post-Software-Center evidence including /usr/lib/sysimage/libdnf5 permissions."""
    pkg = validate_u040_held_pkg(held_pkg)
    post_rpms = list(CORE_AVALONOS_PKGS)
    if pkg not in post_rpms:
        post_rpms.append(pkg)
    rm_pw_args = " ".join("\"$P/" + pwf + "\"" for pwf in U040_PW_FILES)
    return (
        "export PATH=/usr/sbin:/usr/bin\n"
        "export LC_ALL=C\n"
        "P=/mnt/aosproof; mkdir -p \"$P\"\n"
        "rm -f " + rm_pw_args + "\n"
        "{\n"
        "  echo \"=== SECTION: boot_id_before ===\"\n"
        "  if [ -f \"$P/UPG_BOOT_BEFORE.txt\" ]; then cat \"$P/UPG_BOOT_BEFORE.txt\"; echo; fi\n"
        "  echo \"=== SECTION: list_boots_before ===\"\n"
        "  if [ -f \"$P/UPG_LIST_BOOTS_BEFORE.txt\" ]; then cat \"$P/UPG_LIST_BOOTS_BEFORE.txt\"; echo; fi\n"
        "  echo \"=== SECTION: avalonos_rpm ===\"\n"
        + _build_bounded_rpm_query_shell(post_rpms, "avalonos_rpm")
        + "  echo \"=== SECTION: avalonos_repo ===\"\n"
        "  cat " + AVALONOS_REPO_PATH + " 2>&1\n"
        "  echo \"=== SECTION: pre_counts ===\"\n"
        "  if [ -f \"$P/UPG_PRE_COUNTS.txt\" ]; then cat \"$P/UPG_PRE_COUNTS.txt\"; echo; fi\n"
        "  echo \"=== SECTION: repolist_enabled ===\"\n"
        "  if [ -f \"$P/UPG_REPOLIST.out\" ]; then /usr/bin/tail -n " + str(U040_CU_STDERR_LINES)
        + " \"$P/UPG_REPOLIST.out\" | /usr/bin/head -c " + str(U040_CU_STDERR_CAP) + "; echo; fi\n"
        + _u040_stderr_tail("UPG_REPOLIST.err")
        + _u040_stderr_section("root_cu_stderr", "UPG_ROOT_CU.err")
        + "  echo \"=== SECTION: sc_driver_rc ===\"\n"
        "  if [ -f \"$P/UPG_SC.rc\" ]; then cat \"$P/UPG_SC.rc\"; echo; else echo \"sc_driver_rc=-1\"; fi\n"
        "  echo \"=== SECTION: sc_result_json ===\"\n"
        "  if [ -f \"$P/UPG_SC_RESULT.json\" ]; then cat \"$P/UPG_SC_RESULT.json\"; echo; fi\n"
        "  echo \"=== SECTION: prompt_transcript ===\"\n"
        "  if [ -f \"$P/UPG_SC.transcript\" ]; then /usr/bin/head -c 65536 \"$P/UPG_SC.transcript\"; echo; fi\n"
        "  echo \"=== SECTION: sc_screens ===\"\n"
        "  if [ -f \"$P/UPG_SC_SCREENS.txt\" ]; then /usr/bin/head -c 65536 \"$P/UPG_SC_SCREENS.txt\"; echo; fi\n"
        "  echo \"=== SECTION: post_check_update ===\"\n"
        + _u040_bounded_dnf(
            "post_repolist_rc", "/usr/bin/dnf5 -q repolist --enabled",
            outfile="UPG_POST_REPOLIST.out", errfile="UPG_POST_REPOLIST.err",
        )
        + _u040_bounded_dnf(
            "post_root_rc", "/usr/bin/dnf5 -q check-update",
            outfile=None, errfile="UPG_POST_ROOT_CU.err",
        )
        + "  printf 'post_repolist_rc=%s\\npost_root_rc=%s\\n' "
        "\"${post_repolist_rc-}\" \"${post_root_rc-}\"\n"
        + _u040_stderr_section("post_repolist_stderr", "UPG_POST_REPOLIST.err")
        + _u040_stderr_section("post_root_cu_stderr", "UPG_POST_ROOT_CU.err")
        + "  echo \"=== SECTION: history_before ===\"\n"
        "  if [ -f \"$P/UPG_HISTORY_BEFORE.count\" ]; then cat \"$P/UPG_HISTORY_BEFORE.count\"; echo; else echo \"history_count_before=-1\"; fi\n"
        "  echo \"=== SECTION: history_after ===\"\n"
        "  if [ -f \"" + SC_HISTORY_PATH + "\" ]; then\n"
        "    if ! hist_after=$(/usr/bin/awk 'END{print NR+0}' \"" + SC_HISTORY_PATH + "\"); then hist_after=-1; fi\n"
        "    printf 'history_count_after=%s\\n' \"${hist_after:--1}\"\n"
        "  else\n"
        "    printf 'history_count_after=0\\n'\n"
        "  fi\n"
        "  echo \"=== SECTION: history_tail ===\"\n"
        "  if [ -f \"" + SC_HISTORY_PATH + "\" ]; then tail -n 5 \"" + SC_HISTORY_PATH + "\" 2>&1; fi\n"
        "  echo\n"
        "  echo \"=== SECTION: libdnf5_perms ===\"\n"
        "  /usr/bin/python3 - \"" + LIBDNF5_SYSIMAGE_DIR + "\" <<'PYEOF'\n"
        "import os, stat, sys\n"
        "root = sys.argv[1]\n"
        "try:\n"
        "    rst = os.lstat(root)\n"
        "    rkind = 'dir' if stat.S_ISDIR(rst.st_mode) else ('link' if stat.S_ISLNK(rst.st_mode) else 'other')\n"
        "    print('ROOT %s %d %d %o %s' % (rkind, rst.st_uid, rst.st_gid, stat.S_IMODE(rst.st_mode), root))\n"
        "    if stat.S_ISDIR(rst.st_mode):\n"
        "        for name in sorted(os.listdir(root)):\n"
        "            est = os.lstat(os.path.join(root, name))\n"
        "            if stat.S_ISLNK(est.st_mode):\n"
        "                kind = 'link'\n"
        "            elif stat.S_ISREG(est.st_mode):\n"
        "                kind = 'file'\n"
        "            elif stat.S_ISDIR(est.st_mode):\n"
        "                kind = 'dir'\n"
        "            else:\n"
        "                kind = 'other'\n"
        "            print('ENTRY %s %d %d %o %s' % (kind, est.st_uid, est.st_gid, stat.S_IMODE(est.st_mode), name))\n"
        "except OSError as exc:\n"
        "    print('ERROR %s' % type(exc).__name__)\n"
        "PYEOF\n"
        "  echo \"=== SECTION: cis_umask ===\"\n"
        "  if grep -Eq '^[[:space:]]*umask[[:space:]]+027\\b' /etc/profile.d/avalonos-umask.sh && grep -Eq '^[[:space:]]*UMASK[[:space:]]+027\\b' /etc/login.defs; then echo \"umask_ok=1\"; else echo \"umask_ok=0\"; fi\n"
        "  echo \"=== SECTION: getenforce ===\"\n"
        "  /usr/sbin/getenforce 2>&1 || /usr/bin/getenforce 2>&1 || true\n"
        "  echo \"=== SECTION: boot_baseline ===\"\n"
        "  /usr/libexec/avalonos/boot-baseline verify 2>&1\n"
        "  echo \"baseline_rc=$?\"\n"
        "  echo \"=== SECTION: boot_id_after ===\"\n"
        "  cat /proc/sys/kernel/random/boot_id\n"
        "  echo \"=== SECTION: list_boots_after ===\"\n"
        "  journalctl --list-boots --no-pager 2>&1\n"
        + build_diagnostic_sections(mode=False)
        + _u040_rc_fail_closed("post_repolist_rc", "post_root_rc")
        + "} > \"$P/UPG_POST.txt\" 2>&1\n"
    )


def build_guest_autoupdate_set_script(marker: str, mode: str, prompt_key: str) -> str:
    """Non-root guest script invoking pkexec sc-autoupdate autoupdate-set via PTY driver."""
    if not isinstance(marker, str) or not MARKER_NAME_RE.fullmatch(marker):
        raise ValueError("invalid marker name")
    if mode not in ("off", "security", "all"):
        raise ValueError("invalid autoupdate mode")
    if not re.fullmatch(r"[a-z_]+", prompt_key):
        raise ValueError("invalid prompt key")
    req_name = "%s_REQ.json" % marker
    out_name = "%s.out" % marker
    err_name = "%s.err" % marker
    return (
        "export PATH=/usr/sbin:/usr/bin\n"
        "export LC_ALL=C\n"
        "P=/mnt/aosproof; mkdir -p \"$P\"\n"
        "rm -f \"$P/%s.waiting\" \"$P/%s.noprompt\" \"$P/%s.prompt\" \"$P/%s.transcript\"\n"
        % (marker, marker, marker, marker)
        + "printf '{\"mode\":\"%s\"}' > \"$P/%s\"\n" % (mode, req_name)
        + "/usr/bin/python3 \"$P/pkexec-pty-driver.py\" \\\n"
        + "  --action-id \"" + AUTOUPDATE_POLKIT_ACTION + "\" \\\n"
        + "  --pw-file \"$P/%s.pw\" \\\n" % marker
        + "  --req-file \"$P/%s\" \\\n" % req_name
        + "  --out-file \"$P/%s\" \\\n" % out_name
        + "  --err-file \"$P/%s\" \\\n" % err_name
        + "  --waiting-file \"$P/%s.waiting\" \\\n" % marker
        + "  --noprompt-file \"$P/%s.noprompt\" \\\n" % marker
        + "  --prompt-file \"$P/%s.prompt\" \\\n" % marker
        + "  --prompt-key \"%s\" \\\n" % prompt_key
        + "  --transcript-file \"$P/%s.transcript\" \\\n" % marker
        + "  --prompt-timeout %d \\\n" % UPDATEALL_PKEXEC_PROMPT_TIMEOUT
        + "  --ack-timeout %d \\\n" % UPDATEALL_PKEXEC_ACK_TIMEOUT
        + "  --exec-timeout %d \\\n" % SU_SET_EXEC_TIMEOUT
        + "  --wait-ack \\\n"
        + "  -- /usr/bin/pkexec \"" + SC_AUTOUPDATE_BIN + "\" autoupdate-set\n"
        + "set_rc=$?\n"
        + "printf 'set_rc=%%s\\n' \"$set_rc\" > \"$P/%s.rc\" || exit 1\n" % marker
        + "sync || exit 1\n"
    )


def build_guest_su_prep_script() -> str:
    """Prepare proof perms/pw files and inspect stock-unit drop-ins on the main VM."""
    return (
        "export PATH=/usr/sbin:/usr/bin\n"
        "export LC_ALL=C\n"
        "P=/mnt/aosproof; mkdir -p \"$P\"\n"
        "chown root:qa \"$P\"\n"
        "chmod 1775 \"$P\"\n"
        "if [ -f \"$P/pkexec-pty-driver.py\" ] && [ ! -L \"$P/pkexec-pty-driver.py\" ]; then\n"
        "  chmod 0644 \"$P/pkexec-pty-driver.py\"\n"
        "fi\n"
        "for pwf in SU_SET_OFF.pw SU_SET_SEC.pw SU_SET_ALL.pw; do\n"
        "  if [ -f \"$P/$pwf\" ] && [ ! -L \"$P/$pwf\" ]; then\n"
        "    chown qa:qa \"$P/$pwf\"\n"
        "    chmod 0600 \"$P/$pwf\"\n"
        "  fi\n"
        "done\n"
        "{\n"
        "  cat /proc/sys/kernel/random/boot_id > \"$P/SU_BOOT_BEFORE.txt\"\n"
        "  journalctl --list-boots --no-pager > \"$P/SU_LIST_BOOTS_BEFORE.txt\" 2>&1\n"
        "  systemctl cat dnf5-automatic.service --no-pager > \"$P/SU_CAT_DNF5.txt\" 2>&1\n"
        "  echo \"cat_dnf5_rc=$?\" >> \"$P/SU_CAT_DNF5.txt\"\n"
        "  systemctl cat dnf-automatic.service --no-pager > \"$P/SU_CAT_DNF.txt\" 2>&1\n"
        "  echo \"cat_dnf_rc=$?\" >> \"$P/SU_CAT_DNF.txt\"\n"
        "  echo \"su_prep_ok=1\"\n"
        "} > \"$P/SU_PREP.txt\" 2>&1\n"
    )


def build_guest_su_run_off_script() -> str:
    """Start dnf5-automatic.service and dnf-automatic.service in mode off; assert refusal and no transaction."""
    return (
        "export PATH=/usr/sbin:/usr/bin\n"
        "export LC_ALL=C\n"
        "P=/mnt/aosproof; mkdir -p \"$P\"\n"
        "{\n"
        "  /usr/bin/timeout " + str(U040_CU_TIMEOUT) + " /usr/bin/dnf5 history list </dev/null > \"$P/SU_TX_BEFORE.txt\" 2> \"$P/SU_TX_BEFORE.err\"\n"
        "  printf 'before_rc=%s\\n' \"$?\" > \"$P/SU_TX_RC.txt\"\n"
        "  tx_before=$(/usr/bin/awk '$1 ~ /^[0-9]+$/ {print $1; exit}' \"$P/SU_TX_BEFORE.txt\")\n"
        "  printf 'tx_before_off=%s\\n' \"${tx_before:-0}\" > \"$P/SU_OFF_TX.txt\"\n"
        "  if [ -f \"" + SC_HISTORY_PATH + "\" ]; then\n"
        "    if ! hb=$(/usr/bin/awk 'END{print NR+0}' \"" + SC_HISTORY_PATH + "\"); then hb=-1; fi\n"
        "  else hb=0; fi\n"
        "  printf 'hist_before_off=%s\\n' \"${hb:--1}\" > \"$P/SU_OFF_HIST.count\"\n"
        "  cur1=$(journalctl -b -n 0 --show-cursor 2>/dev/null | /usr/bin/sed -n 's/^-- cursor: //p' | /usr/bin/head -n 1)\n"
        "  systemctl start dnf5-automatic.service > \"$P/SU_OFF_DNF5.out\" 2>&1\n"
        "  off_dnf5_rc=$?\n"
        "  printf 'off_dnf5_rc=%s\\n' \"$off_dnf5_rc\" > \"$P/SU_OFF_RC.txt\"\n"
        "  if [ -n \"$cur1\" ]; then\n"
        "    journalctl -b --no-pager --after-cursor=\"$cur1\" -u dnf5-automatic.service -u dnf-automatic.service > \"$P/SU_OFF_DNF5_JOURNAL.txt\" 2>&1\n"
        "  else\n"
        "    journalctl -b --no-pager -n 80 -u dnf5-automatic.service -u dnf-automatic.service > \"$P/SU_OFF_DNF5_JOURNAL.txt\" 2>&1\n"
        "  fi\n"
        "  if [ -f \"" + AUTOUPDATE_STATUS_PATH + "\" ]; then cat \"" + AUTOUPDATE_STATUS_PATH + "\" > \"$P/SU_OFF_DNF5_STATUS.json\"; fi\n"
        "  cur2=$(journalctl -b -n 0 --show-cursor 2>/dev/null | /usr/bin/sed -n 's/^-- cursor: //p' | /usr/bin/head -n 1)\n"
        "  systemctl start dnf-automatic.service > \"$P/SU_OFF_DNF.out\" 2>&1\n"
        "  off_dnf_rc=$?\n"
        "  printf 'off_dnf_rc=%s\\n' \"$off_dnf_rc\" >> \"$P/SU_OFF_RC.txt\"\n"
        "  if [ -n \"$cur2\" ]; then\n"
        "    journalctl -b --no-pager --after-cursor=\"$cur2\" -u dnf5-automatic.service -u dnf-automatic.service > \"$P/SU_OFF_DNF_JOURNAL.txt\" 2>&1\n"
        "  else\n"
        "    journalctl -b --no-pager -n 80 -u dnf5-automatic.service -u dnf-automatic.service > \"$P/SU_OFF_DNF_JOURNAL.txt\" 2>&1\n"
        "  fi\n"
        "  if [ -f \"" + AUTOUPDATE_STATUS_PATH + "\" ]; then cat \"" + AUTOUPDATE_STATUS_PATH + "\" > \"$P/SU_OFF_DNF_STATUS.json\"; fi\n"
        "  /usr/bin/timeout " + str(U040_CU_TIMEOUT) + " /usr/bin/dnf5 history list </dev/null > \"$P/SU_TX_AFTER.txt\" 2> \"$P/SU_TX_AFTER.err\"\n"
        "  printf 'after_rc=%s\\n' \"$?\" >> \"$P/SU_TX_RC.txt\"\n"
        "  tx_after=$(/usr/bin/awk '$1 ~ /^[0-9]+$/ {print $1; exit}' \"$P/SU_TX_AFTER.txt\")\n"
        "  printf 'tx_after_off=%s\\n' \"${tx_after:-0}\" >> \"$P/SU_OFF_TX.txt\"\n"
        "  if [ -f \"" + SC_HISTORY_PATH + "\" ]; then\n"
        "    if ! ha=$(/usr/bin/awk 'END{print NR+0}' \"" + SC_HISTORY_PATH + "\"); then ha=-1; fi\n"
        "    tail -n 4 \"" + SC_HISTORY_PATH + "\" > \"$P/SU_OFF_HIST.txt\" 2>&1\n"
        "  else ha=0; fi\n"
        "  printf 'hist_after_off=%s\\n' \"${ha:--1}\" >> \"$P/SU_OFF_HIST.count\"\n"
        "  cat \"$P/SU_OFF_RC.txt\" \"$P/SU_OFF_TX.txt\"\n"
        "} > \"$P/SU_RUN_OFF.txt\" 2>&1\n"
    )


def build_guest_su_run_mode_script(mode: str, unit: str, tag: str) -> str:
    """Start a stock unit in mode security or all and record runner journal, status, and history."""
    allowed = {
        ("security", "dnf5-automatic.service", "SEC"),
        ("security", "dnf-automatic.service", "SECDNF"),
        ("all", "dnf-automatic.service", "ALL"),
        ("all", "dnf5-automatic.service", "ALLDNF5"),
    }
    if (mode, unit, tag) not in allowed:
        raise ValueError("invalid stock unit run")
    low = tag.lower()
    return (
        "export PATH=/usr/sbin:/usr/bin\n"
        "export LC_ALL=C\n"
        "P=/mnt/aosproof; mkdir -p \"$P\"\n"
        "{\n"
        "  if [ -f \"" + SC_HISTORY_PATH + "\" ]; then\n"
        "    if ! hb=$(/usr/bin/awk 'END{print NR+0}' \"" + SC_HISTORY_PATH + "\"); then hb=-1; fi\n"
        "  else hb=0; fi\n"
        "  printf 'hist_before_%s=%s\\n' \"" + low + "\" \"${hb:--1}\" > \"$P/SU_" + tag + "_HIST.count\"\n"
        "  cur=$(journalctl -b -n 0 --show-cursor 2>/dev/null | /usr/bin/sed -n 's/^-- cursor: //p' | /usr/bin/head -n 1)\n"
        "  systemctl start " + unit + " > \"$P/SU_" + tag + ".out\" 2>&1\n"
        "  urc=$?\n"
        "  printf '%s_unit_rc=%s\\n' \"" + low + "\" \"$urc\" > \"$P/SU_" + tag + ".rc\"\n"
        "  if [ -n \"$cur\" ]; then\n"
        "    journalctl -b --no-pager --after-cursor=\"$cur\" -u dnf5-automatic.service -u dnf-automatic.service > \"$P/SU_" + tag + "_JOURNAL.txt\" 2>&1\n"
        "  else\n"
        "    journalctl -b --no-pager -n 80 -u dnf5-automatic.service -u dnf-automatic.service > \"$P/SU_" + tag + "_JOURNAL.txt\" 2>&1\n"
        "  fi\n"
        "  if [ -f \"" + AUTOUPDATE_STATUS_PATH + "\" ]; then cat \"" + AUTOUPDATE_STATUS_PATH + "\" > \"$P/SU_" + tag + "_STATUS.json\"; fi\n"
        "  if [ -f \"" + SC_HISTORY_PATH + "\" ]; then\n"
        "    if ! ha=$(/usr/bin/awk 'END{print NR+0}' \"" + SC_HISTORY_PATH + "\"); then ha=-1; fi\n"
        "    tail -n 3 \"" + SC_HISTORY_PATH + "\" > \"$P/SU_" + tag + "_HIST.txt\" 2>&1\n"
        "  else ha=0; fi\n"
        "  printf 'hist_after_%s=%s\\n' \"" + low + "\" \"${ha:--1}\" >> \"$P/SU_" + tag + "_HIST.count\"\n"
        "  cat \"$P/SU_" + tag + ".rc\"\n"
        "} > \"$P/SU_RUN_" + tag + ".txt\" 2>&1\n"
    )


def build_guest_su_collect_script() -> str:
    """Clean up proof secrets and assemble all stock-units sections into STOCK_UNITS.txt."""
    return (
        "export PATH=/usr/sbin:/usr/bin\n"
        "export LC_ALL=C\n"
        "P=/mnt/aosproof; mkdir -p \"$P\"\n"
        "rm -f \"$P/SU_SET_OFF.pw\" \"$P/SU_SET_SEC.pw\" \"$P/SU_SET_ALL.pw\"\n"
        "{\n"
        "  echo \"=== SECTION: boot_id_before ===\"\n"
        "  if [ -f \"$P/SU_BOOT_BEFORE.txt\" ]; then cat \"$P/SU_BOOT_BEFORE.txt\"; echo; fi\n"
        "  echo \"=== SECTION: list_boots_before ===\"\n"
        "  if [ -f \"$P/SU_LIST_BOOTS_BEFORE.txt\" ]; then cat \"$P/SU_LIST_BOOTS_BEFORE.txt\"; echo; fi\n"
        "  echo \"=== SECTION: cat_dnf5 ===\"\n"
        "  if [ -f \"$P/SU_CAT_DNF5.txt\" ]; then cat \"$P/SU_CAT_DNF5.txt\"; echo; fi\n"
        "  echo \"=== SECTION: cat_dnf ===\"\n"
        "  if [ -f \"$P/SU_CAT_DNF.txt\" ]; then cat \"$P/SU_CAT_DNF.txt\"; echo; fi\n"
        "  echo \"=== SECTION: pkexec_prompt ===\"\n"
        "  for m in SU_SET_OFF SU_SET_SEC SU_SET_ALL; do\n"
        "    if [ -f \"$P/$m.prompt\" ]; then cat \"$P/$m.prompt\"; fi\n"
        "  done\n"
        "  echo \"=== SECTION: prompt_transcript ===\"\n"
        "  for m in SU_SET_OFF SU_SET_SEC SU_SET_ALL; do\n"
        "    if [ -f \"$P/$m.transcript\" ]; then echo \"--- $m ---\"; cat \"$P/$m.transcript\"; echo; fi\n"
        "  done\n"
        "  echo \"=== SECTION: set_off_rc ===\"\n"
        "  if [ -f \"$P/SU_SET_OFF.rc\" ]; then cat \"$P/SU_SET_OFF.rc\"; else echo \"set_rc=-1\"; fi\n"
        "  echo \"=== SECTION: set_off_json ===\"\n"
        "  if [ -f \"$P/SU_SET_OFF.out\" ]; then cat \"$P/SU_SET_OFF.out\"; echo; fi\n"
        "  echo \"=== SECTION: off_rc ===\"\n"
        "  if [ -f \"$P/SU_OFF_RC.txt\" ]; then cat \"$P/SU_OFF_RC.txt\"; fi\n"
        "  echo \"=== SECTION: off_tx ===\"\n"
        "  if [ -f \"$P/SU_OFF_TX.txt\" ]; then cat \"$P/SU_OFF_TX.txt\"; fi\n"
        "  echo \"=== SECTION: tx_query_rc ===\"\n"
        "  if [ -f \"$P/SU_TX_RC.txt\" ]; then cat \"$P/SU_TX_RC.txt\"; fi\n"
        "  echo \"=== SECTION: tx_before_stderr ===\"\n"
        "  if [ -f \"$P/SU_TX_BEFORE.err\" ]; then cat \"$P/SU_TX_BEFORE.err\"; fi\n"
        "  echo \"=== SECTION: tx_after_stderr ===\"\n"
        "  if [ -f \"$P/SU_TX_AFTER.err\" ]; then cat \"$P/SU_TX_AFTER.err\"; fi\n"
        "  echo \"=== SECTION: tx_before_snapshot ===\"\n"
        "  if [ -f \"$P/SU_TX_BEFORE.txt\" ]; then cat \"$P/SU_TX_BEFORE.txt\"; fi\n"
        "  echo \"=== SECTION: tx_after_snapshot ===\"\n"
        "  if [ -f \"$P/SU_TX_AFTER.txt\" ]; then cat \"$P/SU_TX_AFTER.txt\"; fi\n"
        "  echo \"=== SECTION: off_hist_count ===\"\n"
        "  if [ -f \"$P/SU_OFF_HIST.count\" ]; then cat \"$P/SU_OFF_HIST.count\"; fi\n"
        "  echo \"=== SECTION: off_hist_tail ===\"\n"
        "  if [ -f \"$P/SU_OFF_HIST.txt\" ]; then cat \"$P/SU_OFF_HIST.txt\"; echo; fi\n"
        "  echo \"=== SECTION: off_dnf5_journal ===\"\n"
        "  if [ -f \"$P/SU_OFF_DNF5_JOURNAL.txt\" ]; then cat \"$P/SU_OFF_DNF5_JOURNAL.txt\"; echo; fi\n"
        "  echo \"=== SECTION: off_dnf5_status ===\"\n"
        "  if [ -f \"$P/SU_OFF_DNF5_STATUS.json\" ]; then cat \"$P/SU_OFF_DNF5_STATUS.json\"; echo; fi\n"
        "  echo \"=== SECTION: off_dnf_journal ===\"\n"
        "  if [ -f \"$P/SU_OFF_DNF_JOURNAL.txt\" ]; then cat \"$P/SU_OFF_DNF_JOURNAL.txt\"; echo; fi\n"
        "  echo \"=== SECTION: off_dnf_status ===\"\n"
        "  if [ -f \"$P/SU_OFF_DNF_STATUS.json\" ]; then cat \"$P/SU_OFF_DNF_STATUS.json\"; echo; fi\n"
        "  echo \"=== SECTION: set_sec_rc ===\"\n"
        "  if [ -f \"$P/SU_SET_SEC.rc\" ]; then cat \"$P/SU_SET_SEC.rc\"; else echo \"set_rc=-1\"; fi\n"
        "  echo \"=== SECTION: set_sec_json ===\"\n"
        "  if [ -f \"$P/SU_SET_SEC.out\" ]; then cat \"$P/SU_SET_SEC.out\"; echo; fi\n"
        "  echo \"=== SECTION: sec_rc ===\"\n"
        "  if [ -f \"$P/SU_SEC.rc\" ]; then cat \"$P/SU_SEC.rc\"; else echo \"sec_unit_rc=-1\"; fi\n"
        "  echo \"=== SECTION: sec_journal ===\"\n"
        "  if [ -f \"$P/SU_SEC_JOURNAL.txt\" ]; then cat \"$P/SU_SEC_JOURNAL.txt\"; echo; fi\n"
        "  echo \"=== SECTION: sec_status ===\"\n"
        "  if [ -f \"$P/SU_SEC_STATUS.json\" ]; then cat \"$P/SU_SEC_STATUS.json\"; echo; fi\n"
        "  echo \"=== SECTION: sec_hist_count ===\"\n"
        "  if [ -f \"$P/SU_SEC_HIST.count\" ]; then cat \"$P/SU_SEC_HIST.count\"; fi\n"
        "  echo \"=== SECTION: sec_hist_tail ===\"\n"
        "  if [ -f \"$P/SU_SEC_HIST.txt\" ]; then cat \"$P/SU_SEC_HIST.txt\"; echo; fi\n"
        "  echo \"=== SECTION: secdnf_rc ===\"\n"
        "  if [ -f \"$P/SU_SECDNF.rc\" ]; then cat \"$P/SU_SECDNF.rc\"; else echo \"secdnf_unit_rc=-1\"; fi\n"
        "  echo \"=== SECTION: secdnf_journal ===\"\n"
        "  if [ -f \"$P/SU_SECDNF_JOURNAL.txt\" ]; then cat \"$P/SU_SECDNF_JOURNAL.txt\"; echo; fi\n"
        "  echo \"=== SECTION: secdnf_status ===\"\n"
        "  if [ -f \"$P/SU_SECDNF_STATUS.json\" ]; then cat \"$P/SU_SECDNF_STATUS.json\"; echo; fi\n"
        "  echo \"=== SECTION: secdnf_hist_count ===\"\n"
        "  if [ -f \"$P/SU_SECDNF_HIST.count\" ]; then cat \"$P/SU_SECDNF_HIST.count\"; fi\n"
        "  echo \"=== SECTION: secdnf_hist_tail ===\"\n"
        "  if [ -f \"$P/SU_SECDNF_HIST.txt\" ]; then cat \"$P/SU_SECDNF_HIST.txt\"; echo; fi\n"
        "  echo \"=== SECTION: set_all_rc ===\"\n"
        "  if [ -f \"$P/SU_SET_ALL.rc\" ]; then cat \"$P/SU_SET_ALL.rc\"; else echo \"set_rc=-1\"; fi\n"
        "  echo \"=== SECTION: set_all_json ===\"\n"
        "  if [ -f \"$P/SU_SET_ALL.out\" ]; then cat \"$P/SU_SET_ALL.out\"; echo; fi\n"
        "  echo \"=== SECTION: all_rc ===\"\n"
        "  if [ -f \"$P/SU_ALL.rc\" ]; then cat \"$P/SU_ALL.rc\"; else echo \"all_unit_rc=-1\"; fi\n"
        "  echo \"=== SECTION: all_journal ===\"\n"
        "  if [ -f \"$P/SU_ALL_JOURNAL.txt\" ]; then cat \"$P/SU_ALL_JOURNAL.txt\"; echo; fi\n"
        "  echo \"=== SECTION: all_status ===\"\n"
        "  if [ -f \"$P/SU_ALL_STATUS.json\" ]; then cat \"$P/SU_ALL_STATUS.json\"; echo; fi\n"
        "  echo \"=== SECTION: all_hist_count ===\"\n"
        "  if [ -f \"$P/SU_ALL_HIST.count\" ]; then cat \"$P/SU_ALL_HIST.count\"; fi\n"
        "  echo \"=== SECTION: all_hist_tail ===\"\n"
        "  if [ -f \"$P/SU_ALL_HIST.txt\" ]; then cat \"$P/SU_ALL_HIST.txt\"; echo; fi\n"
        "  echo \"=== SECTION: alldnf5_rc ===\"\n"
        "  if [ -f \"$P/SU_ALLDNF5.rc\" ]; then cat \"$P/SU_ALLDNF5.rc\"; else echo \"alldnf5_unit_rc=-1\"; fi\n"
        "  echo \"=== SECTION: alldnf5_journal ===\"\n"
        "  if [ -f \"$P/SU_ALLDNF5_JOURNAL.txt\" ]; then cat \"$P/SU_ALLDNF5_JOURNAL.txt\"; echo; fi\n"
        "  echo \"=== SECTION: alldnf5_status ===\"\n"
        "  if [ -f \"$P/SU_ALLDNF5_STATUS.json\" ]; then cat \"$P/SU_ALLDNF5_STATUS.json\"; echo; fi\n"
        "  echo \"=== SECTION: alldnf5_hist_count ===\"\n"
        "  if [ -f \"$P/SU_ALLDNF5_HIST.count\" ]; then cat \"$P/SU_ALLDNF5_HIST.count\"; fi\n"
        "  echo \"=== SECTION: alldnf5_hist_tail ===\"\n"
        "  if [ -f \"$P/SU_ALLDNF5_HIST.txt\" ]; then cat \"$P/SU_ALLDNF5_HIST.txt\"; echo; fi\n"
        "  echo \"=== SECTION: boot_baseline ===\"\n"
        "  /usr/libexec/avalonos/boot-baseline verify 2>&1\n"
        "  echo \"baseline_rc=$?\"\n"
        "  echo \"=== SECTION: boot_id_after ===\"\n"
        "  cat /proc/sys/kernel/random/boot_id\n"
        "  echo \"=== SECTION: list_boots_after ===\"\n"
        "  journalctl --list-boots --no-pager 2>&1\n"
        + build_diagnostic_sections(mode=False) +
        "} > \"$P/STOCK_UNITS.txt\" 2>&1\n"
        "clear || true\n"
        "printf '=== Stock units final state ===\\n'\n"
        "if [ -f \"$P/SU_OFF_RC.txt\" ]; then cat \"$P/SU_OFF_RC.txt\"; fi\n"
        "if [ -f \"$P/SU_SEC.rc\" ]; then cat \"$P/SU_SEC.rc\"; fi\n"
        "if [ -f \"$P/SU_ALL.rc\" ]; then cat \"$P/SU_ALL.rc\"; fi\n"
    )


def build_guest_ar_prep_script() -> str:
    """Prepare a bumped test package from the avalonos repo for --autoupdate-avalonos-repo."""
    return (
        "export PATH=/usr/sbin:/usr/bin\n"
        "export LC_ALL=C\n"
        "P=/mnt/aosproof; mkdir -p \"$P\"\n"
        "chown root:qa \"$P\"\n"
        "chmod 1775 \"$P\"\n"
        "if [ -f \"$P/pkexec-pty-driver.py\" ] && [ ! -L \"$P/pkexec-pty-driver.py\" ]; then\n"
        "  chmod 0644 \"$P/pkexec-pty-driver.py\"\n"
        "fi\n"
        "if [ -f \"$P/AR_SET_ALL.pw\" ] && [ ! -L \"$P/AR_SET_ALL.pw\" ]; then\n"
        "  chown qa:qa \"$P/AR_SET_ALL.pw\"\n"
        "  chmod 0600 \"$P/AR_SET_ALL.pw\"\n"
        "fi\n"
        "prep_rc=1\n"
        "{\n"
        "  cat /proc/sys/kernel/random/boot_id > \"$P/AR_BOOT_BEFORE.txt\"\n"
        "  journalctl --list-boots --no-pager > \"$P/AR_LIST_BOOTS_BEFORE.txt\" 2>&1\n"
        "  cat " + AVALONOS_REPO_PATH + " > \"$P/AR_REPO_CONF.txt\" 2>&1\n"
        "  /usr/bin/python3 - \"$P/AR_TARGET_PKG.txt\" \"$P/AR_TARGET.txt\" <<'PYEOF'\n"
        "import os, re, subprocess, sys\n"
        "req_path, out_path = sys.argv[1], sys.argv[2]\n"
        "env = {'PATH': '/usr/sbin:/usr/bin', 'LC_ALL': 'C'}\n"
        "pkg_re = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$')\n"
        "evr_re = re.compile(r'^[A-Za-z0-9._+~^:-]{1,128}$')\n"
        "requested = ''\n"
        "if os.path.isfile(req_path) and not os.path.islink(req_path):\n"
        "    with open(req_path, 'r', encoding='utf-8') as fh:\n"
        "        cand = fh.read(256).strip()\n"
        "    if cand and pkg_re.fullmatch(cand):\n"
        "        requested = cand\n"
        "\n"
        "def run(argv, timeout=180):\n"
        "    p = subprocess.run(argv, env=env, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=timeout, check=False)\n"
        "    # Diagnostics for AR_PREP.txt (run-045c gap): argv words, rc and a bounded tail.\n"
        "    print('cmd=%s rc=%d' % (' '.join(a for a in argv[1:] if re.fullmatch(r'[A-Za-z0-9=._+,:/-]{1,64}', a)), p.returncode))\n"
        "    for ln in (p.stdout.splitlines() + p.stderr.splitlines())[-15:]:\n"
        "        print('  | ' + ''.join(ch for ch in ln[:200] if ch.isprintable()))\n"
        "    return p\n"
        "\n"
        "def inst_evr(pkg):\n"
        "    p = run(['/usr/bin/rpm', '-q', '--qf', '%{EVR}\\n', '--', pkg], timeout=30)\n"
        "    if p.returncode != 0:\n"
        "        return None\n"
        "    lines = [ln.strip() for ln in p.stdout.splitlines() if ln.strip()]\n"
        "    return lines[0] if len(lines) == 1 and evr_re.fullmatch(lines[0]) else None\n"
        "\n"
        "def find_upgrades():\n"
        "    p = run(['/usr/bin/dnf5', '-q', '--refresh', 'repoquery', '--upgrades', '--repo=avalonos', '--latest-limit=1', '--queryformat=%{name}\\t%{evr}\\n'])\n"
        "    if p.returncode != 0:\n"
        "        return []\n"
        "    out = []\n"
        "    for ln in p.stdout.splitlines():\n"
        "        parts = ln.strip().split('\\t')\n"
        "        if len(parts) == 2 and pkg_re.fullmatch(parts[0]) and evr_re.fullmatch(parts[1]):\n"
        "            out.append((parts[0], parts[1]))\n"
        "    return out\n"
        "\n"
        "chosen = None\n"
        "upgrades = find_upgrades()\n"
        "for name, evr in upgrades:\n"
        "    if requested:\n"
        "        if name == requested:\n"
        "            chosen = (name, evr)\n"
        "            break\n"
        "    elif not name.startswith('kernel'):\n"
        "        chosen = (name, evr)\n"
        "        break\n"
        "\n"
        "if chosen is None and requested:\n"
        "    run(['/usr/bin/dnf5', '-y', '--setopt=skip_if_unavailable=0', '--setopt=avalonos.skip_if_unavailable=0', '--setopt=sslverify=1', 'downgrade', '--', requested], timeout=300)\n"
        "    for name, evr in find_upgrades():\n"
        "        if name == requested:\n"
        "            chosen = (name, evr)\n"
        "            break\n"
        "\n"
        "if chosen is None and not requested:\n"
        "    av = run(['/usr/bin/dnf5', '-q', 'repoquery', '--available', '--repo=avalonos', '--queryformat=%{name}\\n'])\n"
        "    if av.returncode == 0:\n"
        "        names = sorted({ln.strip() for ln in av.stdout.splitlines() if ln.strip() and pkg_re.fullmatch(ln.strip()) and not ln.strip().startswith('kernel')})\n"
        "        for cand in names[:10]:\n"
        "            if inst_evr(cand) is None:\n"
        "                continue\n"
        "            run(['/usr/bin/dnf5', '-y', '--setopt=skip_if_unavailable=0', '--setopt=avalonos.skip_if_unavailable=0', '--setopt=sslverify=1', 'downgrade', '--', cand], timeout=300)\n"
        "            for name, evr in find_upgrades():\n"
        "                if name == cand:\n"
        "                    chosen = (name, evr)\n"
        "                    break\n"
        "            if chosen is not None:\n"
        "                break\n"
        "\n"
        "if chosen is None:\n"
        "    with open(out_path, 'w', encoding='utf-8') as fh:\n"
        "        fh.write('prep_error=no_bumped_avalonos_package\\n')\n"
        "    sys.exit(1)\n"
        "pkg, avail = chosen\n"
        "before = inst_evr(pkg)\n"
        "if not before or before == avail:\n"
        "    with open(out_path, 'w', encoding='utf-8') as fh:\n"
        "        fh.write('prep_error=version_not_upgradeable\\n')\n"
        "    sys.exit(1)\n"
        "with open(out_path, 'w', encoding='utf-8') as fh:\n"
        "    fh.write('target_pkg=%s\\ninstalled_before=%s\\navailable_evr=%s\\n' % (pkg, before, avail))\n"
        "print('prepared target_pkg=%s installed_before=%s available_evr=%s' % (pkg, before, avail))\n"
        "PYEOF\n"
        "  prep_rc=$?\n"
        "  printf 'ar_prep_rc=%s\\n' \"$prep_rc\"\n"
        "} > \"$P/AR_PREP.txt\" 2>&1\n"
        "exit \"$prep_rc\"\n"
    )


def build_guest_ar_run_ok_script() -> str:
    """Run avalonos-autoupdate.service in mode all against reachable avalonos repo, then clean metadata."""
    return (
        "export PATH=/usr/sbin:/usr/bin\n"
        "export LC_ALL=C\n"
        "P=/mnt/aosproof; mkdir -p \"$P\"\n"
        "{\n"
        "  target_pkg=$(/usr/bin/sed -n 's/^target_pkg=\\([A-Za-z0-9._+-]*\\)$/\\1/p' \"$P/AR_TARGET.txt\" 2>/dev/null | /usr/bin/head -n 1)\n"
        "  if [ -f \"" + SC_HISTORY_PATH + "\" ]; then\n"
        "    if ! hb=$(/usr/bin/awk 'END{print NR+0}' \"" + SC_HISTORY_PATH + "\"); then hb=-1; fi\n"
        "  else hb=0; fi\n"
        "  printf 'hist_before_ok=%s\\n' \"${hb:--1}\" > \"$P/AR_OK_HIST.count\"\n"
        "  cur=$(journalctl -b -n 0 --show-cursor 2>/dev/null | /usr/bin/sed -n 's/^-- cursor: //p' | /usr/bin/head -n 1)\n"
        "  systemctl start avalonos-autoupdate.service > \"$P/AR_OK_START.out\" 2>&1\n"
        "  ok_rc=$?\n"
        "  printf 'ok_service_rc=%s\\n' \"$ok_rc\" > \"$P/AR_OK.rc\"\n"
        "  if [ -n \"$cur\" ]; then\n"
        "    journalctl -b --no-pager --after-cursor=\"$cur\" -u avalonos-autoupdate.service -t avalonos-autoupdate > \"$P/AR_OK_JOURNAL.txt\" 2>&1\n"
        "  else\n"
        "    journalctl -b --no-pager -n 120 -u avalonos-autoupdate.service -t avalonos-autoupdate > \"$P/AR_OK_JOURNAL.txt\" 2>&1\n"
        "  fi\n"
        "  if [ -n \"$target_pkg\" ]; then\n"
        "    inst_after=$(/usr/bin/rpm -q --qf '%{EVR}\\n' -- \"$target_pkg\" 2>/dev/null | /usr/bin/head -n 1)\n"
        "    printf 'installed_after=%s\\n' \"${inst_after:-missing}\" > \"$P/AR_INSTALLED_AFTER.txt\"\n"
        "  fi\n"
        "  if [ -f \"" + AUTOUPDATE_STATUS_PATH + "\" ]; then cat \"" + AUTOUPDATE_STATUS_PATH + "\" > \"$P/AR_OK_STATUS.json\"; fi\n"
        "  if [ -f \"" + SC_HISTORY_PATH + "\" ]; then\n"
        "    if ! ha=$(/usr/bin/awk 'END{print NR+0}' \"" + SC_HISTORY_PATH + "\"); then ha=-1; fi\n"
        "    tail -n 3 \"" + SC_HISTORY_PATH + "\" > \"$P/AR_OK_HIST.txt\" 2>&1\n"
        "  else ha=0; fi\n"
        "  printf 'hist_after_ok=%s\\n' \"${ha:--1}\" >> \"$P/AR_OK_HIST.count\"\n"
        "  /usr/libexec/avalonos/boot-baseline verify > \"$P/AR_OK_BASELINE.txt\" 2>&1\n"
        "  echo \"baseline_rc=$?\" >> \"$P/AR_OK_BASELINE.txt\"\n"
        "  cat /proc/sys/kernel/random/boot_id > \"$P/AR_BOOT_MID.txt\"\n"
        "  /usr/bin/python3 - \"$P/AR_EFFECTIVE.txt\" <<'PYEOF'\n"
        + build_guest_ar_effective_py() +
        "PYEOF\n"
        "  eff_rc=$?\n"
        "  if [ \"$eff_rc\" -ne 0 ]; then exit \"$eff_rc\"; fi\n"
        "  /usr/bin/timeout " + str(U040_CU_TIMEOUT) + " /usr/bin/dnf5 clean metadata --repo=avalonos </dev/null > \"$P/AR_OK_CLEAN.out\" 2>&1\n"
        "  clean_rc=$?\n"
        "  printf 'clean_rc=%s\\n' \"$clean_rc\" > \"$P/AR_OK_CLEAN.rc\"\n"
        "  if [ \"$clean_rc\" -ne 0 ]; then exit \"$clean_rc\"; fi\n"
        "  cat \"$P/AR_OK.rc\" \"$P/AR_INSTALLED_AFTER.txt\"\n"
        "} > \"$P/AR_RUN_OK.txt\" 2>&1\n"
    )


def build_guest_ar_effective_py() -> str:
    """Guest Python that records the effective avalonos URL while the repo is reachable."""
    return (
        "import os, re, subprocess, sys\n"
        "out_path = sys.argv[1]\n"
        "repo_path = %s\n"
        "hosts_path = '/etc/hosts'\n"
        "addr = %s\n"
        "host = %s\n"
        "env = {'PATH': '/usr/sbin:/usr/bin', 'LC_ALL': 'C'}\n"
        "baseurl = ''\n"
        "metalink = ''\n"
        "in_sec = False\n"
        "if os.path.isfile(repo_path) and not os.path.islink(repo_path):\n"
        "    with open(repo_path, 'r', encoding='utf-8', errors='replace') as fh:\n"
        "        text = fh.read(65536)\n"
        "    for raw in text.splitlines():\n"
        "        line = raw.strip()\n"
        "        if not line or line.startswith('#') or line.startswith(';'):\n"
        "            continue\n"
        "        if line.startswith('[') and line.endswith(']'):\n"
        "            in_sec = line[1:-1].strip() == 'avalonos'\n"
        "            continue\n"
        "        if (not in_sec) or ('=' not in line):\n"
        "            continue\n"
        "        key, val = line.split('=', 1)\n"
        "        key = key.strip().lower()\n"
        "        val = val.strip()\n"
        "        if key == 'baseurl' and not baseurl:\n"
        "            baseurl = val\n"
        "        elif key == 'metalink' and not metalink:\n"
        "            metalink = val\n"
        "repoinfo_rc = 1\n"
        "repoinfo = ''\n"
        "try:\n"
        "    proc = subprocess.run(\n"
        "        ['/usr/bin/dnf5', '--setopt=skip_if_unavailable=1', 'repoinfo', '--', 'avalonos'],\n"
        "        env=env, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=%d, check=False,\n"
        "    )\n"
        "    repoinfo_rc = proc.returncode\n"
        "    repoinfo = (proc.stdout or '') + '\\n' + (proc.stderr or '')\n"
        "except (OSError, subprocess.TimeoutExpired):\n"
        "    repoinfo_rc = 124\n"
        "effective = ''\n"
        "info_metalink = ''\n"
        "url_re = re.compile(r'https://\\S+')\n"
        "for raw in repoinfo.splitlines():\n"
        "    line = raw.strip()\n"
        "    low = line.lower()\n"
        "    found = url_re.search(line)\n"
        "    if found is None:\n"
        "        continue\n"
        "    url = found.group(0).rstrip('),;')\n"
        "    if (('base url' in low) or ('baseurl' in low) or ('repo url' in low)) and ('metalink' not in low) and (not effective):\n"
        "        effective = url\n"
        "    if ('metalink' in low) and (not info_metalink):\n"
        "        info_metalink = url\n"
        "if info_metalink:\n"
        "    metalink = info_metalink\n"
        "hosts_line = ''\n"
        "if os.path.isfile(hosts_path) and not os.path.islink(hosts_path):\n"
        "    with open(hosts_path, 'r', encoding='utf-8', errors='replace') as fh:\n"
        "        for raw in fh:\n"
        "            tokens = raw.split('#', 1)[0].split()\n"
        "            if addr in tokens and host in tokens:\n"
        "                hosts_line = ' '.join(tokens)\n"
        "                break\n"
        "def one_line(value):\n"
        "    value = value.replace('\\n', ' ').replace('\\r', ' ').strip()\n"
        "    if len(value) > 512:\n"
        "        value = value[:512]\n"
        "    return value\n"
        "with open(out_path, 'w', encoding='utf-8') as fh:\n"
        "    fh.write('repoinfo_rc=%%s\\n' %% repoinfo_rc)\n"
        "    fh.write('baseurl=%%s\\n' %% one_line(baseurl))\n"
        "    fh.write('metalink=%%s\\n' %% one_line(metalink))\n"
        "    fh.write('effective_url=%%s\\n' %% one_line(effective))\n"
        "    fh.write('hosts_line=%%s\\n' %% one_line(hosts_line))\n"
    ) % (
        json.dumps(AVALONOS_REPO_PATH),
        json.dumps(CONTROLLED_AVALONOS_ADDR),
        json.dumps(CONTROLLED_AVALONOS_HOST),
        AR_REPOINFO_TIMEOUT,
    )


def build_guest_ar_run_unreach_script() -> str:
    """Clean metadata, probe the unreachable avalonos repo, then capture the failure journal."""
    return (
        "export PATH=/usr/sbin:/usr/bin\n"
        "export LC_ALL=C\n"
        "P=/mnt/aosproof; mkdir -p \"$P\"\n"
        "{\n"
        "  if [ ! -f \"$P/AR_EFFECTIVE.txt\" ]; then\n"
        "    printf 'repoinfo_rc=1\\n' > \"$P/AR_EFFECTIVE.txt\"\n"
        "    exit 1\n"
        "  fi\n"
        "  /usr/bin/timeout " + str(U040_CU_TIMEOUT) + " /usr/bin/dnf5 clean metadata --repo=avalonos </dev/null > \"$P/AR_CLEAN.out\" 2>&1\n"
        "  clean_rc=$?\n"
        "  printf 'clean_rc=%s\\n' \"$clean_rc\" > \"$P/AR_CLEAN.rc\"\n"
        "  probe_rc=99\n"
        "  if [ \"$clean_rc\" -eq 0 ]; then\n"
        "    /usr/bin/timeout " + str(AR_PROBE_TIMEOUT) + " /usr/bin/dnf5 --setopt=skip_if_unavailable=0 --setopt=avalonos.skip_if_unavailable=0 -q repoquery --repo=avalonos --queryformat '%{name}\\n' --available </dev/null > \"$P/AR_PROBE.out\" 2>&1\n"
        "    probe_rc=$?\n"
        "  fi\n"
        "  printf 'probe_rc=%s\\n' \"$probe_rc\" > \"$P/AR_PROBE.rc\"\n"
        "  if [ \"$clean_rc\" -ne 0 ]; then exit \"$clean_rc\"; fi\n"
        "  if [ -f \"" + SC_HISTORY_PATH + "\" ]; then\n"
        "    if ! hb=$(/usr/bin/awk 'END{print NR+0}' \"" + SC_HISTORY_PATH + "\"); then hb=-1; fi\n"
        "  else hb=0; fi\n"
        "  printf 'hist_before_unreach=%s\\n' \"${hb:--1}\" > \"$P/AR_UNREACH_HIST.count\"\n"
        "  cur=$(journalctl -b -n 0 --show-cursor 2>/dev/null | /usr/bin/sed -n 's/^-- cursor: //p' | /usr/bin/head -n 1)\n"
        "  systemctl start avalonos-autoupdate.service > \"$P/AR_UNREACH_START.out\" 2>&1\n"
        "  urc=$?\n"
        "  printf 'unreach_service_rc=%s\\n' \"$urc\" > \"$P/AR_UNREACH.rc\"\n"
        "  if [ -n \"$cur\" ]; then\n"
        "    journalctl -b --no-pager --after-cursor=\"$cur\" -u avalonos-autoupdate.service -t avalonos-autoupdate > \"$P/AR_UNREACH_JOURNAL.txt\" 2>&1\n"
        "  else\n"
        "    journalctl -b --no-pager -n 120 -u avalonos-autoupdate.service -t avalonos-autoupdate > \"$P/AR_UNREACH_JOURNAL.txt\" 2>&1\n"
        "  fi\n"
        "  if [ -f \"" + AUTOUPDATE_STATUS_PATH + "\" ]; then cat \"" + AUTOUPDATE_STATUS_PATH + "\" > \"$P/AR_UNREACH_STATUS.json\"; fi\n"
        "  if [ -f \"" + SC_HISTORY_PATH + "\" ]; then\n"
        "    if ! ha=$(/usr/bin/awk 'END{print NR+0}' \"" + SC_HISTORY_PATH + "\"); then ha=-1; fi\n"
        "    tail -n 3 \"" + SC_HISTORY_PATH + "\" > \"$P/AR_UNREACH_HIST.txt\" 2>&1\n"
        "  else ha=0; fi\n"
        "  printf 'hist_after_unreach=%s\\n' \"${ha:--1}\" >> \"$P/AR_UNREACH_HIST.count\"\n"
        "  cat \"$P/AR_UNREACH.rc\"\n"
        "} > \"$P/AR_RUN_UNREACH.txt\" 2>&1\n"
    )


def build_guest_ar_collect_script() -> str:
    """Clean up proof secrets and assemble avalonos-repo auto-update evidence into AVALONOS_REPO.txt."""
    return (
        "export PATH=/usr/sbin:/usr/bin\n"
        "export LC_ALL=C\n"
        "P=/mnt/aosproof; mkdir -p \"$P\"\n"
        "rm -f \"$P/AR_SET_ALL.pw\"\n"
        "{\n"
        "  echo \"=== SECTION: boot_id_before ===\"\n"
        "  if [ -f \"$P/AR_BOOT_BEFORE.txt\" ]; then cat \"$P/AR_BOOT_BEFORE.txt\"; echo; fi\n"
        "  echo \"=== SECTION: boot_id_mid ===\"\n"
        "  if [ -f \"$P/AR_BOOT_MID.txt\" ]; then cat \"$P/AR_BOOT_MID.txt\"; echo; fi\n"
        "  echo \"=== SECTION: list_boots_before ===\"\n"
        "  if [ -f \"$P/AR_LIST_BOOTS_BEFORE.txt\" ]; then cat \"$P/AR_LIST_BOOTS_BEFORE.txt\"; echo; fi\n"
        "  echo \"=== SECTION: avalonos_repo ===\"\n"
        "  if [ -f \"$P/AR_REPO_CONF.txt\" ]; then cat \"$P/AR_REPO_CONF.txt\"; echo; fi\n"
        "  echo \"=== SECTION: target_pkg ===\"\n"
        "  if [ -f \"$P/AR_TARGET.txt\" ]; then cat \"$P/AR_TARGET.txt\"; echo; fi\n"
        "  echo \"=== SECTION: prep_log ===\"\n"
        "  if [ -f \"$P/AR_PREP.txt\" ] && [ ! -L \"$P/AR_PREP.txt\" ]; then head -c 16384 \"$P/AR_PREP.txt\"; echo; fi\n"
        "  echo \"=== SECTION: pkexec_prompt ===\"\n"
        "  if [ -f \"$P/AR_SET_ALL.prompt\" ]; then cat \"$P/AR_SET_ALL.prompt\"; else echo \"ar_set_all_prompt_state=not_run\"; fi\n"
        "  echo \"=== SECTION: prompt_transcript ===\"\n"
        "  if [ -f \"$P/AR_SET_ALL.transcript\" ]; then echo \"--- AR_SET_ALL ---\"; cat \"$P/AR_SET_ALL.transcript\"; echo; fi\n"
        "  echo \"=== SECTION: set_all_rc ===\"\n"
        "  if [ -f \"$P/AR_SET_ALL.rc\" ]; then cat \"$P/AR_SET_ALL.rc\"; else echo \"set_rc=-1\"; fi\n"
        "  echo \"=== SECTION: set_all_json ===\"\n"
        "  if [ -f \"$P/AR_SET_ALL.out\" ]; then cat \"$P/AR_SET_ALL.out\"; echo; fi\n"
        "  echo \"=== SECTION: ok_service ===\"\n"
        "  if [ -f \"$P/AR_OK.rc\" ]; then cat \"$P/AR_OK.rc\"; else echo \"ok_service_rc=-1\"; fi\n"
        "  echo \"=== SECTION: installed_after ===\"\n"
        "  if [ -f \"$P/AR_INSTALLED_AFTER.txt\" ]; then cat \"$P/AR_INSTALLED_AFTER.txt\"; echo; fi\n"
        "  echo \"=== SECTION: journal_ok ===\"\n"
        "  if [ -f \"$P/AR_OK_JOURNAL.txt\" ]; then cat \"$P/AR_OK_JOURNAL.txt\"; echo; fi\n"
        "  echo \"=== SECTION: status_ok ===\"\n"
        "  if [ -f \"$P/AR_OK_STATUS.json\" ]; then cat \"$P/AR_OK_STATUS.json\"; echo; fi\n"
        "  echo \"=== SECTION: history_ok_count ===\"\n"
        "  if [ -f \"$P/AR_OK_HIST.count\" ]; then cat \"$P/AR_OK_HIST.count\"; fi\n"
        "  echo \"=== SECTION: history_ok_tail ===\"\n"
        "  if [ -f \"$P/AR_OK_HIST.txt\" ]; then cat \"$P/AR_OK_HIST.txt\"; echo; fi\n"
        "  echo \"=== SECTION: boot_baseline ===\"\n"
        "  if [ -f \"$P/AR_OK_BASELINE.txt\" ]; then cat \"$P/AR_OK_BASELINE.txt\"; echo; fi\n"
        "  echo \"=== SECTION: clean_ok ===\"\n"
        "  if [ -f \"$P/AR_OK_CLEAN.rc\" ]; then cat \"$P/AR_OK_CLEAN.rc\"; else echo \"clean_rc=-1\"; fi\n"
        "  echo \"=== SECTION: effective_repo ===\"\n"
        "  if [ -f \"$P/AR_EFFECTIVE.txt\" ]; then cat \"$P/AR_EFFECTIVE.txt\"; echo; fi\n"
        "  echo \"=== SECTION: clean_unreach ===\"\n"
        "  if [ -f \"$P/AR_CLEAN.rc\" ]; then cat \"$P/AR_CLEAN.rc\"; else echo \"clean_rc=-1\"; fi\n"
        "  echo \"=== SECTION: probe_unreach ===\"\n"
        "  if [ -f \"$P/AR_PROBE.rc\" ]; then cat \"$P/AR_PROBE.rc\"; else echo \"probe_rc=-1\"; fi\n"
        "  echo \"=== SECTION: unreach_service ===\"\n"
        "  if [ -f \"$P/AR_UNREACH.rc\" ]; then cat \"$P/AR_UNREACH.rc\"; else echo \"unreach_service_rc=-1\"; fi\n"
        "  echo \"=== SECTION: journal_unreach ===\"\n"
        "  if [ -f \"$P/AR_UNREACH_JOURNAL.txt\" ]; then cat \"$P/AR_UNREACH_JOURNAL.txt\"; echo; fi\n"
        "  echo \"=== SECTION: status_unreach ===\"\n"
        "  if [ -f \"$P/AR_UNREACH_STATUS.json\" ]; then cat \"$P/AR_UNREACH_STATUS.json\"; echo; fi\n"
        "  echo \"=== SECTION: history_unreach_count ===\"\n"
        "  if [ -f \"$P/AR_UNREACH_HIST.count\" ]; then cat \"$P/AR_UNREACH_HIST.count\"; fi\n"
        "  echo \"=== SECTION: history_unreach_tail ===\"\n"
        "  if [ -f \"$P/AR_UNREACH_HIST.txt\" ]; then cat \"$P/AR_UNREACH_HIST.txt\"; echo; fi\n"
        "  echo \"=== SECTION: boot_id_after ===\"\n"
        "  cat /proc/sys/kernel/random/boot_id\n"
        "  echo \"=== SECTION: list_boots_after ===\"\n"
        "  journalctl --list-boots --no-pager 2>&1\n"
        + build_diagnostic_sections(mode=False) +
        "} > \"$P/AVALONOS_REPO.txt\" 2>&1\n"
        "clear || true\n"
        "printf '=== AvalonOS repo auto-update final state ===\\n'\n"
        "if [ -f \"$P/AR_TARGET.txt\" ]; then cat \"$P/AR_TARGET.txt\"; fi\n"
        "if [ -f \"$P/AR_OK.rc\" ]; then cat \"$P/AR_OK.rc\"; fi\n"
        "if [ -f \"$P/AR_UNREACH.rc\" ]; then cat \"$P/AR_UNREACH.rc\"; fi\n"
    )


def wrap_guest_script(body: str, marker: str) -> str:
    """Add durable lifecycle markers to the existing evidence-producing body."""
    evidence_map = {
        "COLLECT": "EVIDENCE",
        "PREP_A": "PREP_A",
        "PREP_B": "PREP_B",
        "AUTOUPDATE": "AUTOUPDATE",
        "TLS": "TLS",
        "MODE_PRE": "MODE_PRE",
        "UA_PRE": "UA_PRE",
        "UA_PLAN": "UA_PLAN",
        "UA_REMED": "UA_REMED",
        "UA_REPLAN": "UA_REPLAN",
        "UA_PREP_APPLY": "UA_PREP_APPLY",
        "UA_APPLY": "UA_APPLY",
        "UPDATE_ALL": "UPDATE_ALL",
        "UPG_UPGRADE": "UPG_UPGRADE",
        "UPG_PRE": "UPG_PRE",
        "UPG_DIAG1": "UPG_DIAG1",
        "UPG_DIAG2": "UPG_DIAG2",
        "UPG_SC": "UPG_SC",
        "UPG_POST": "UPG_POST",
        "SU_PREP": "SU_PREP",
        "SU_SET_OFF": "SU_SET_OFF",
        "SU_RUN_OFF": "SU_RUN_OFF",
        "SU_SET_SEC": "SU_SET_SEC",
        "SU_RUN_SEC": "SU_RUN_SEC",
        "SU_RUN_SECDNF": "SU_RUN_SECDNF",
        "SU_SET_ALL": "SU_SET_ALL",
        "SU_RUN_ALL": "SU_RUN_ALL",
        "SU_RUN_ALLDNF5": "SU_RUN_ALLDNF5",
        "SU_COLLECT": "STOCK_UNITS",
        "AR_PREP": "AR_PREP",
        "AR_SET_ALL": "AR_SET_ALL",
        "AR_RUN_OK": "AR_RUN_OK",
        "AR_RUN_UNREACH": "AR_RUN_UNREACH",
        "AR_COLLECT": "AVALONOS_REPO",
    }
    if not isinstance(marker, str) or not MARKER_NAME_RE.fullmatch(marker) or marker not in evidence_map:
        raise ValueError("invalid script marker")
    lines = body.strip().splitlines()
    lines = [line for line in lines if not (line.startswith("export PATH=") or
             line.startswith("export LC_ALL=") or line.startswith("P=/mnt/aosproof;") or
             line.startswith("mount -L AOSPROOF") or line.startswith("echo DONE-") or
             line in ("sync", 'umount "$P"', "/usr/bin/systemctl reboot", "/usr/bin/systemctl poweroff"))]
    body = "\n".join(lines).replace("/tmp/avalonos-vmproof-tls-result", '"$P/TLS.txt"')
    evidence = evidence_map[marker]
    return ("#!/bin/bash\nset -u\nexport PATH=/usr/sbin:/usr/bin LC_ALL=C\n"
            "P=/mnt/aosproof\n"
            "printf 'STARTED\\n' > \"$P/%s.started\" || exit 1\n"
            "finish() { rc=$?; trap - EXIT; touch \"$P/%s.txt\" || rc=1; sync || rc=1; sync -f \"$P\" || rc=1; printf 'rc=%%s\\n' \"$rc\" > \"$P/%s.done\" || rc=1; sync || rc=1; sync -f \"$P\" || rc=1; exit \"$rc\"; }\n"
            "trap finish EXIT\n%s\n") % (marker, evidence, marker, body)


def guest_tls_script(pem: str) -> str:
    body = ("{\n"
            "echo 'TEST-ONLY VM CA and hosts changes'\n"
            "cat > /etc/pki/ca-trust/source/anchors/avalonos-vmproof-test-ca.pem <<'EOFCA'\n"
            + pem + "EOFCA\n"
            "rc=$?\n"
            "if [ \"$rc\" -eq 0 ]; then update-ca-trust || rc=$?; fi\n"
            "if [ \"$rc\" -eq 0 ]; then echo '10.0.2.100 avalonwavesoftware.github.io' >> /etc/hosts || rc=$?; fi\n"
            "echo setup_rc=$rc\n"
            "if [ \"$rc\" -eq 0 ]; then curl --noproxy '*' -fsS https://avalonwavesoftware.github.io/AvalonOS/repo/44/x86_64/repodata/repomd.xml -o /dev/null; rc=$?; fi\n"
            "echo curl_rc=$rc\n"
            "} > \"$P/TLS.txt\" 2>&1\nexit \"$rc\"\n")
    return wrap_guest_script(body, "TLS")


# ---------------------------------------------------------------------------
# Proof evaluation helpers (pure functions, unit-testable offline)
# ---------------------------------------------------------------------------

def is_empty_updateall_plan(plan_rc_text: str, plan_out_text: str) -> bool:
    """Return True only when update-all-plan exited 0 with a valid ok JSON plan having 0 items."""
    if parse_rc(plan_rc_text, "plan_rc") != 0:
        return False
    plan = parse_json_object(plan_out_text)
    if not (plan is not None and plan.get("type") == "result"
            and plan.get("ok") is True and plan.get("code") == "ok"):
        return False
    detail = plan.get("detail")
    if not (isinstance(detail, dict) and isinstance(detail.get("rpm"), list)
            and isinstance(detail.get("flatpak"), list)):
        return False
    return not (detail["rpm"] or detail["flatpak"])


def evaluate_updateall_evidence(ev: str, got: bool, prompt_shot: bool,
                                final_shot: bool, *,
                                cleanup_ok: bool = True) -> dict[str, bool]:
    """Evaluate bounded, structured Update all evidence without trusting guest JSON."""
    sec = parse_sections(ev)
    scan = parse_rc(sec.get("dnf_config_scan", ""), "scan_rc")
    stock_scan = parse_rc(sec.get("stock_dnf_config_scan", ""), "scan_rc")
    post_remed_scan = parse_rc(sec.get("scan_after_remediation", ""), "scan_rc")
    fixture = sec.get("fixture", "").strip()
    fixture_ok = (fixture == "none" and stock_scan == 1 or
                  fixture == UPDATEALL_FIXTURE_HEADER and stock_scan == 0)
    plan = parse_json_object(sec.get("plan_json", ""))
    detail = plan.get("detail") if plan else None
    plan_ok = (plan is not None and plan.get("type") == "result" and
               plan.get("ok") is True and plan.get("code") == "ok" and
               isinstance(detail, dict) and isinstance(detail.get("rpm"), list) and
               isinstance(detail.get("flatpak"), list) and
               bool(detail["rpm"] or detail["flatpak"]))
    output = sec.get("update_json", "")
    lines = output.splitlines()
    records = [parse_json_object(line) for line in lines]
    results = [record for record in records if record and record.get("type") == "result"]
    update_detail = results[0].get("detail") if len(results) == 1 else None
    update_scan_warn = isinstance(update_detail, dict) and update_detail.get("scan") == "warn"
    result_ok = (bool(records) and all(record is not None for record in records) and
                 len(results) == 1 and results[0].get("ok") is True and
                 results[0].get("code") == "ok" and update_scan_warn)
    history_before = parse_rc(sec.get("history_before", ""), "history_count_before")
    history_after = parse_rc(sec.get("history_after", ""), "history_count_after")
    history = parse_history_lines(sec.get("history_tail", ""))
    history_ok = False
    if (history_before is not None and history_before >= 0 and
            history_after is not None and history_after == history_before + 1 and
            history is not None and len(history) >= 1 and plan_ok and result_ok):
        latest = history[-1]
        latest_outcome = latest.get("outcome")
        history_ok = (
            latest.get("verb") == "update-all"
            and latest.get("result") == "ok"
            and latest.get("plan") == detail
            and isinstance(latest_outcome, dict)
            and latest_outcome == update_detail
            and latest_outcome.get("scan") == "warn"
        )
    plan_prompt_state = parse_kv_value(sec.get("pkexec_prompt", ""), "plan_prompt_state")
    replan_prompt_state = parse_kv_value(sec.get("pkexec_prompt", ""), "replan_prompt_state")
    apply_prompt_state = parse_kv_value(sec.get("pkexec_prompt", ""), "apply_prompt_state")
    transcripts = parse_prompt_transcripts(sec.get("prompt_transcript", ""))
    plan_transcript_ok = (
        plan_prompt_state == "prompt_seen"
        and validate_prompt_transcript(transcripts.get("UA_PLAN", ""), UPDATEALL_POLKIT_ACTION)
    )
    replan_transcript_ok = (
        replan_prompt_state == "not_run"
        or (
            replan_prompt_state == "prompt_seen"
            and validate_prompt_transcript(transcripts.get("UA_REPLAN", ""), UPDATEALL_POLKIT_ACTION)
        )
    )
    apply_transcript_ok = (
        apply_prompt_state == "prompt_seen"
        and validate_prompt_transcript(transcripts.get("UA_APPLY", ""), UPDATEALL_POLKIT_ACTION)
    )
    prompt_transcript_ok = plan_transcript_ok and replan_transcript_ok and apply_transcript_ok
    before = parse_uuid(sec.get("boot_id_before", ""))
    after = parse_uuid(sec.get("boot_id_after", ""))
    boots_before = parse_list_boots(sec.get("list_boots_before", ""))
    boots_after = parse_list_boots(sec.get("list_boots_after", ""))
    return {
        "guest collected evidence": got,
        "initial stock scan pass or warn": stock_scan in (0, 1),
        "post-remediation scan pass or warn": post_remed_scan in (0, 1),
        "stock scan and fixture recorded": fixture_ok,
        "scan warning rc 1": scan == 1 and update_scan_warn,
        "plan rc 0 and nonempty plan": parse_rc(sec.get("plan_rc", ""), "plan_rc") == 0 and plan_ok,
        "update-all rc 0 and JSON ok": parse_rc(sec.get("update_rc", ""), "update_rc") == 0 and result_ok,
        "history update-all result ok": history_ok,
        "boot_id unchanged": before is not None and before == after,
        "no new boot in list-boots": (before is not None and boots_before is not None and
            boots_before == boots_after and boots_after[-1][1] == before.replace("-", "")),
        "needs-restarting rc recorded": parse_rc(sec.get("needs_restarting", ""), "nr_rc") in (0, 1),
        "baseline verify rc 0": parse_rc(sec.get("boot_baseline", ""), "baseline_rc") == 0,
        "pkexec prompt transcript verified": prompt_transcript_ok,
        "pkexec prompt screendump": prompt_shot and apply_transcript_ok,
        "final screendump": final_shot,
        "throwaway disk/VARS cleaned up": cleanup_ok,
    }


def evaluate_boot_evidence(ev: str, got: bool, shot_ok: bool,
                           expect_kernel_vr: str | None = None) -> dict[str, bool]:
    sec = parse_sections(ev)
    hv = parse_json_object(sec.get("hardening_verified", ""))
    hv_ok = hv is not None and isinstance(hv.get("boot_id"), str) and parse_uuid(hv["boot_id"]) is not None
    scan_rc = parse_rc(sec.get("dnf_config_scan", ""), "scan_rc")
    baseline_rc = parse_rc(sec.get("boot_baseline", ""), "baseline_rc")
    hf_text = sec.get("hardening_failed", "")
    hf_rc = parse_rc(hf_text, "hf_rc")
    checks: dict[str, bool] = {
        "guest collected evidence": got,
        "greetd active": sec.get("greetd", "").strip() == "active",
        "hardening.verified present": hv_ok,
        "no hardening.failed": (hf_rc is not None and hf_rc != 0 and is_missing_hardening_failed(hf_text)),
        "scan pass or warn": scan_rc in (0, 1),
        "baseline verify rc 0": baseline_rc == 0,
        "greeter screendump": shot_ok,
    }
    if expect_kernel_vr is not None:
        uname = parse_uname(sec.get("uname", ""))
        checks["booted kernel %s" % expect_kernel_vr] = (
            uname is not None and uname.startswith(expect_kernel_vr)
        )
    return checks


def evaluate_prep_a(ev: str, exit_rc: int | None, *, require_rebaseline: bool = False) -> dict[str, bool]:
    sec = parse_sections(ev)
    install_rc = parse_rc(sec.get("install_619", ""), "install_rc")
    grubby_rc = parse_rc(sec.get("grubby_set_default", ""), "grubby_rc")
    default_k = parse_readlink(sec.get("grubby_default_kernel", ""))
    rpms_after = parse_rpm_lines(sec.get("kernel_core_after", ""))
    checks: dict[str, bool] = {
        "prep_a evidence present": bool(sec),
        "TEST-ONLY VM HTTPS probe rc 0": parse_rc(sec.get("vm_tls", ""), "curl_rc") == 0,
        "kernel 6.19 installed": install_rc == 0 and has_kernel_vr(rpms_after, OLD_KERNEL_VR),
        "grubby set-default rc 0": grubby_rc == 0 and default_k == OLD_KERNEL_VMLINUZ,
        "manual reboot clean exit": exit_rc == 0,
    }
    if require_rebaseline:
        rebaseline_sec = sec.get("hardening_rebaseline", "")
        rebaseline_rc = parse_rc(rebaseline_sec, "rebaseline_rc")
        checks["rebaseline rc 0"] = (
            rebaseline_rc == 0 and validate_rebaseline_section(rebaseline_sec, OLD_KERNEL_VMLINUZ)
        )
    return checks


def evaluate_prep_b(ev: str, exit_rc: int | None) -> dict[str, bool]:
    sec = parse_sections(ev)
    uname = parse_uname(sec.get("uname", ""))
    remove_rc = parse_rc(sec.get("remove_738", ""), "remove_rc")
    rpms_after = parse_rpm_lines(sec.get("kernel_core_after", ""))
    baseline_rc = parse_rc(sec.get("boot_baseline", ""), "baseline_rc")
    return {
        "prep_b evidence present": bool(sec),
        "running kernel is 6.19": uname is not None and uname.startswith(OLD_KERNEL_VR),
        "removed 7.3.9 kernel": remove_rc == 0 and not has_kernel_vr(rpms_after, NEW_KERNEL_VR),
        "6.19 kernel still installed": has_kernel_vr(rpms_after, OLD_KERNEL_VR),
        "baseline verify rc 0": baseline_rc == 0,
        "poweroff clean exit": exit_rc == 0,
    }


def evaluate_mode_evidence(mode: str, ev: str, got: bool, pkexec_shot_ok: bool,
                           reboot_exit_rc: int | None) -> dict[str, bool]:
    sec = parse_sections(ev)
    pkexec_rc = parse_rc(sec.get("pkexec_rc", ""), "pkexec_rc")
    pkexec_json = parse_json_object(sec.get("pkexec_out", ""))
    pkexec_json_ok = (
        pkexec_json is not None
        and pkexec_json.get("type") == "result"
        and pkexec_json.get("ok") is True
        and pkexec_json.get("code") == "ok"
        and isinstance(pkexec_json.get("detail"), dict)
        and pkexec_json["detail"].get("mode") == mode
    )

    boot_before = parse_uuid(sec.get("boot_id_before", ""))
    boot_after = parse_uuid(sec.get("boot_id_after", ""))
    uname_before = parse_uname(sec.get("uname_before", ""))
    uname_after = parse_uname(sec.get("uname_after", ""))
    rpms_before = parse_rpm_lines(sec.get("kernel_core_before", ""))
    rpms_after = parse_rpm_lines(sec.get("kernel_core_after", ""))
    symlink_target = parse_readlink(sec.get("autoupdate_symlink", ""))
    timer_state = sec.get("timer_enabled", "").strip()
    service_rc = parse_rc(sec.get("service_start", ""), "service_rc")
    nr_rc = parse_rc(sec.get("needs_restarting", ""), "nr_rc")
    baseline_rc = parse_rc(sec.get("boot_baseline", ""), "baseline_rc")
    hf_text = sec.get("hardening_failed", "")
    hf_rc = parse_rc(hf_text, "hf_rc")

    boots_before = parse_list_boots(sec.get("list_boots_before", ""))
    boots_after = parse_list_boots(sec.get("list_boots_after", ""))
    boot_hex = boot_before.replace("-", "") if boot_before else None
    no_new_boot = (
        boots_before is not None
        and boots_after is not None
        and len(boots_before) == len(boots_after)
        and boots_before == boots_after
        and boot_hex is not None
        and boots_after[-1][1] == boot_hex
    )

    status_obj = parse_json_object(sec.get("status_json", ""))
    status_ok = (
        status_obj is not None
        and status_obj.get("verb") == "autoupdate"
        and status_obj.get("mode") == mode
        and status_obj.get("result") == "ok"
        and status_obj.get("reboot_pending") is True
        and isinstance(status_obj.get("time"), int)
        and not isinstance(status_obj.get("time"), bool)
        and status_obj["time"] > 0
    )

    expected_journal_line = "AVALONOS_AUTOUPDATE result=ok mode=%s reboot_pending=true" % mode
    journal_ok = expected_journal_line in sec.get("journal_autoupdate", "")

    history = parse_history_lines(sec.get("history_tail", ""))
    history_ok = False
    if history:
        has_set = any(
            e.get("verb") == "autoupdate-set"
            and e.get("to") == mode
            and e.get("result") == "ok"
            for e in history
        )
        has_run = any(
            e.get("verb") == "autoupdate"
            and e.get("mode") == mode
            and e.get("result") == "ok"
            and e.get("reboot_pending") is True
            for e in history
        )
        history_ok = has_set and has_run

    rollback_clean = True
    if pkexec_rc is None:
        rollback_clean = False
    elif pkexec_rc != 0:
        names = ("link", "avalon_timer", "dnf5_timer", "dnf_timer")
        rollback_clean = all(sec.get(n + "_before") is not None and
                             sec.get(n + "_before") == sec.get(n + "_after") for n in names)
        before = sec.get("history_before", "").splitlines()
        after = sec.get("history_after", "").splitlines()
        before_rc = before.pop() if before else ""
        after_rc = after.pop() if after else ""
        # A missing history file before the call is an empty history.
        if before_rc == "snapshot_rc=1" and len(before) == 1 and "No such file" in before[0]:
            before = []
        elif before_rc != "snapshot_rc=0":
            rollback_clean = False
        entries = parse_history_lines("\n".join(after)) if after_rc == "snapshot_rc=0" else None
        rollback_clean = (rollback_clean and entries is not None and len(entries) >= 1
                          and after[:-1] == before[-99:]
                          and entries[-1].get("verb") == "autoupdate-set"
                          and entries[-1].get("to") == mode
                          and entries[-1].get("result") == "failed")

    return {
        "rollback_clean": rollback_clean,
        "guest collected evidence": got,
        "pkexec prompt screendump": pkexec_shot_ok,
        "pkexec sc-autoupdate rc 0": pkexec_rc == 0,
        "pkexec json ok for mode": pkexec_json_ok,
        "started on 6.19 without 7.3.9": (
            uname_before is not None
            and uname_before.startswith(OLD_KERNEL_VR)
            and not has_kernel_vr(rpms_before, NEW_KERNEL_VR)
        ),
        "symlink matches mode": symlink_target == AUTOUPDATE_TARGETS[mode],
        "timer enabled": timer_state == "enabled",
        "service rc 0": service_rc == 0,
        "kernel-core-7.3.9-200 installed": has_kernel_vr(rpms_after, NEW_KERNEL_VR),
        "running kernel unchanged (6.19)": (
            uname_after is not None and uname_after == uname_before
        ),
        "boot_id unchanged": boot_before is not None and boot_before == boot_after,
        "no new boot in list-boots": no_new_boot,
        "needs-restarting reports reboot needed (rc 1)": nr_rc == 1,
        "status reboot_pending true": status_ok,
        "journal structured line ok": journal_ok,
        "history records autoupdate-set and autoupdate": history_ok,
        "baseline verify rc 0": baseline_rc == 0,
        "no hardening.failed": (hf_rc is not None and hf_rc != 0 and is_missing_hardening_failed(hf_text)),
        "manual reboot clean exit": reboot_exit_rc == 0,
    }


def _has_avalonos_version_set(rpms: list[str], version_prefix: str) -> bool:
    """Verify avalonos, avalonos-rs, and avalonos-integrity all match <pkg>-<version_prefix>-."""
    for pkg in ("avalonos", "avalonos-rs", "avalonos-integrity"):
        prefix = "%s-%s-" % (pkg, version_prefix)
        if not any(item.startswith(prefix) for item in rpms):
            return False
    return True


def _parse_rpm_nevra(line: str) -> tuple[str, str, str, str] | None:
    """Strictly parse a single `rpm -q` NEVRA/NVRA line into (name, version, release, arch)."""
    if not isinstance(line, str) or not line or len(line) > 256 or "\x00" in line or "\n" in line or "\r" in line:
        return None
    parts = line.rsplit("-", 2)
    if len(parts) != 3:
        return None
    name, ver, rel_arch = parts
    if not RPM_NAME_RE.fullmatch(name) or not RPM_VERSION_RE.fullmatch(ver):
        return None
    rel_parts = rel_arch.rsplit(".", 1)
    if len(rel_parts) != 2:
        return None
    rel, arch = rel_parts
    if not RPM_RELEASE_RE.fullmatch(rel) or not RPM_ARCH_RE.fullmatch(arch):
        return None
    return name, ver, rel, arch


def _parse_bounded_rpm_section(
    section_text: str,
    prefix: str,
    allowed_pkgs: tuple[str, ...] | list[str] | set[str] | frozenset[str],
) -> list[str] | None:
    """Strictly validate a bounded `rpm -q` section with PIPESTATUS and truncation markers.

    Requires `<prefix>_rc=0`, `<prefix>_reader_rc=0`, and `<prefix>_truncated=0`
    each present exactly once after all RPM lines, and every non-empty output line
    to be a valid NEVRA for one of `allowed_pkgs`. Returns None on any ambiguity.
    """
    if (
        not isinstance(section_text, str)
        or not section_text
        or "\x00" in section_text
        or len(section_text.encode("utf-8", errors="replace")) > RPM_QUERY_OUTPUT_CAP + 256
    ):
        return None
    if not isinstance(prefix, str) or not RPM_QUERY_PREFIX_RE.fullmatch(prefix):
        raise ValueError("invalid bounded RPM query prefix")
    allowed = frozenset(allowed_pkgs)
    if not allowed or any(not isinstance(p, str) or not RPM_NAME_RE.fullmatch(p) for p in allowed):
        raise ValueError("invalid allowed_pkgs for bounded RPM query")

    rc_key = prefix + "_rc"
    reader_rc_key = prefix + "_reader_rc"
    trunc_key = prefix + "_truncated"
    meta_keys = {rc_key, reader_rc_key, trunc_key}
    meta: dict[str, int] = {}
    records: list[str] = []
    seen_meta = False

    for raw_line in section_text.split("\n"):
        line = raw_line[:-1] if raw_line.endswith("\r") else raw_line
        if not line:
            continue
        if "=" in line:
            key, val = line.split("=", 1)
            if key not in meta_keys or key in meta:
                return None
            if key == trunc_key:
                if val not in ("0", "1"):
                    return None
                meta[key] = int(val)
            else:
                if not _RPM_META_INT_RE.fullmatch(val):
                    return None
                meta[key] = int(val)
            seen_meta = True
            continue
        if seen_meta:
            return None
        parsed = _parse_rpm_nevra(line)
        if parsed is None or parsed[0] not in allowed:
            return None
        records.append(line)

    if len(meta) != len(meta_keys):
        return None
    if meta[rc_key] != 0 or meta[reader_rc_key] != 0 or meta[trunc_key] != 0:
        return None
    return records


def _has_rpm_pkg_version(
    rpms: list[str],
    pkg: str,
    version: str,
    *,
    exclusive: bool = False,
    allowed_pkgs: tuple[str, ...] | list[str] | set[str] | frozenset[str] | None = None,
) -> bool:
    """Verify every entry in rpms is a valid NEVRA (within allowed_pkgs / pkg) and pkg appears exactly once at exact version."""
    allowed = frozenset(allowed_pkgs) if allowed_pkgs is not None else None
    matches = 0
    for item in rpms:
        parsed = _parse_rpm_nevra(item)
        if parsed is None:
            return False
        name, ver, _rel, _arch = parsed
        if exclusive and name != pkg:
            return False
        if allowed is not None and name not in allowed:
            return False
        if name == pkg:
            if ver != version:
                return False
            matches += 1
    return matches == 1


def evaluate_upgraded_040_upgrade(
    ev: str,
    reboot_exit_rc: int | None,
    *,
    held_pkg: str | None = None,
    held_old_version: str = DEFAULT_U040_HELD_OLD_VERSION,
) -> dict[str, bool]:
    """Evaluate the CLI upgrade phase of the 0.4.0 -> 0.4.5-b VM proof."""
    pkg = validate_u040_held_pkg(held_pkg)
    old_ver = validate_u040_held_old_version(held_old_version)
    sec = parse_sections(ev)
    rpms_before = parse_rpm_lines(sec.get("avalonos_before", ""))
    rpms_after = parse_rpm_lines(sec.get("avalonos_after", ""))
    held_before_rpms = _parse_bounded_rpm_section(sec.get("held_pkg_before", ""), "held_before", (pkg,))
    held_after_rpms = _parse_bounded_rpm_section(sec.get("held_pkg_after", ""), "held_after", (pkg,))
    repo_before = sec.get("avalonos_repo_before", "")
    repo_after = sec.get("avalonos_repo_after", "")
    upgrade_rc = parse_rc(sec.get("cli_upgrade", ""), "upgrade_rc")
    baseline_rc = parse_rc(sec.get("boot_baseline", ""), "baseline_rc")
    return {
        "upgrade evidence present": bool(sec),
        "TEST-ONLY VM HTTPS probe rc 0": parse_rc(sec.get("vm_tls", ""), "curl_rc") == 0,
        "started on 0.4.0 avalonos packages": _has_avalonos_version_set(rpms_before, "0.4.0"),
        "held-back %s installed at %s" % (pkg, old_ver): (
            held_before_rpms is not None
            and _has_rpm_pkg_version(held_before_rpms, pkg, old_ver, exclusive=True)
        ),
        "avalonos repo gpgcheck and repo_gpgcheck 1": (
            evaluate_avalonos_repo_config(repo_before, require_enabled=False, require_test_key=True)
            and evaluate_avalonos_repo_config(repo_after, require_enabled=True, require_test_key=True)
        ),
        "CLI upgrade avalonos* rc 0": upgrade_rc == 0,
        "upgraded to 0.4.5 avalonos packages": _has_avalonos_version_set(rpms_after, "0.4.5"),
        "held-back %s still %s" % (pkg, old_ver): (
            held_after_rpms is not None
            and _has_rpm_pkg_version(held_after_rpms, pkg, old_ver, exclusive=True)
        ),
        "baseline verify rc 0": baseline_rc == 0,
        "manual reboot clean exit": reboot_exit_rc == 0,
    }


def _u040_rc_not_timed_out(value: int | None) -> bool:
    """Fail closed on a missing rc, a bool, or GNU timeout's 124."""
    return type(value) is int and value != 124


def evaluate_upgraded_040_evidence(
    ev: str,
    got: bool,
    shots: dict[str, bool],
    *,
    cleanup_ok: bool = True,
    held_pkg: str | None = None,
) -> dict[str, bool]:
    """Evaluate post-upgrade Software Center UI count parity, Update all, history, and libdnf5 perms."""
    pkg = validate_u040_held_pkg(held_pkg)
    sec = parse_sections(ev)
    pre_counts = sec.get("pre_counts", "")
    root_rc = parse_rc(pre_counts, "root_rc")
    root_count = parse_rc(pre_counts, "root_count")
    repolist_rc = parse_rc(pre_counts, "repolist_rc")

    sc_driver_rc = parse_rc(sec.get("sc_driver_rc", ""), "sc_driver_rc")
    sc_res = parse_json_object(sec.get("sc_result_json", ""))
    ui_count_before = sc_res.get("ui_count_before") if sc_res else None
    ui_count_after = sc_res.get("ui_count_after") if sc_res else None
    rpm_updated = sc_res.get("rpm_updated") if sc_res else None
    rpm_failed = sc_res.get("rpm_failed") if sc_res else None

    ui_count_matches_root = (
        isinstance(ui_count_before, int)
        and not isinstance(ui_count_before, bool)
        and root_count is not None
        and root_count > 0
        and ui_count_before == root_count
    )

    transcripts = parse_labeled_transcripts(
        sec.get("prompt_transcript", ""),
        ("UPG_LIST", "UPG_PLAN", "UPG_APPLY", "UPG_LIST_POST"),
    )
    list_post_state = sc_res.get("list_post_prompt_state") if sc_res is not None else None
    if list_post_state == "prompt_seen":
        list_post_ok = validate_prompt_transcript(
            transcripts.get("UPG_LIST_POST", ""), UPDATELIST_POLKIT_ACTION,
        )
    elif list_post_state == "not_needed_cached":
        list_post_ok = "UPG_LIST_POST" not in transcripts
    else:
        list_post_ok = False
    prompts_ok = (
        sc_res is not None
        and sc_res.get("list_prompt_state") == "prompt_seen"
        and sc_res.get("plan_prompt_state") == "prompt_seen"
        and sc_res.get("apply_prompt_state") == "prompt_seen"
        and list_post_ok
        and validate_prompt_transcript(transcripts.get("UPG_LIST", ""), UPDATELIST_POLKIT_ACTION)
        and validate_prompt_transcript(transcripts.get("UPG_PLAN", ""), UPDATEALL_POLKIT_ACTION)
        and validate_prompt_transcript(transcripts.get("UPG_APPLY", ""), UPDATEALL_POLKIT_ACTION)
    )

    ui_update_all_ok = (
        sc_driver_rc == 0
        and sc_res is not None
        and sc_res.get("status") == "ok"
        and sc_res.get("result_complete") is True
        and isinstance(rpm_updated, int)
        and not isinstance(rpm_updated, bool)
        and rpm_updated >= 1
        and rpm_failed == 0
        and ui_count_after == 0
        and sc_res.get("app_exit_rc") == 0
    )

    post_cu = sec.get("post_check_update", "")
    post_root_rc = parse_rc(post_cu, "post_root_rc")
    post_repolist_rc = parse_rc(post_cu, "post_repolist_rc")

    history_before = parse_rc(sec.get("history_before", ""), "history_count_before")
    history_after = parse_rc(sec.get("history_after", ""), "history_count_after")
    history = parse_history_lines(sec.get("history_tail", ""))
    history_ok = False
    if (history_before is not None and history_before >= 0
            and history_after is not None and history_after == history_before + 1
            and history is not None and len(history) >= 1):
        latest = history[-1]
        outcome = latest.get("outcome")
        rpm_out = outcome.get("rpm") if isinstance(outcome, dict) else None
        history_ok = (
            latest.get("verb") == "update-all"
            and latest.get("result") == "ok"
            and isinstance(rpm_out, dict)
            and rpm_out.get("failed") == 0
        )

    boot_before = parse_uuid(sec.get("boot_id_before", ""))
    boot_after = parse_uuid(sec.get("boot_id_after", ""))
    boots_before = parse_list_boots(sec.get("list_boots_before", ""))
    boots_after = parse_list_boots(sec.get("list_boots_after", ""))
    no_new_boot = (
        boot_before is not None
        and boots_before is not None
        and boots_before == boots_after
        and boots_after[-1][1] == boot_before.replace("-", "")
    )

    post_rpms = list(CORE_AVALONOS_PKGS)
    if pkg not in post_rpms:
        post_rpms.append(pkg)
    rpms_now = _parse_bounded_rpm_section(sec.get("avalonos_rpm", ""), "avalonos_rpm", post_rpms)
    core_active = (
        rpms_now is not None
        and all(
            _has_rpm_pkg_version(rpms_now, core, "0.4.5", exclusive=False, allowed_pkgs=post_rpms)
            for core in CORE_AVALONOS_PKGS
        )
    )
    held_upgraded = (
        rpms_now is not None
        and _has_rpm_pkg_version(rpms_now, pkg, "0.4.5", exclusive=False, allowed_pkgs=post_rpms)
    )
    return {
        "guest collected evidence": got,
        "upgraded avalonos 0.4.5 active": core_active,
        "held-back %s upgraded to 0.4.5" % pkg: held_upgraded,
        "avalonos repo gpgcheck and repo_gpgcheck 1": evaluate_avalonos_repo_config(
            sec.get("avalonos_repo", ""), require_enabled=True, require_test_key=True,
        ),
        "dnf5 check-update rc present and not timed out": (
            _u040_rc_not_timed_out(root_rc)
            and _u040_rc_not_timed_out(repolist_rc)
        ),
        "root dnf5 check-update rc 0 or 100 with updates": (
            root_rc in (0, 100) and root_count is not None and root_count > 0
        ),
        "Software Center Updates count equals root count": ui_count_matches_root,
        "Software Center polkit prompts verified": prompts_ok,
        "Software Center UI Update all succeeded": ui_update_all_ok,
        "history update-all result ok": history_ok,
        "post-run dnf5 check-update rc present and not timed out": (
            _u040_rc_not_timed_out(post_root_rc)
            and _u040_rc_not_timed_out(post_repolist_rc)
        ),
        "post-run root check-update 0 pending": post_root_rc == 0,
        "libdnf5 dir 0755 and all direct files 0644 owned root": evaluate_libdnf5_perms(
            sec.get("libdnf5_perms", ""),
        ),
        "CIS umask 027 intact": parse_rc(sec.get("cis_umask", ""), "umask_ok") == 1,
        "SELinux Enforcing": sec.get("getenforce", "").strip() == "Enforcing",
        "boot_id unchanged": boot_before is not None and boot_before == boot_after,
        "no new boot in list-boots": no_new_boot,
        "baseline verify rc 0": parse_rc(sec.get("boot_baseline", ""), "baseline_rc") == 0,
        "screenshot list prompt": bool(shots.get("polkit_list")),
        "screenshot updates before": bool(shots.get("updates_before")),
        "screenshot plan prompt": bool(shots.get("polkit_plan")),
        "screenshot updates during": bool(shots.get("polkit_apply")),
        "screenshot updates after": bool(shots.get("updates_after")),
        "screenshot review": bool(shots.get("review")),
        "screenshot confirm": bool(shots.get("confirm")),
        "screenshot result": bool(shots.get("result")),
        "proof secrets cleaned up": cleanup_ok,
    }


def _has_stock_dropin_execstart(cat_text: str) -> bool:
    """Verify systemctl cat output contains the AvalonOS drop-in ExecStart for --stock-unit."""
    if not isinstance(cat_text, str) or not cat_text:
        return False
    expected = "ExecStart=%s --stock-unit" % AUTOUPDATE_RUNNER_BIN
    return any(ln.strip() == expected for ln in cat_text.splitlines())


def _valid_autoupdate_set_result(rc_sec: str, json_sec: str, mode: str) -> bool:
    if parse_rc(rc_sec, "set_rc") != 0:
        return False
    obj = parse_json_object(json_sec)
    return (
        obj is not None
        and obj.get("type") == "result"
        and obj.get("ok") is True
        and obj.get("code") == "ok"
        and isinstance(obj.get("detail"), dict)
        and obj["detail"].get("mode") == mode
    )


def valid_history_snapshot(snapshot: str, stderr: str = "") -> bool:
    """Accept Fedora 44 dnf5 history list output, or empty stdout with empty stderr.

    Empty stdout means the guest has no transactions yet. Pipe-style dnf4 tables
    and any non-empty stderr are rejected.
    """
    if not isinstance(snapshot, str) or not isinstance(stderr, str):
        return False
    if len(snapshot) > DNF5_HISTORY_MAX or len(stderr) > DNF5_HISTORY_STDERR_MAX:
        return False
    if stderr.strip():
        return False
    lines = [line.strip() for line in snapshot.splitlines() if line.strip()]
    if not lines:
        return True
    if _DNF5_HISTORY_HEADER_RE.fullmatch(lines[0]) is None:
        return False
    return all(_DNF5_HISTORY_ROW_RE.fullmatch(line) is not None for line in lines[1:])


def evaluate_stock_units_evidence(
    ev: str,
    got: bool,
    prompt_shots: dict[str, bool],
    final_shot: bool,
    *,
    cleanup_ok: bool = True,
) -> dict[str, bool]:
    """Evaluate stock dnf5-automatic/dnf-automatic drop-in refusal (off) and runner execution (security/all)."""
    sec = parse_sections(ev)
    dnf5_present = parse_rc(sec.get("cat_dnf5", ""), "cat_dnf5_rc") == 0
    dnf_present = parse_rc(sec.get("cat_dnf", ""), "cat_dnf_rc") == 0
    dropins_ok = (
        dnf5_present
        and dnf_present
        and _has_stock_dropin_execstart(sec.get("cat_dnf5", ""))
        and _has_stock_dropin_execstart(sec.get("cat_dnf", ""))
    )

    prompt_sec = sec.get("pkexec_prompt", "")
    transcripts = parse_labeled_transcripts(
        sec.get("prompt_transcript", ""),
        ("SU_SET_OFF", "SU_SET_SEC", "SU_SET_ALL"),
    )
    set_off_ok = (
        parse_kv_value(prompt_sec, "set_off_prompt_state") == "prompt_seen"
        and validate_prompt_transcript(transcripts.get("SU_SET_OFF", ""), AUTOUPDATE_POLKIT_ACTION)
        and _valid_autoupdate_set_result(sec.get("set_off_rc", ""), sec.get("set_off_json", ""), "off")
    )
    set_sec_ok = (
        parse_kv_value(prompt_sec, "set_sec_prompt_state") == "prompt_seen"
        and validate_prompt_transcript(transcripts.get("SU_SET_SEC", ""), AUTOUPDATE_POLKIT_ACTION)
        and _valid_autoupdate_set_result(sec.get("set_sec_rc", ""), sec.get("set_sec_json", ""), "security")
    )
    set_all_ok = (
        parse_kv_value(prompt_sec, "set_all_prompt_state") == "prompt_seen"
        and validate_prompt_transcript(transcripts.get("SU_SET_ALL", ""), AUTOUPDATE_POLKIT_ACTION)
        and _valid_autoupdate_set_result(sec.get("set_all_rc", ""), sec.get("set_all_json", ""), "all")
    )

    off_rc_sec = sec.get("off_rc", "")
    off_tx_sec = sec.get("off_tx", "")
    tx_before_off = parse_rc(off_tx_sec, "tx_before_off")
    tx_after_off = parse_rc(off_tx_sec, "tx_after_off")
    before_snapshot = sec.get("tx_before_snapshot", "")
    after_snapshot = sec.get("tx_after_snapshot", "")
    before_err = sec.get("tx_before_stderr", "")
    after_err = sec.get("tx_after_stderr", "")
    off_no_tx = (
        parse_rc(sec.get("tx_query_rc", ""), "before_rc") == 0
        and parse_rc(sec.get("tx_query_rc", ""), "after_rc") == 0
        and valid_history_snapshot(before_snapshot, before_err)
        and valid_history_snapshot(after_snapshot, after_err)
        and before_snapshot == after_snapshot
        and tx_before_off is not None
        and tx_after_off is not None
        and tx_before_off == tx_after_off
    )

    def _status_refused_stock(text: str) -> bool:
        obj = parse_json_object(text)
        return (
            obj is not None
            and obj.get("verb") == "autoupdate"
            and obj.get("mode") == "off"
            and obj.get("result") == "refused"
            and obj.get("reason") == "stock-unit"
            and obj.get("reboot_pending") is False
            and isinstance(obj.get("time"), int)
            and not isinstance(obj.get("time"), bool)
            and obj["time"] > 0
        )

    off_hist_before = parse_rc(sec.get("off_hist_count", ""), "hist_before_off")
    off_hist_after = parse_rc(sec.get("off_hist_count", ""), "hist_after_off")
    off_hist = parse_history_lines(sec.get("off_hist_tail", ""))
    expected_refusals = int(dnf5_present) + int(dnf_present)
    off_hist_ok = (
        expected_refusals > 0
        and off_hist_before is not None
        and off_hist_after is not None
        and off_hist_after == off_hist_before + expected_refusals
        and off_hist is not None
        and len(off_hist) >= expected_refusals
        and all(
            e.get("verb") == "autoupdate"
            and e.get("mode") == "off"
            and e.get("result") == "refused"
            and e.get("reason") == "stock-unit"
            for e in off_hist[-expected_refusals:]
        )
    )

    def _off_refused(rc_key: str, journal: str, status: str, present: bool) -> bool:
        if not present:
            return False
        rc = parse_rc(off_rc_sec, rc_key)
        return (
            rc is not None and rc != 0
            and journal_has_stock_refusal(journal)
            and _status_refused_stock(status)
        )

    def _mode_ran(rc_text: str, rc_key: str, journal: str, mode: str, present: bool) -> bool:
        if not present or parse_rc(rc_text, rc_key) != 0:
            return False
        return journal_has_stock_runner_ok(journal, mode)

    def _mode_recorded(
        rc_text: str, rc_key: str, status: str, count: str, tail: str,
        suffix: str, mode: str, present: bool,
    ) -> bool:
        if not present or parse_rc(rc_text, rc_key) != 0:
            return False
        return _mode_status_ok(status, mode) and _mode_hist_ok(count, tail, suffix, mode)

    def _mode_status_ok(text: str, mode: str) -> bool:
        obj = parse_json_object(text)
        return (
            obj is not None
            and obj.get("verb") == "autoupdate"
            and obj.get("mode") == mode
            and obj.get("result") == "ok"
            and isinstance(obj.get("reboot_pending"), bool)
            and isinstance(obj.get("time"), int)
            and not isinstance(obj.get("time"), bool)
            and obj["time"] > 0
        )

    def _mode_hist_ok(count_sec: str, tail_sec: str, key_suffix: str, mode: str) -> bool:
        hb = parse_rc(count_sec, "hist_before_" + key_suffix)
        ha = parse_rc(count_sec, "hist_after_" + key_suffix)
        entries = parse_history_lines(tail_sec)
        return (
            hb is not None
            and ha is not None
            and ha == hb + 1
            and entries is not None
            and len(entries) >= 1
            and entries[-1].get("verb") == "autoupdate"
            and entries[-1].get("mode") == mode
            and entries[-1].get("result") == "ok"
            and isinstance(entries[-1].get("reboot_pending"), bool)
        )

    boot_before = parse_uuid(sec.get("boot_id_before", ""))
    boot_after = parse_uuid(sec.get("boot_id_after", ""))
    boots_before = parse_list_boots(sec.get("list_boots_before", ""))
    boots_after = parse_list_boots(sec.get("list_boots_after", ""))
    no_new_boot = (
        boot_before is not None
        and boots_before is not None
        and boots_before == boots_after
        and boots_after[-1][1] == boot_before.replace("-", "")
    )

    return {
        "guest collected evidence": got,
        "stock unit AvalonOS drop-ins active": dropins_ok,
        "polkit set mode off ok": set_off_ok and bool(prompt_shots.get("off")),
        "mode off dnf5-automatic refused in journal": _off_refused(
            "off_dnf5_rc", sec.get("off_dnf5_journal", ""), sec.get("off_dnf5_status", ""), dnf5_present,
        ),
        "mode off dnf-automatic refused in journal": _off_refused(
            "off_dnf_rc", sec.get("off_dnf_journal", ""), sec.get("off_dnf_status", ""), dnf_present,
        ),
        "mode off no dnf transaction": off_no_tx,
        "mode off history records stock-unit refusal": off_hist_ok,
        "polkit set mode security ok": set_sec_ok and bool(prompt_shots.get("security")),
        "mode security stock unit ran through AvalonOS runner": _mode_ran(
            sec.get("sec_rc", ""), "sec_unit_rc", sec.get("sec_journal", ""), "security", dnf5_present,
        ),
        "mode security status and history recorded": _mode_recorded(
            sec.get("sec_rc", ""), "sec_unit_rc", sec.get("sec_status", ""),
            sec.get("sec_hist_count", ""), sec.get("sec_hist_tail", ""), "sec", "security", dnf5_present,
        ),
        "mode security dnf-automatic ran through AvalonOS runner": _mode_ran(
            sec.get("secdnf_rc", ""), "secdnf_unit_rc", sec.get("secdnf_journal", ""), "security", dnf_present,
        ),
        "mode security dnf-automatic status and history recorded": _mode_recorded(
            sec.get("secdnf_rc", ""), "secdnf_unit_rc", sec.get("secdnf_status", ""),
            sec.get("secdnf_hist_count", ""), sec.get("secdnf_hist_tail", ""), "secdnf", "security", dnf_present,
        ),
        "polkit set mode all ok": set_all_ok and bool(prompt_shots.get("all")),
        "mode all stock unit ran through AvalonOS runner": _mode_ran(
            sec.get("all_rc", ""), "all_unit_rc", sec.get("all_journal", ""), "all", dnf_present,
        ),
        "mode all status and history recorded": _mode_recorded(
            sec.get("all_rc", ""), "all_unit_rc", sec.get("all_status", ""),
            sec.get("all_hist_count", ""), sec.get("all_hist_tail", ""), "all", "all", dnf_present,
        ),
        "mode all dnf5-automatic ran through AvalonOS runner": _mode_ran(
            sec.get("alldnf5_rc", ""), "alldnf5_unit_rc", sec.get("alldnf5_journal", ""), "all", dnf5_present,
        ),
        "mode all dnf5-automatic status and history recorded": _mode_recorded(
            sec.get("alldnf5_rc", ""), "alldnf5_unit_rc", sec.get("alldnf5_status", ""),
            sec.get("alldnf5_hist_count", ""), sec.get("alldnf5_hist_tail", ""), "alldnf5", "all", dnf5_present,
        ),
        "boot_id unchanged": boot_before is not None and boot_before == boot_after,
        "no new boot in list-boots": no_new_boot,
        "baseline verify rc 0": parse_rc(sec.get("boot_baseline", ""), "baseline_rc") == 0,
        "final screendump": final_shot,
        "proof secrets cleaned up": cleanup_ok,
    }


def evaluate_avalonos_repo_evidence(
    ev: str,
    got: bool,
    prompt_shot: bool,
    final_shot: bool,
    *,
    cleanup_ok: bool = True,
) -> dict[str, bool]:
    """Evaluate --autoupdate-avalonos-repo (bumped package upgrade + unreachable avalonos repo failure)."""
    sec = parse_sections(ev)
    target_sec = sec.get("target_pkg", "")
    target_pkg = parse_kv_value(target_sec, "target_pkg")
    installed_before = parse_evr_kv(target_sec, "installed_before")
    available_evr = parse_evr_kv(target_sec, "available_evr")
    installed_after = parse_evr_kv(sec.get("installed_after", ""), "installed_after")

    target_prepared = (
        target_pkg is not None
        and RPM_NAME_RE.fullmatch(target_pkg) is not None
        and installed_before is not None
        and available_evr is not None
        and installed_before != available_evr
    )
    upgraded_ok = (
        target_prepared
        and installed_after is not None
        and installed_after == available_evr
        and installed_after != installed_before
    )

    transcripts = parse_labeled_transcripts(sec.get("prompt_transcript", ""), ("AR_SET_ALL",))
    set_all_ok = (
        parse_kv_value(sec.get("pkexec_prompt", ""), "ar_set_all_prompt_state") == "prompt_seen"
        and validate_prompt_transcript(transcripts.get("AR_SET_ALL", ""), AUTOUPDATE_POLKIT_ACTION)
        and _valid_autoupdate_set_result(sec.get("set_all_rc", ""), sec.get("set_all_json", ""), "all")
    )

    ok_status = parse_json_object(sec.get("status_ok", ""))
    ok_status_valid = (
        ok_status is not None
        and ok_status.get("verb") == "autoupdate"
        and ok_status.get("mode") == "all"
        and ok_status.get("result") == "ok"
        and isinstance(ok_status.get("reboot_pending"), bool)
        and isinstance(ok_status.get("time"), int)
        and not isinstance(ok_status.get("time"), bool)
        and ok_status["time"] > 0
    )
    ok_hb = parse_rc(sec.get("history_ok_count", ""), "hist_before_ok")
    ok_ha = parse_rc(sec.get("history_ok_count", ""), "hist_after_ok")
    ok_hist = parse_history_lines(sec.get("history_ok_tail", ""))
    ok_hist_valid = (
        ok_hb is not None
        and ok_ha is not None
        and ok_ha == ok_hb + 1
        and ok_hist is not None
        and len(ok_hist) >= 1
        and ok_hist[-1].get("verb") == "autoupdate"
        and ok_hist[-1].get("mode") == "all"
        and ok_hist[-1].get("result") == "ok"
    )

    unreach_rc = parse_rc(sec.get("unreach_service", ""), "unreach_service_rc")
    unreach_status = parse_json_object(sec.get("status_unreach", ""))
    unreach_status_valid = (
        unreach_status is not None
        and unreach_status.get("verb") == "autoupdate"
        and unreach_status.get("mode") == "all"
        and unreach_status.get("result") == "failed"
        and isinstance(unreach_status.get("time"), int)
        and not isinstance(unreach_status.get("time"), bool)
        and unreach_status["time"] > 0
    )
    unreach_hb = parse_rc(sec.get("history_unreach_count", ""), "hist_before_unreach")
    unreach_ha = parse_rc(sec.get("history_unreach_count", ""), "hist_after_unreach")
    unreach_hist = parse_history_lines(sec.get("history_unreach_tail", ""))
    unreach_hist_valid = (
        unreach_hb is not None
        and unreach_ha is not None
        and unreach_ha == unreach_hb + 1
        and unreach_hist is not None
        and len(unreach_hist) >= 1
        and unreach_hist[-1].get("verb") == "autoupdate"
        and unreach_hist[-1].get("mode") == "all"
        and unreach_hist[-1].get("result") == "failed"
    )

    boot_before = parse_uuid(sec.get("boot_id_before", ""))
    boot_mid = parse_uuid(sec.get("boot_id_mid", ""))
    boot_after = parse_uuid(sec.get("boot_id_after", ""))
    boots_before = parse_list_boots(sec.get("list_boots_before", ""))
    boots_after = parse_list_boots(sec.get("list_boots_after", ""))
    no_new_boot = (
        boot_before is not None
        and boots_before is not None
        and boots_before == boots_after
        and boots_after[-1][1] == boot_before.replace("-", "")
    )

    return {
        "guest collected evidence": got,
        "avalonos repo gpgcheck and repo_gpgcheck 1": evaluate_avalonos_repo_config(
            sec.get("avalonos_repo", ""), require_enabled=True, require_test_key=True,
        ),
        "bumped package prepared in avalonos repo": target_prepared,
        "pkexec mode all prompt and rc 0": set_all_ok,
        "pkexec prompt screendump": prompt_shot and set_all_ok,
        "reachable run service rc 0": parse_rc(sec.get("ok_service", ""), "ok_service_rc") == 0,
        "bumped package upgraded to expected version": upgraded_ok,
        "journal records AVALONOS_AUTOUPDATE_OK": journal_has_autoupdate_ok(sec.get("journal_ok", "")),
        "reachable run status and history ok": ok_status_valid and ok_hist_valid,
        "baseline verify rc 0": parse_rc(sec.get("boot_baseline", ""), "baseline_rc") == 0,
        "avalonos metadata clean rc 0": (
            parse_rc(sec.get("clean_ok", ""), "clean_rc") == 0
            and parse_rc(sec.get("clean_unreach", ""), "clean_rc") == 0
        ),
        "effective avalonos url is controlled repo": avalonos_controlled_repo_ok(sec.get("effective_repo", "")),
        "unreachable avalonos probe failed": (
            (probe_rc := parse_rc(sec.get("probe_unreach", ""), "probe_rc")) is not None
            and probe_rc not in (0, 99)
        ),
        "unreachable run service failed nonzero": unreach_rc is not None and unreach_rc != 0,
        "journal records AVALONOS_AUTOUPDATE_FAIL for avalonos (step=update)": journal_has_autoupdate_fail_avalonos(
            sec.get("journal_unreach", ""),
        ),
        "unreachable run status and history failed": unreach_status_valid and unreach_hist_valid,
        "boot_id unchanged": boot_before is not None and boot_before == boot_mid == boot_after,
        "no new boot in list-boots": no_new_boot,
        "final screendump": final_shot,
        "throwaway disk/VARS cleaned up": cleanup_ok,
    }


def read_serial_tail(path: str, max_bytes: int = SERIAL_TAIL_CAP) -> str:
    """Read at most the final max_bytes from a regular serial log file without following symlinks."""
    if not isinstance(max_bytes, int) or max_bytes <= 0 or max_bytes > MAX_EVIDENCE_BYTES:
        raise ValueError("invalid serial tail cap")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return "(serial console log not found)"
    except OSError as exc:
        log("failed to open serial console log %s: %s" % (os.path.basename(path), type(exc).__name__))
        return "(serial console log unavailable: %s)" % type(exc).__name__
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            log("refused non-regular serial console log %s" % os.path.basename(path))
            return "(serial console log not a regular file)"
        if st.st_size == 0:
            return "(serial console log empty)"
        truncated = st.st_size > max_bytes
        if truncated:
            os.lseek(fd, st.st_size - max_bytes, os.SEEK_SET)
        chunks: list[bytes] = []
        remaining = max_bytes
        while remaining > 0:
            chunk = os.read(fd, min(8192, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    except OSError as exc:
        log("failed to read serial console log %s: %s" % (os.path.basename(path), type(exc).__name__))
        return "(serial console log unreadable: %s)" % type(exc).__name__
    finally:
        os.close(fd)
    text = b"".join(chunks).replace(b"\x00", b"").decode("utf-8", errors="replace")
    if truncated:
        return "(truncated to last %d bytes)\n%s" % (max_bytes, text)
    return text


def format_serial_console_diag(path: str, secret: str = "") -> str:
    """Format bounded host-side serial console output for prep diagnostic evidence."""
    body = mask_secret(read_serial_tail(path, SERIAL_TAIL_CAP), secret)
    return "=== SECTION: serial_console ===\n" + body.rstrip("\n") + "\n"


def open_private_text(path: str):
    """Create or replace a regular text file at mode 0600 without following a symlink."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o600)
        return os.fdopen(fd, "w", encoding="utf-8")
    except Exception:
        os.close(fd)
        raise


def write_evidence_file(path: str, raw: str, checks: dict[str, bool], note: str = "",
                        extra_diag: str = "") -> None:
    with open_private_text(path) as fh:
        if note:
            fh.write(note.rstrip("\n") + "\n")
        fh.write(raw)
        if raw and not raw.endswith("\n"):
            fh.write("\n")
        if extra_diag:
            fh.write(extra_diag)
            if not extra_diag.endswith("\n"):
                fh.write("\n")
        for key, passed in checks.items():
            fh.write("CHECK %s: %s\n" % (key, "PASS" if passed else "FAIL"))


def write_step_verdict(out: str, step_name: str, res: dict) -> None:
    """Write a per-step JSON verdict file in --out."""
    if not re.fullmatch(r"[a-z0-9_-]{1,64}", step_name):
        raise ValueError("invalid step name for verdict file")
    path = os.path.join(out, "verdict-%s.json" % step_name.replace("_", "-"))
    with open_private_text(path) as fh:
        json.dump(res, fh, indent=2)
        fh.write("\n")


# ---------------------------------------------------------------------------
# Read-only install disk proof (fresh_install and the 0.4.0 install)
# ---------------------------------------------------------------------------

class InstallDiskError(Exception):
    """Short failure of the read-only installed-disk proof. Never carries file bytes."""


def _check_extract_range(offset: int, length: int) -> None:
    if isinstance(offset, bool) or not isinstance(offset, int):
        raise InstallDiskError("installed disk: bad range")
    if isinstance(length, bool) or not isinstance(length, int):
        raise InstallDiskError("installed disk: bad range")
    if offset < 0 or length <= 0:
        raise InstallDiskError("installed disk: bad range")
    if offset % LVM_SECTOR_BYTES or length % LVM_SECTOR_BYTES:
        raise InstallDiskError("installed disk: bad range")
    if length > INSTALL_DISK_BYTES_CAP or offset > INSTALL_DISK_BYTES_CAP - length:
        raise InstallDiskError("installed disk: bad range")


def _guid_str(raw: bytes) -> str | None:
    if len(raw) != 16 or raw == b"\x00" * 16:
        return None
    d1, d2, d3 = struct.unpack_from("<IHH", raw, 0)
    return "%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X" % (
        d1, d2, d3, raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
    )


def parse_gpt_lvm_partition(blob: bytes) -> dict:
    """Return the single Linux LVM partition {start, size} in bytes, or raise."""
    if not isinstance(blob, (bytes, bytearray)) or len(blob) > INSTALL_DISK_PROBE_BYTES or len(blob) < 1024:
        raise InstallDiskError("installed disk: gpt unparsable")
    if bytes(blob[512:520]) != b"EFI PART":
        raise InstallDiskError("installed disk: gpt unparsable")
    header_size = struct.unpack_from("<I", blob, 512 + 12)[0]
    if header_size < 92 or header_size > 512:
        raise InstallDiskError("installed disk: gpt unparsable")
    part_lba = struct.unpack_from("<Q", blob, 512 + 72)[0]
    count = struct.unpack_from("<I", blob, 512 + 80)[0]
    entry_size = struct.unpack_from("<I", blob, 512 + 84)[0]
    if part_lba < 2 or part_lba > 64 or count < 1 or count > 128:
        raise InstallDiskError("installed disk: gpt unparsable")
    if entry_size < 128 or entry_size > 256:
        raise InstallDiskError("installed disk: gpt unparsable")
    table_off = part_lba * LVM_SECTOR_BYTES
    if table_off > len(blob) or count > (len(blob) - table_off) // entry_size:
        raise InstallDiskError("installed disk: gpt unparsable")
    found = []
    for index in range(count):
        ent = table_off + index * entry_size
        type_guid = _guid_str(bytes(blob[ent:ent + 16]))
        if type_guid is None or type_guid.lower() != LVM_PART_TYPE.lower():
            continue
        first, last = struct.unpack_from("<QQ", blob, ent + 32)
        if last < first or first > INSTALL_DISK_BYTES_CAP // LVM_SECTOR_BYTES:
            raise InstallDiskError("installed disk: gpt unparsable")
        sectors = last - first + 1
        if sectors > INSTALL_DISK_BYTES_CAP // LVM_SECTOR_BYTES:
            raise InstallDiskError("installed disk: gpt unparsable")
        start = first * LVM_SECTOR_BYTES
        size = sectors * LVM_SECTOR_BYTES
        if size < INSTALL_DISK_PROBE_BYTES or start + size > INSTALL_DISK_BYTES_CAP:
            raise InstallDiskError("installed disk: gpt unparsable")
        found.append({"start": start, "size": size})
    if len(found) != 1:
        raise InstallDiskError("installed disk: expected one lvm partition")
    return found[0]


class _LvmParser:
    """Single-pass LVM2 text metadata parser. Depth and token size are capped."""

    def __init__(self, text: str):
        if len(text) > INSTALL_DISK_PROBE_BYTES:
            raise InstallDiskError("installed disk: lvm metadata unparsable")
        self.s = text
        self.n = len(text)
        self.i = 0
        self.depth = 0

    def parse_top(self) -> dict:
        nodes = self._body()
        self._skip()
        if self.i != self.n:
            raise InstallDiskError("installed disk: lvm metadata unparsable")
        return nodes

    def _body(self) -> dict:
        self.depth += 1
        if self.depth > 8:
            raise InstallDiskError("installed disk: lvm metadata unparsable")
        nodes: dict = {}
        while True:
            self._skip()
            if self.i >= self.n or self.s[self.i] == "}":
                break
            key = self._key()
            if key in nodes:
                raise InstallDiskError("installed disk: lvm metadata unparsable")
            self._skip()
            if self.i >= self.n:
                raise InstallDiskError("installed disk: lvm metadata unparsable")
            if self.s[self.i] == "=":
                self.i += 1
                self._skip()
                nodes[key] = self._value()
            elif self.s[self.i] == "{":
                self.i += 1
                nodes[key] = self._body()
                self._skip()
                if self.i >= self.n or self.s[self.i] != "}":
                    raise InstallDiskError("installed disk: lvm metadata unparsable")
                self.i += 1
            else:
                raise InstallDiskError("installed disk: lvm metadata unparsable")
        self.depth -= 1
        return nodes

    def _skip(self) -> None:
        while self.i < self.n:
            ch = self.s[self.i]
            if ch in " \t\r\n":
                self.i += 1
                continue
            if ch == "#":
                while self.i < self.n and self.s[self.i] != "\n":
                    self.i += 1
                continue
            return

    def _key(self) -> str:
        start = self.i
        while self.i < self.n and self.s[self.i] in _LVM_KEY_CHARS:
            self.i += 1
        if self.i == start or self.i - start > 128:
            raise InstallDiskError("installed disk: lvm metadata unparsable")
        return self.s[start:self.i]

    def _value(self):
        if self.i >= self.n:
            raise InstallDiskError("installed disk: lvm metadata unparsable")
        ch = self.s[self.i]
        if ch == '"':
            return self._string()
        if ch == "[":
            return self._list()
        if ch in "0123456789-":
            return self._number()
        raise InstallDiskError("installed disk: lvm metadata unparsable")

    def _string(self) -> str:
        self.i += 1
        chars: list[str] = []
        while self.i < self.n:
            ch = self.s[self.i]
            self.i += 1
            if ch == '"':
                if len(chars) > 4096:
                    raise InstallDiskError("installed disk: lvm metadata unparsable")
                return "".join(chars)
            if ch == "\\":
                if self.i >= self.n or self.s[self.i] not in '\\"':
                    raise InstallDiskError("installed disk: lvm metadata unparsable")
                chars.append(self.s[self.i])
                self.i += 1
                continue
            if ord(ch) < 32:
                raise InstallDiskError("installed disk: lvm metadata unparsable")
            chars.append(ch)
        raise InstallDiskError("installed disk: lvm metadata unparsable")

    def _number(self) -> int:
        start = self.i
        if self.s[self.i] == "-":
            self.i += 1
        digits = self.i
        while self.i < self.n and self.s[self.i] in "0123456789":
            self.i += 1
        if self.i == digits or self.i - digits > 18:
            raise InstallDiskError("installed disk: lvm metadata unparsable")
        return int(self.s[start:self.i], 10)

    def _list(self) -> list:
        self.i += 1
        items: list = []
        while True:
            self._skip()
            if self.i < self.n and self.s[self.i] == "]":
                self.i += 1
                if len(items) > 64:
                    raise InstallDiskError("installed disk: lvm metadata unparsable")
                return items
            if len(items) > 64:
                raise InstallDiskError("installed disk: lvm metadata unparsable")
            items.append(self._value())
            self._skip()
            if self.i < self.n and self.s[self.i] == ",":
                self.i += 1
                continue
            if self.i < self.n and self.s[self.i] == "]":
                continue
            raise InstallDiskError("installed disk: lvm metadata unparsable")


def _req_int(node: dict, key: str, lo: int, hi: int) -> int:
    if not isinstance(node, dict) or key not in node:
        raise InstallDiskError("installed disk: lvm metadata unparsable")
    value = node[key]
    if isinstance(value, bool) or not isinstance(value, int) or value < lo or value > hi:
        raise InstallDiskError("installed disk: lvm metadata unparsable")
    return value


def _linear_lv(lv: dict, extent_size: int, pe_start: int) -> dict:
    if _req_int(lv, "segment_count", 0, 1024) != 1:
        raise InstallDiskError("installed disk: lvm multi-segment")
    seg_keys = [
        key for key in lv
        if isinstance(key, str) and key.startswith("segment") and key[7:].isdigit()
    ]
    if seg_keys != ["segment1"] or not isinstance(lv.get("segment1"), dict):
        raise InstallDiskError("installed disk: lvm multi-segment")
    seg = lv["segment1"]
    if _req_int(seg, "start_extent", 0, 1 << 30) != 0:
        raise InstallDiskError("installed disk: lvm multi-segment")
    if seg.get("type") not in ("striped", "linear"):
        raise InstallDiskError("installed disk: lvm not linear")
    if _req_int(seg, "stripe_count", 0, 1024) != 1:
        raise InstallDiskError("installed disk: lvm not linear")
    stripes = seg.get("stripes")
    if not isinstance(stripes, list) or len(stripes) != 2 or stripes[0] != "pv0":
        raise InstallDiskError("installed disk: lvm not linear")
    pe = stripes[1]
    if isinstance(pe, bool) or not isinstance(pe, int) or pe < 0 or pe > 1 << 30:
        raise InstallDiskError("installed disk: lvm not linear")
    count = _req_int(seg, "extent_count", 1, 1 << 30)
    if extent_size > (1 << 40) // max(count, 1):
        raise InstallDiskError("installed disk: lvm metadata unparsable")
    sectors_len = count * extent_size
    sectors_off = pe_start + pe * extent_size
    if sectors_len > INSTALL_DISK_BYTES_CAP // LVM_SECTOR_BYTES:
        raise InstallDiskError("installed disk: lvm metadata unparsable")
    if sectors_off > (INSTALL_DISK_BYTES_CAP // LVM_SECTOR_BYTES) - sectors_len:
        raise InstallDiskError("installed disk: lvm metadata unparsable")
    return {
        "offset": sectors_off * LVM_SECTOR_BYTES,
        "length": sectors_len * LVM_SECTOR_BYTES,
    }


_LVM_FOOTER_KEYS = frozenset({
    "contents", "version", "description", "creation_host", "creation_time",
    "creation_host_system_id",
})


def _vg_section(tree: dict) -> dict:
    """Return the single VG section of a metadata copy.

    Real LVM2 metadata has one VG section plus top-level footer scalars
    (contents, version, description, creation_host, creation_time). Anything
    else, or more than one section, is unparsable (fail closed).
    """
    sections = [v for v in tree.values() if isinstance(v, dict)]
    if len(sections) != 1:
        raise InstallDiskError("installed disk: lvm metadata unparsable")
    for key, value in tree.items():
        if isinstance(value, dict):
            # A footer name used as a section is not a VG (rrg3b M).
            if key in _LVM_FOOTER_KEYS:
                raise InstallDiskError("installed disk: lvm metadata unparsable")
            continue
        if key not in _LVM_FOOTER_KEYS:
            raise InstallDiskError("installed disk: lvm metadata unparsable")
        want = int if key in ("version", "creation_time") else str
        if type(value) is not want:
            raise InstallDiskError("installed disk: lvm metadata unparsable")
    if tree.get("contents") != "Text Format Volume Group" or tree.get("version") != 1:
        raise InstallDiskError("installed disk: lvm metadata unparsable")
    return sections[0]


def lvm_layout_from_text(text: str) -> dict:
    """Parse one LVM2 text metadata copy. root and var must each be one linear pv0 segment."""
    if not isinstance(text, str):
        raise InstallDiskError("installed disk: lvm metadata unparsable")
    vg = _vg_section(_LvmParser(text).parse_top())
    seqno = _req_int(vg, "seqno", 0, 1 << 31)
    extent_size = _req_int(vg, "extent_size", 1, 1 << 20)
    pvs = vg.get("physical_volumes")
    if not isinstance(pvs, dict) or not isinstance(pvs.get("pv0"), dict):
        raise InstallDiskError("installed disk: lvm metadata unparsable")
    pe_start = _req_int(pvs["pv0"], "pe_start", 0, 1 << 22)
    lvs_in = vg.get("logical_volumes")
    if not isinstance(lvs_in, dict):
        raise InstallDiskError("installed disk: lvm metadata unparsable")
    lvs = {}
    for name in ("root", "var"):
        if name not in lvs_in:
            raise InstallDiskError("installed disk: lvm lv missing")
        if not isinstance(lvs_in[name], dict):
            raise InstallDiskError("installed disk: lvm metadata unparsable")
        lvs[name] = _linear_lv(lvs_in[name], extent_size, pe_start)
    return {"seqno": seqno, "extent_size": extent_size, "pe_start": pe_start, "lvs": lvs}


def _layout_identity(layout: dict) -> tuple:
    return (
        layout["seqno"], layout["extent_size"], layout["pe_start"],
        layout["lvs"]["root"]["offset"], layout["lvs"]["root"]["length"],
        layout["lvs"]["var"]["offset"], layout["lvs"]["var"]["length"],
    )


def _read_disk_locns(sector: bytes, pos: int) -> tuple[list[tuple[int, int]], int]:
    found: list[tuple[int, int]] = []
    for _ in range(8):
        if pos + 16 > len(sector):
            raise InstallDiskError("installed disk: lvm metadata unparsable")
        off, size = struct.unpack_from("<QQ", sector, pos)
        pos += 16
        if off == 0 and size == 0:
            return found, pos
        if off > INSTALL_DISK_BYTES_CAP or size > INSTALL_DISK_BYTES_CAP:
            raise InstallDiskError("installed disk: lvm metadata unparsable")
        found.append((off, size))
    raise InstallDiskError("installed disk: lvm metadata unparsable")


def _lvm_copy_text(chunk: bytes) -> str:
    if b"\x00" not in chunk:
        raise InstallDiskError("installed disk: lvm metadata unparsable")
    raw = chunk.split(b"\x00", 1)[0]
    if not raw:
        raise InstallDiskError("installed disk: lvm metadata unparsable")
    try:
        return raw.decode("ascii")
    except UnicodeError:
        raise InstallDiskError("installed disk: lvm metadata unparsable") from None


def parse_lvm_metadata_blob(blob: bytes) -> dict:
    """Parse the first 1 MiB of an LVM PV and keep the highest-seqno metadata copy."""
    if not isinstance(blob, (bytes, bytearray)) or not blob or len(blob) > INSTALL_DISK_PROBE_BYTES:
        raise InstallDiskError("installed disk: lvm metadata unparsable")
    label_off = None
    for off in (0, 512, 1024, 1536):
        if off + 512 <= len(blob) and bytes(blob[off:off + 8]) == b"LABELONE":
            label_off = off
            break
    if label_off is None:
        raise InstallDiskError("installed disk: lvm metadata unparsable")
    sector = bytes(blob[label_off:label_off + 512])
    if struct.unpack_from("<I", sector, 20)[0] != 32 or sector[24:32] != b"LVM2 001":
        raise InstallDiskError("installed disk: lvm metadata unparsable")
    if struct.unpack_from("<Q", sector, 8)[0] != label_off // LVM_SECTOR_BYTES:
        raise InstallDiskError("installed disk: lvm metadata unparsable")
    device_size = struct.unpack_from("<Q", sector, 64)[0]
    if device_size <= 0 or device_size > INSTALL_DISK_BYTES_CAP:
        raise InstallDiskError("installed disk: lvm metadata unparsable")
    _data_areas, pos = _read_disk_locns(sector, 72)
    meta_areas, _pos = _read_disk_locns(sector, pos)
    if len(meta_areas) != 1:
        raise InstallDiskError("installed disk: lvm metadata unparsable")
    mda_off, mda_size = meta_areas[0]
    if mda_size < 512 or mda_off > len(blob) - 512 or mda_off + mda_size > INSTALL_DISK_BYTES_CAP:
        raise InstallDiskError("installed disk: lvm metadata unparsable")
    header = bytes(blob[mda_off:mda_off + 512])
    if header[4:20] != _LVM_MDA_MAGIC:
        raise InstallDiskError("installed disk: lvm metadata unparsable")
    if struct.unpack_from("<I", header, 20)[0] != 1:
        raise InstallDiskError("installed disk: lvm metadata unparsable")
    start, size = struct.unpack_from("<QQ", header, 24)
    if start != mda_off or size != mda_size:
        raise InstallDiskError("installed disk: lvm metadata unparsable")
    copies: list[bytes] = []
    terminated = False
    pos = 40
    for _ in range(16):
        if pos + 24 > 512:
            break
        rel, sz, _checksum, _flags = struct.unpack_from("<QQII", header, pos)
        pos += 24
        if rel == 0 and sz == 0:
            terminated = True
            break
        if sz <= 1 or sz > INSTALL_DISK_PROBE_BYTES or rel < 512:
            raise InstallDiskError("installed disk: lvm metadata unparsable")
        abs_off = mda_off + rel
        if abs_off + sz > len(blob) or rel + sz > mda_size:
            raise InstallDiskError("installed disk: lvm metadata unparsable")
        copies.append(bytes(blob[abs_off:abs_off + sz]))
    if not terminated or not copies or len(copies) > 4:
        raise InstallDiskError("installed disk: lvm metadata unparsable")
    # A lower seqno may be stale or invalid. Only the highest seqno is authoritative.
    # An unreadable copy fails closed: its seqno is unknown, so it might be newer.
    scored: list[tuple[int, dict | None, str | None]] = []
    for chunk in copies:
        text = _lvm_copy_text(chunk)
        seq = _seqno_from_text(text)
        try:
            layout = lvm_layout_from_text(text)
        except InstallDiskError as exc:
            scored.append((seq, None, str(exc)[:200]))
            continue
        if layout["seqno"] != seq:
            raise InstallDiskError("installed disk: lvm metadata unparsable")
        scored.append((seq, layout, None))
    best = max(item[0] for item in scored)
    winners = [item for item in scored if item[0] == best]
    if any(item[1] is None for item in winners):
        raise InstallDiskError(winners[0][2] or "installed disk: lvm metadata unparsable")
    if any(_layout_identity(item[1]) != _layout_identity(winners[0][1]) for item in winners):
        raise InstallDiskError("installed disk: lvm metadata unparsable")
    return winners[0][1]


def _seqno_from_text(text: str) -> int:
    return _req_int(_vg_section(_LvmParser(text).parse_top()), "seqno", 0, 1 << 31)


def _read_capped(path: str, cap: int) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > cap:
            raise InstallDiskError("installed disk: metadata exceeds cap")
        blob = os.read(fd, cap + 1)
        if len(blob) > cap:
            raise InstallDiskError("installed disk: metadata exceeds cap")
        return blob
    finally:
        os.close(fd)


def qemu_img_extract_range(src: str, dest: str, offset: int, length: int, timeout: int | float) -> None:
    """Copy one byte range of a qcow2 into a new regular file.

    qemu-img dd skip= on qcow2 returns rc 0 and an empty file ("cannot skip to
    specified offset"), so the range is taken with qemu-img convert's raw
    offset driver. Source and destination are opened with O_NOFOLLOW and passed
    as /proc/self/fd so a swapped symlink is not followed.
    """
    _check_extract_range(offset, length)
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not (timeout > 0):
        raise InstallDiskError("installed disk: bad timeout")
    if not src or not dest or "\x00" in src or "\x00" in dest:
        raise InstallDiskError("installed disk: extract failed")
    src_fd = None
    dest_fd = None
    try:
        src_fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        if src_fd < 3 or not stat.S_ISREG(os.fstat(src_fd).st_mode):
            raise InstallDiskError("installed disk: extract failed")
        dest_fd = os.open(dest, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        if dest_fd < 3:
            raise InstallDiskError("installed disk: extract failed")
        os.fchmod(dest_fd, 0o600)
        spec = {
            "driver": "raw",
            "offset": offset,
            "size": length,
            "file": {"driver": "qcow2", "file": {"filename": "/proc/self/fd/%d" % src_fd}},
        }
        src_arg = "json:" + json.dumps(spec, separators=(",", ":"))
        proc = run_cmd(
            [QEMU_IMG, "convert", "-O", "raw", src_arg, "/proc/self/fd/%d" % dest_fd],
            capture_output=True,
            text=True,
            timeout=timeout,
            pass_fds=(src_fd, dest_fd),
        )
        if proc.returncode != 0:
            raise InstallDiskError("installed disk: extract failed")
        out_st = os.fstat(dest_fd)
        if not stat.S_ISREG(out_st.st_mode) or out_st.st_size != length:
            raise InstallDiskError("installed disk: extract failed")
    except InstallDiskError:
        raise
    except subprocess.TimeoutExpired:
        raise InstallDiskError("installed disk: command timed out") from None
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        raise InstallDiskError("installed disk: extract failed") from None
    finally:
        if dest_fd is not None:
            os.close(dest_fd)
        if src_fd is not None:
            os.close(src_fd)


def debugfs_read_only(image: str, request: str) -> subprocess.CompletedProcess:
    """Run one read-only debugfs -R request. -w is never passed. Symlinks are not opened."""
    if not isinstance(request, str) or not _DEBUGFS_INSTALL_REQ_RE.fullmatch(request):
        raise InstallDiskError("installed disk: invalid debugfs request")
    if not image or "\x00" in image:
        raise InstallDiskError("installed disk: debugfs stat failed")
    fd = os.open(image, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        if fd < 3 or not stat.S_ISREG(os.fstat(fd).st_mode):
            raise InstallDiskError("installed disk: debugfs stat failed")
        proc_path = "/proc/self/fd/%d" % fd
        try:
            return run_cmd(
                [DEBUGFS, "-R", request, proc_path],
                capture_output=True,
                text=True,
                timeout=DEBUGFS_READ_TIMEOUT,
                pass_fds=(fd,),
            )
        except subprocess.TimeoutExpired:
            raise InstallDiskError("installed disk: command timed out") from None
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            raise InstallDiskError("installed disk: debugfs stat failed") from None
    finally:
        os.close(fd)


_DEBUGFS_MISSING_RE = re.compile(
    r"(?:debugfs [^\n]{0,120}\n)?[^\n]{0,300}: File not found by ext2_lookup[ ]?\n?\Z"
)


def _inode_from_debugfs(image: str, relpath: str) -> dict | None:
    proc = debugfs_read_only(image, "stat /%s" % relpath)
    if len(proc.stdout) > _MAX_DEBUGFS_META or len(proc.stderr) > _MAX_DEBUGFS_META:
        raise InstallDiskError("installed disk: debugfs metadata too large")
    if _INCONSISTENT_RE.search(proc.stderr):
        raise InstallDiskError("installed disk: debugfs stat failed")
    has_inode = "Inode:" in proc.stdout
    # stderr is the version banner only, or the banner plus exactly one
    # "<path>: File not found by ext2_lookup" line (rrg3 M4: fail closed on
    # any other stderr text).
    missing = _DEBUGFS_MISSING_RE.fullmatch(proc.stderr) is not None
    if missing and not has_inode and proc.returncode == 0:
        return None
    if proc.returncode != 0 or not has_inode or not _DEBUGFS_BANNER_RE.fullmatch(proc.stderr):
        raise InstallDiskError("installed disk: debugfs stat failed")
    type_match = _STAT_TYPE_RE.search(proc.stdout)
    mode_match = re.search(r"\bMode:\s+([0-7]{3,7})\b", proc.stdout)
    uid_match = re.search(r"^User:\s+([0-9]{1,10})\s+Group:", proc.stdout, re.MULTILINE)
    size_match = _STAT_SIZE_RE.search(proc.stdout)
    if type_match is None or mode_match is None or uid_match is None or size_match is None:
        raise InstallDiskError("installed disk: debugfs stat failed")
    return {
        "type": type_match.group(1),
        "mode": int(mode_match.group(1), 8) & 0o7777,
        "uid": int(uid_match.group(1), 10),
        "size": int(size_match.group(1), 10),
    }


def _cat_capped(image: str, relpath: str, size: int) -> str:
    if size <= 0 or size > INSTALL_LOG_MAX_BYTES:
        raise InstallDiskError("installed disk: post log exceeds cap")
    proc = debugfs_read_only(image, "cat /%s" % relpath)
    if len(proc.stderr) > _MAX_DEBUGFS_META or _INCONSISTENT_RE.search(proc.stderr):
        raise InstallDiskError("installed disk: debugfs read failed")
    if proc.returncode != 0 or not _DEBUGFS_BANNER_RE.fullmatch(proc.stderr):
        raise InstallDiskError("installed disk: debugfs read failed")
    text = proc.stdout
    if len(text.encode("utf-8")) > INSTALL_LOG_MAX_BYTES:
        raise InstallDiskError("installed disk: post log exceeds cap")
    return text


def inspect_install_filesystems(root_image: str, var_image: str) -> dict[str, bool]:
    """Check post logs on the root LV and the hardening marker on the var LV.

    A symlink is not a hit and is not read. Log text is size-capped and is not logged.
    """
    marker = _inode_from_debugfs(var_image, INSTALL_MARKER_PATH)
    marker_ok = bool(
        marker is not None
        and marker["type"] == "regular"
        and marker["mode"] == 0o600
        and marker["uid"] == 0
        and 0 < marker["size"] <= INSTALL_LOG_MAX_BYTES
    )
    logs_ok = True
    post_size = 0
    for rel in INSTALL_POST_LOGS:
        inode = _inode_from_debugfs(root_image, rel)
        # The --nochroot section prints nothing, so its log is legitimately empty
        # (run-045c). Its existence shows it ran; the later sections (which only
        # run after it succeeded, --erroronfail) must be non-empty.
        min_size = 0 if rel in INSTALL_EMPTY_OK_LOGS else 1
        if inode is None or inode["type"] != "regular" or inode["size"] < min_size:
            logs_ok = False
            break
        if inode["size"] > INSTALL_LOG_MAX_BYTES:
            raise InstallDiskError("installed disk: post log exceeds cap")
        if rel == "root/avalonos-post.log":
            post_size = inode["size"]
    if logs_ok:
        # Exact line. The bytes are discarded with this stack frame and are not logged.
        if INSTALL_POST_LINE not in _cat_capped(root_image, "root/avalonos-post.log", post_size).splitlines():
            logs_ok = False
    return {
        "post sections completed": logs_ok,
        "hardening marker present": marker_ok,
    }


def _install_disk_error(checks: dict[str, bool]) -> str:
    posts = checks.get("post sections completed", False)
    marker = checks.get("hardening marker present", False)
    if not posts and not marker:
        return "installed disk: post sections and hardening marker failed"
    if not posts:
        return "installed disk: post sections incomplete"
    return "installed disk: hardening marker missing"


def _unlink_install_temps(run_dir: str, paths: list[str]) -> bool:
    try:
        run_real = os.path.realpath(run_dir)
    except OSError:
        return False
    ok = True
    for path in paths:
        base = os.path.basename(path)
        if not _INSTALL_TEMP_RE.fullmatch(base):
            ok = False
            continue
        try:
            if os.path.realpath(os.path.dirname(path)) != run_real:
                ok = False
                continue
            st = os.lstat(path)
        except FileNotFoundError:
            continue
        except OSError:
            ok = False
            continue
        if stat.S_ISDIR(st.st_mode):
            ok = False
            continue
        if not (stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode)):
            ok = False
            continue
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
        except OSError:
            ok = False
        if stat.S_ISLNK(st.st_mode):
            ok = False
    return ok


def verify_installed_disk(disk: str, run_dir: str) -> tuple[dict[str, bool], str | None]:
    """Prove every %post finished. Temp raw extracts are removed in finally.

    Returns (checks, error). error is None only when every check passed and
    every temp file was removed. Exceptions become a short error and do not
    leak log or metadata bytes.
    """
    checks = {
        "post sections completed": False,
        "hardening marker present": False,
    }
    temps: list[str] = []
    error: str | None = None
    try:
        if not isinstance(run_dir, str) or not run_dir or "\x00" in run_dir:
            raise InstallDiskError("installed disk: bad run dir")
        try:
            dir_st = os.lstat(run_dir)
        except OSError:
            raise InstallDiskError("installed disk: bad run dir") from None
        if not stat.S_ISDIR(dir_st.st_mode):
            raise InstallDiskError("installed disk: bad run dir")
        if not isinstance(disk, str) or not disk or "\x00" in disk:
            raise InstallDiskError("installed disk: bad disk path")
        token = secrets.token_hex(8)
        if not re.fullmatch(r"[0-9a-f]{16}", token):
            raise InstallDiskError("installed disk: verification failed")
        gpt_path = os.path.join(run_dir, "install-gpt-%s.raw" % token)
        temps.append(gpt_path)
        qemu_img_extract_range(disk, gpt_path, 0, INSTALL_DISK_PROBE_BYTES, INSTALL_EXTRACT_TIMEOUT)
        part = parse_gpt_lvm_partition(_read_capped(gpt_path, INSTALL_DISK_PROBE_BYTES))
        meta_path = os.path.join(run_dir, "install-lvm-%s.raw" % token)
        temps.append(meta_path)
        qemu_img_extract_range(
            disk, meta_path, part["start"], INSTALL_DISK_PROBE_BYTES, INSTALL_EXTRACT_TIMEOUT,
        )
        layout = parse_lvm_metadata_blob(_read_capped(meta_path, INSTALL_DISK_PROBE_BYTES))
        images: dict[str, str] = {}
        for name in ("root", "var"):
            lv = layout["lvs"][name]
            if lv["offset"] > part["size"] - lv["length"]:
                raise InstallDiskError("installed disk: lv outside partition")
            path = os.path.join(run_dir, "install-lv-%s-%s.raw" % (name, token))
            temps.append(path)
            timeout = INSTALL_LV_EXTRACT_TIMEOUT if lv["length"] > INSTALL_DISK_PROBE_BYTES else INSTALL_EXTRACT_TIMEOUT
            qemu_img_extract_range(disk, path, part["start"] + lv["offset"], lv["length"], timeout)
            images[name] = path
        checks = inspect_install_filesystems(images["root"], images["var"])
        if not all(checks.values()):
            error = _install_disk_error(checks)
    except InstallDiskError as exc:
        error = str(exc)[:200]
    except subprocess.TimeoutExpired:
        error = "installed disk: command timed out"
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        error = "installed disk: verification failed"
    finally:
        if not _unlink_install_temps(run_dir, temps):
            error = "installed disk: temp cleanup failed"
    return checks, error


# ---------------------------------------------------------------------------
# VM lifecycle steps
# ---------------------------------------------------------------------------

def _note_partial_disk(disk: str) -> str:
    if not os.path.lexists(disk):
        return ""
    try:
        if os.path.islink(disk):
            os.unlink(disk)
        else:
            os.unlink(disk)
    except OSError as exc:
        return "failed to remove partial disk (%s)" % type(exc).__name__
    return ""


def step_install(name: str, fw_pair: tuple[str, str], kit: str, out: str,
                 timeout: int, proof: str, mem_mb: int, *,
                 iso_subdir: str = "f", tag: str = "install",
                 seed_image: str = "") -> tuple[str | None, dict]:
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,32}", iso_subdir):
        raise ValueError("invalid iso_subdir")
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", tag):
        raise ValueError("invalid install tag")
    disk = os.path.join(out, "%s.qcow2" % name)
    if os.path.lexists(disk):
        unlink_note = _note_partial_disk(disk)
        if unlink_note:
            return None, {
                "status": "FAIL",
                "error": unlink_note,
                "checks": {"install completed rc 0": False},
            }
    try:
        run_cmd(
            [QEMU_IMG, "create", "-q", "-f", "qcow2", disk, "40G"],
            check=True,
            timeout=QEMU_IMG_CREATE_TIMEOUT,
        )
    except subprocess.TimeoutExpired:
        err = "qemu-img create timed out after %ds" % QEMU_IMG_CREATE_TIMEOUT
        extra = _note_partial_disk(disk)
        if extra:
            err = err + "; " + extra
        return None, {
            "status": "FAIL",
            "error": err,
            "checks": {"install completed rc 0": False},
        }
    except (RuntimeError, OSError) as exc:
        err = "qemu-img create failed: %s" % type(exc).__name__
        extra = _note_partial_disk(disk)
        if extra:
            err = err + "; " + extra
        return None, {
            "status": "FAIL",
            "error": err,
            "checks": {"install completed rc 0": False},
        }
    boot_dir = os.path.join(kit, "boot", iso_subdir)
    with open(os.path.join(boot_dir, "cmdline.txt"), "r", encoding="utf-8") as fh:
        cmdline = fh.read().strip() + " console=ttyS0,115200 console=tty0 avalonos.testseed=1"
    iso = os.path.join(kit, "iso", iso_subdir, "AvalonOS-netinst-x86_64-TEST.iso")
    extra = [
        "-drive", "file=%s,media=cdrom,readonly=on,if=none,id=cd0" % iso,
        "-device", "ide-cd,drive=cd0,bus=ide.1",
        "-kernel", os.path.join(boot_dir, "vmlinuz"),
        "-initrd", os.path.join(boot_dir, "initrd.img"),
        "-append", cmdline,
        "-no-reboot",
    ]
    try:
        make_proof(proof, out)
    except subprocess.TimeoutExpired:
        return None, {
            "status": "FAIL",
            "error": "proof image setup timed out",
            "checks": {"install completed rc 0": False},
        }
    vm = VM(name, fw_pair, disk, out, tag, extra, proof, kit, mem_mb)
    log("%s: installing from iso/%s (timeout %ds)" % (name, iso_subdir, timeout))
    vm.start()
    pair: tuple[str | None, dict]
    try:
        rc = vm.wait_exit(timeout)
        if rc is None:
            pair = (None, {
                "status": "FAIL",
                "error": "install timed out after %ds" % timeout,
                "checks": {"install completed rc 0": False},
            })
        elif rc != 0:
            pair = (None, {
                "status": "FAIL",
                "error": "qemu install exited with rc=%d (see qemu-%s.out)" % (rc, tag),
                "checks": {"install completed rc 0": False},
            })
        else:
            try:
                inst_checks, inst_err = verify_installed_disk(disk, out)
            except Exception:
                inst_checks = {
                    "post sections completed": False,
                    "hardening marker present": False,
                }
                inst_err = "installed disk: verification failed"
            merged = {"install completed rc 0": True}
            merged.update(inst_checks)
            if inst_err or not all(merged.values()):
                pair = (None, {
                    "status": "FAIL",
                    "error": inst_err or "installed disk: verification failed",
                    "checks": merged,
                })
            else:
                pair = (disk, {
                    "status": "PASS",
                    "checks": merged,
                })
    finally:
        vm.stop()
    shred_note = retire_proof_image(proof)
    if shred_note:
        _disk_out, res = pair
        res = dict(res)
        res["status"] = "FAIL"
        prev = res.get("error", "")
        res["error"] = (prev + "; " + shred_note).strip("; ") if prev else shred_note
        checks = dict(res.get("checks") or {})
        checks["proof image shredded"] = False
        res["checks"] = checks
        return None, res
    return pair


def step_boot_and_check(name: str, fw_pair: tuple[str, str], disk: str, kit: str,
                        out: str, tag: str, user: str, pw: str, proof: str,
                        mem_mb: int, boot_wait: int, *, first_boot: bool = True,
                        expect_kernel_vr: str | None = None,
                        seed_image: str = "") -> dict:
    make_proof(proof, out)
    vm = VM(name, fw_pair, disk, out, tag, [], proof, kit, mem_mb)
    vm.start()
    log("%s: booting (%s); waiting %ds" % (name, tag, boot_wait))
    time.sleep(boot_wait)
    try:
        vm.shot(os.path.join(out, "screen-%s-before-login.png" % tag))
        if first_boot:
            firstboot_tui(vm, user, pw, tz=True)
            vm.shot(os.path.join(out, "screen-%s-greeter-after-firstboot.png" % tag))
        vt2_login(vm, user, pw, auth_sudo=True)
        screen(vm)
        got, err_msg = run_guest(vm, proof, "collect.sh", "COLLECT.done", 300)
        vm.combo("ctrl", "alt", "f1")
        time.sleep(6)
        shot_ok = vm.shot(os.path.join(out, "greeter-%s.png" % tag))
        try:
            live_ev = read_proof(proof, "EVIDENCE.txt") or ""
        except ProofImageInconsistent:
            log("EVIDENCE.txt transiently unreadable while the guest is up; rereading after poweroff")
            live_ev = ""
        live_checks = evaluate_boot_evidence(live_ev, got, shot_ok, expect_kernel_vr=expect_kernel_vr)
        if not all(live_checks.values()):
            screen(vm)
        vm.powerdown(90)
        if vm.alive():
            log("powerdown left the VM running; stopping before the final proof read")
            vm.stop()
        ev, leaked = scrub_guest_text(read_proof_final(proof, "EVIDENCE.txt"), pw)
        checks = evaluate_boot_evidence(ev, got, shot_ok, expect_kernel_vr=expect_kernel_vr)
        if leaked:
            checks = dict(checks)
            checks["guest text has no password"] = False
            err_msg = note_guest_leak(err_msg, True)
        note = ("FAIL: %s" % mask_secret(err_msg, pw)) if err_msg else ""
        write_evidence_file(os.path.join(out, "evidence-%s.txt" % tag), ev, checks, note=note)
        shred_note = retire_proof_image(proof)
        ok = all(checks.values()) and not shred_note
        res: dict = {"status": "PASS" if ok else "FAIL", "checks": checks}
        if shred_note:
            res["error"] = shred_note
            res["checks"] = dict(checks)
            res["checks"]["proof image shredded"] = False
        elif not ok and err_msg:
            res["error"] = mask_secret(err_msg, pw)
        return res
    except Exception:
        lock_credentials_on_exception(vm)
        screen(vm)
        raise
    finally:
        vm.stop()


def step_update_all(name: str, fw_pair: tuple[str, str], disk: str, kit: str,
                    out: str, user: str, pw: str, proof: str,
                    mem_mb: int, boot_wait: int, seed_image: str = "") -> dict:
    """Prove Software Center 'Update all' on a throwaway copy of the fresh-booted disk."""
    tag = "update-all"
    copy_disk = os.path.join(out, "update-all-fresh.qcow2")
    src_vars = os.path.join(out, "%s-VARS.fd" % name)
    copy_vm_name = "update-all"
    copy_vars = os.path.join(out, "%s-VARS.fd" % copy_vm_name)

    prompt_shot_ok = False
    final_shot_ok = False
    got = False
    proof_ready = False
    err_msg = ""
    prompt_notes: list[str] = []
    cleanup_failures: list[str] = []
    vm: VM | None = None
    try:
        for stale_path in (copy_disk, copy_vars):
            if os.path.lexists(stale_path):
                os.unlink(stale_path)

        log("%s: copying fresh disk to throwaway %s" % (name, os.path.basename(copy_disk)))
        try:
            run_cmd(
                [QEMU_IMG, "convert", "-O", "qcow2", disk, copy_disk],
                check=True,
                timeout=UPDATEALL_CONVERT_TIMEOUT,
            )
        except subprocess.TimeoutExpired:
            err_msg = "qemu-img convert timed out after %ds" % UPDATEALL_CONVERT_TIMEOUT
        except RuntimeError as exc:
            err_msg = "qemu-img convert failed: %s" % exc

        if not err_msg:
            if os.path.isfile(src_vars):
                shutil.copyfile(src_vars, copy_vars)

            make_proof(proof, out)
            proof_ready = True
            write_proof_secret_files(proof, pw)
            # -no-reboot guarantees any unexpected automatic reboot exits QEMU early.
            vm = VM(copy_vm_name, fw_pair, copy_disk, out, tag, ["-no-reboot"], proof, kit, mem_mb)
            vm.start()
            log("%s: booting throwaway copy (%s); waiting %ds" % (name, tag, boot_wait))
            time.sleep(boot_wait)

            vt2_login(vm, user, pw, auth_sudo=True)
            screen(vm)

            got_tls, err_tls = run_guest(vm, proof, "tls.sh", "TLS.done", 300)
            if not got_tls:
                err_msg = "TLS setup failed: " + err_tls
            else:
                sudo_auth_vt(vm, pw)
                vm.line("sudo bash /mnt/aosproof/updateall-pre.sh")
                screen(vm)
                got_pre, err_pre = wait_done(vm, proof, "UA_PRE.done", 300)
                if not got_pre:
                    err_msg = "update-all pre-check failed: " + err_pre
                else:
                    stock_rc = parse_rc(read_proof(proof, "UA_STOCK_SCAN.rc") or "", "scan_rc")
                    if stock_rc not in (0, 1):
                        err_msg = "initial stock dnf-config-scan failed closed (scan_rc=%s)" % stock_rc
                    else:
                        got_plan, err_plan, _, plan_prompt_seen = run_guest_pkexec(
                            vm, proof, "updateall-plan.sh", "UA_PLAN.done", 900,
                            prompt_png=os.path.join(out, "pkexec-prompt-update-all-plan.png"),
                        )
                        if not plan_prompt_seen:
                            prompt_notes.append("NOTE: no verified polkit prompt detected for UA_PLAN")
                        if not got_plan:
                            err_msg = "update-all-plan failed: " + err_plan
                        else:
                            plan_rc_text = read_proof(proof, "UA_PLAN.rc") or ""
                            plan_out_text = read_proof(proof, "UA_PLAN.out") or ""
                            if is_empty_updateall_plan(plan_rc_text, plan_out_text):
                                log("%s: update-all plan is empty; creating test-only available update and re-planning" % name)
                                sudo_auth_vt(vm, pw)
                                vm.line("sudo bash /mnt/aosproof/updateall-remediate.sh")
                                screen(vm)
                                got_rem, err_rem = wait_done(vm, proof, "UA_REMED.done", UPDATEALL_REMED_HOST_TIMEOUT)
                                if not got_rem:
                                    err_msg = "empty-plan remediation failed: " + err_rem
                                else:
                                    got_replan, err_replan, _, replan_prompt_seen = run_guest_pkexec(
                                        vm, proof, "updateall-replan.sh", "UA_REPLAN.done", 900,
                                    )
                                    if not replan_prompt_seen:
                                        prompt_notes.append("NOTE: no verified polkit prompt detected for UA_REPLAN")
                                    if not got_replan:
                                        err_msg = "update-all re-plan failed: " + err_replan

                        if not err_msg:
                            sudo_auth_vt(vm, pw)
                            vm.line("sudo bash /mnt/aosproof/updateall-prep-apply.sh")
                            screen(vm)
                            got_prep, err_prep = wait_done(vm, proof, "UA_PREP_APPLY.done", 300)
                            if not got_prep:
                                err_msg = "update-all prepare-apply failed: " + err_prep
                            else:
                                extract_rc = parse_rc(read_proof(proof, "UA_PLAN_EXTRACT.rc") or "", "extract_rc")
                                if extract_rc == 0:
                                    got_apply, err_apply, prompt_shot_ok, apply_prompt_seen = run_guest_pkexec(
                                        vm, proof, "updateall-apply.sh", "UA_APPLY.done", 1800,
                                        prompt_png=os.path.join(out, "pkexec-prompt-update-all.png"),
                                    )
                                    if not apply_prompt_seen:
                                        prompt_notes.append("NOTE: no verified polkit prompt detected for UA_APPLY")
                                    if not got_apply:
                                        err_msg = "update-all apply failed: " + err_apply
                                else:
                                    err_msg = "update-all plan was invalid or empty (extract_rc=%s)" % extract_rc

                if vm.alive():
                    err_msg, collect_started = begin_post_check(
                        vm, pw, "sudo bash /mnt/aosproof/updateall-collect.sh", err_msg,
                    )
                    if collect_started:
                        screen(vm)
                        got, err_col = wait_done(vm, proof, "UPDATE_ALL.done", 300)
                        if not got and not err_msg:
                            err_msg = "update-all evidence collection failed: " + err_col
                    else:
                        screen(vm)
                    if vm.alive():
                        time.sleep(2)
                        final_shot_ok = vm.shot(os.path.join(out, "final-update-all.png"))
            if vm.alive():
                vm.powerdown(90)
    except Exception as exc:
        lock_credentials_on_exception(vm)
        if vm is not None:
            try:
                screen(vm)
            except Exception:
                pass
        safe_exc = mask_secret("exception: %r" % (exc,), pw)
        log("update_all: FAIL (%s)" % safe_exc, pw)
        err_msg = (err_msg + "; " + safe_exc) if err_msg else safe_exc
    finally:
        if vm is not None:
            try:
                vm.stop()
            except Exception as exc:
                cleanup_failures.append("vm.stop (%s)" % type(exc).__name__)
                log("FAIL: failed to stop throwaway VM: %s" % type(exc).__name__)
        if proof_ready:
            cleanup_failures.extend(remove_proof_secret_files(proof))
        for temp_path in (copy_disk, copy_vars):
            try:
                if os.path.lexists(temp_path):
                    os.unlink(temp_path)
            except OSError as exc:
                artifact = os.path.basename(temp_path)
                cleanup_failures.append("%s (%s)" % (artifact, type(exc).__name__))
                log("FAIL: failed to remove throwaway %s: %s" % (artifact, type(exc).__name__))

    cleanup_ok = not cleanup_failures
    if cleanup_failures:
        cleanup_err = "failed to remove throwaway artifact(s): " + ", ".join(cleanup_failures)
        err_msg = (err_msg + "; " + cleanup_err) if err_msg else cleanup_err

    ev = ""
    if proof_ready:
        try:
            ev, leaked = scrub_guest_text(read_proof_final(proof, "UPDATE_ALL.txt"), pw)
            if leaked:
                err_msg = note_guest_leak(err_msg, True)
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
            read_err = "failed to read UPDATE_ALL.txt: %s" % type(exc).__name__
            err_msg = (err_msg + "; " + read_err) if err_msg else read_err
    checks = evaluate_updateall_evidence(
        ev, got, prompt_shot_ok, final_shot_ok, cleanup_ok=cleanup_ok,
    )
    sec = parse_sections(ev)
    notes: list[str] = []
    if sec.get("fixture", "").strip() == UPDATEALL_FIXTURE_HEADER:
        notes.append(UPDATEALL_FIXTURE_HEADER)
    remediation_val = sec.get("remediation", "").strip()
    if remediation_val and remediation_val != "none":
        notes.append(remediation_val)
    notes.extend(prompt_notes)
    if err_msg:
        notes.append("FAIL: %s" % mask_secret(err_msg, pw))
    write_evidence_file(
        os.path.join(out, "evidence-update-all.txt"),
        ev,
        checks,
        note="\n".join(notes),
    )
    ok = all(checks.values()) and not err_msg
    res: dict = {"status": "PASS" if ok else "FAIL", "checks": checks}
    shred_note = retire_proof_image(proof)
    if shred_note:
        err_msg = (err_msg + "; " + shred_note) if err_msg else shred_note
        ok = False
        res["status"] = "FAIL"
        res["error"] = mask_secret(err_msg, pw)
        res["checks"] = dict(checks)
        res["checks"]["proof image shredded"] = False
    elif not ok and err_msg:
        res["error"] = mask_secret(err_msg, pw)
    return res


def step_prep_downgrade(name: str, fw_pair: tuple[str, str], disk: str, kit: str,
                        out: str, label: str, user: str, pw: str, proof: str,
                        mem_mb: int, boot_wait: int, *, install_619: bool,
                        seed_image: str = "") -> dict:
    """Manual setup step (not part of the automatic proof): boot into 6.19 and remove 7.3.9."""
    # Boot A: install 6.19 (if requested), set default to 6.19, manual reboot.
    tag_a = "prep-%s-set619" % label
    make_proof(proof, out)
    vm_a = VM(name, fw_pair, disk, out, tag_a, ["-no-reboot"], proof, kit, mem_mb)
    vm_a.start()
    log("%s: PREP (%s) boot A; waiting %ds" % (name, label, boot_wait))
    time.sleep(boot_wait)
    try:
        vt2_login(vm_a, user, pw, auth_sudo=True)
        screen(vm_a)
        got_tls, err_a = run_guest(vm_a, proof, "tls.sh", "TLS.done", 300)
        got_a = False
        rc_a = None
        if got_tls:
            # The proof disk is already mounted by the TLS step.
            script_a = "prep-a-install.sh" if install_619 else "prep-a-existing.sh"
            vm_a.line("sudo bash /mnt/aosproof/%s" % script_a)
            screen(vm_a)
            got_a, err_a = wait_done(vm_a, proof, "PREP_A.done", 1800 if install_619 else 600)
        if got_a and all(evaluate_prep_a(read_proof(proof, "PREP_A.txt") or "", 0, require_rebaseline=not install_619).values()):
            sudo_auth_vt(vm_a, pw)
            vm_a.line("sudo systemctl reboot")
            rc_a = vm_a.wait_exit(300)
        if not got_a or rc_a != 0:
            screen(vm_a)
    except Exception:
        lock_credentials_on_exception(vm_a)
        screen(vm_a)
        raise
    finally:
        vm_a.stop()
    ev_a, leaked_a = scrub_guest_text(read_proof_final(proof, "PREP_A.txt"), pw)
    checks_a = evaluate_prep_a(ev_a, rc_a, require_rebaseline=not install_619)
    if leaked_a:
        checks_a = dict(checks_a)
        checks_a["guest text has no password"] = False
        err_a = note_guest_leak(err_a, True)
    serial_a = "" if got_a else format_serial_console_diag(vm_a.ser, pw)
    write_evidence_file(
        os.path.join(out, "evidence-%s.txt" % tag_a),
        ev_a,
        checks_a,
        note="NOTE: PREP manual setup (not part of automatic proof)" + (("; FAIL: " + mask_secret(err_a, pw)) if err_a else ""),
        extra_diag=serial_a,
    )
    shred_a = retire_proof_image(proof)
    if not all(checks_a.values()) or shred_a:
        fail = {
            "status": "FAIL",
            "note": "manual setup (not part of automatic proof)",
            "error": mask_secret(err_a, pw) or "PREP boot A failed (see evidence-%s.txt)" % tag_a,
            "checks": checks_a,
        }
        if shred_a:
            fail["error"] = (fail["error"] + "; " + shred_a).strip("; ")
            fail["checks"] = dict(checks_a)
            fail["checks"]["proof image shredded"] = False
        return fail

    # Boot B: verify running 6.19, remove non-running 7.3.9, verify baseline rc=0, poweroff.
    tag_b = "prep-%s-remove738" % label
    make_proof(proof, out)
    vm_b = VM(name, fw_pair, disk, out, tag_b, ["-no-reboot"], proof, kit, mem_mb)
    vm_b.start()
    log("%s: PREP (%s) boot B; waiting %ds" % (name, label, boot_wait))
    time.sleep(boot_wait)
    try:
        vt2_login(vm_b, user, pw, auth_sudo=True)
        screen(vm_b)
        got_b, err_b = run_guest(vm_b, proof, "prep-b.sh", "PREP_B.done", 900)
        rc_b = None
        if got_b and all(evaluate_prep_b(read_proof(proof, "PREP_B.txt") or "", 0).values()):
            sudo_auth_vt(vm_b, pw)
            vm_b.line("sudo systemctl poweroff")
            rc_b = vm_b.wait_exit(300)
        if not got_b or rc_b != 0:
            screen(vm_b)
    except Exception:
        lock_credentials_on_exception(vm_b)
        screen(vm_b)
        raise
    finally:
        vm_b.stop()
    ev_b, leaked_b = scrub_guest_text(read_proof_final(proof, "PREP_B.txt"), pw)
    checks_b = evaluate_prep_b(ev_b, rc_b)
    if leaked_b:
        checks_b = dict(checks_b)
        checks_b["guest text has no password"] = False
        err_b = note_guest_leak(err_b, True)
    serial_b = format_serial_console_diag(vm_b.ser, pw)
    write_evidence_file(
        os.path.join(out, "evidence-%s.txt" % tag_b),
        ev_b,
        checks_b,
        note="NOTE: PREP manual setup (not part of automatic proof)" + (("; FAIL: " + mask_secret(err_b, pw)) if err_b else ""),
        extra_diag=serial_b,
    )
    shred_b = retire_proof_image(proof)
    combined = {}
    for k, v in checks_a.items():
        combined["bootA: " + k] = v
    for k, v in checks_b.items():
        combined["bootB: " + k] = v
    ok = all(combined.values()) and not shred_b
    res: dict = {
        "status": "PASS" if ok else "FAIL",
        "note": "manual setup (not part of automatic proof)",
        "checks": combined,
    }
    if shred_b:
        res["error"] = shred_b
        res["checks"] = dict(combined)
        res["checks"]["proof image shredded"] = False
    elif not ok:
        res["error"] = mask_secret(err_b, pw) or "PREP boot B failed (see evidence-%s.txt)" % tag_b
    return res


def step_autoupdate_mode(name: str, fw_pair: tuple[str, str], disk: str, kit: str,
                         out: str, mode: str, user: str, pw: str, proof: str,
                         mem_mb: int, boot_wait: int, seed_image: str = "") -> dict:
    """Enable mode through polkit (admin auth), run avalonos-autoupdate.service, prove no auto-reboot, then manually reboot."""
    tag = "autoupdate-%s" % mode
    make_proof(proof, out)
    # -no-reboot guarantees any unexpected automatic reboot exits QEMU early
    # (caught by wait_done) AND lets our manual 'sudo systemctl reboot' exit
    # cleanly so post-reboot boot_and_check can acquire disk.qcow2 safely.
    vm = VM(name, fw_pair, disk, out, tag, ["-no-reboot"], proof, kit, mem_mb)
    vm.start()
    log("%s: booting for mode '%s'; waiting %ds" % (name, mode, boot_wait))
    time.sleep(boot_wait)
    pkexec_shot_ok = False
    got = False
    err_msg = ""
    reboot_exit_rc: int | None = None
    try:
        # Log in on VT2 without priming sudo yet so the VT2 screen stays clean
        # before the pkexec prompt screenshot.
        vt2_login(vm, user, pw, auth_sudo=False)
        screen(vm)
        sudo_auth_vt(vm, pw)
        pre_ok, pre_error = run_guest(vm, proof, "mode-pre.sh", "MODE_PRE.done", 300)
        if not pre_ok:
            raise RuntimeError("pre-call snapshot failed: " + pre_error)
        vm.line("clear")
        time.sleep(1)

        # Exact protocol verified from rust/sc-helper/src/bin/sc-autoupdate.rs
        # and rust/software-center/src/helper_client.rs:
        #   argv[1] = "autoupdate-set"
        #   stdin   = '{"mode":"security"}' or '{"mode":"all"}'
        pkexec_cmd = (
            "printf '%%s' '{\"mode\":\"%s\"}' | /usr/bin/pkexec %s autoupdate-set "
            "> /tmp/pkexec-%s.out 2>/tmp/pkexec-%s.err; echo $? > /tmp/pkexec-%s.rc"
            % (mode, SC_AUTOUPDATE_BIN, mode, mode, mode)
        )
        vm.line(pkexec_cmd)
        time.sleep(5)

        # Screenshot the visible pkttyagent admin-auth prompt BEFORE typing pw.
        prompt_png = os.path.join(out, "pkexec-prompt-%s.png" % mode)
        pkexec_shot_ok = vm.shot(prompt_png)
        vm.line_secret(pw)
        time.sleep(8)

        # Now authenticate sudo (echo disabled) and run the unattended service proof script.
        sudo_auth_vt(vm, pw)
        got, err_msg = run_guest(vm, proof, "mode-%s.sh" % mode, "AUTOUPDATE.done", 1800)
        preliminary = evaluate_mode_evidence(mode, read_proof(proof, "AUTOUPDATE.txt") or "", got, pkexec_shot_ok, 0)
        if got and all(preliminary.values()) and vm.alive():
            # Manual reboot typed by the driver (refresh sudo first in case the
            # update took longer than the 15-minute sudo timestamp_timeout).
            log("%s: mode '%s' unattended check finished; issuing manual reboot" % (name, mode))
            sudo_auth_vt(vm, pw)
            vm.line("sudo systemctl reboot")
            reboot_exit_rc = vm.wait_exit(300)
            if reboot_exit_rc is None:
                err_msg = "timed out waiting for manual reboot to exit VM"
        if not got or reboot_exit_rc != 0:
            screen(vm)
    except Exception:
        lock_credentials_on_exception(vm)
        screen(vm)
        raise
    finally:
        vm.stop()

    ev, leaked = scrub_guest_text(read_proof_final(proof, "AUTOUPDATE.txt"), pw)
    checks = evaluate_mode_evidence(mode, ev, got, pkexec_shot_ok, reboot_exit_rc)
    if leaked:
        checks = dict(checks)
        checks["guest text has no password"] = False
        err_msg = note_guest_leak(err_msg, True)
    note = ("FAIL: %s" % mask_secret(err_msg, pw)) if err_msg else ""
    write_evidence_file(os.path.join(out, "evidence-%s.txt" % tag), ev, checks, note=note)
    shred_note = retire_proof_image(proof)
    ok = all(checks.values()) and not shred_note
    res: dict = {"status": "PASS" if ok else "FAIL", "checks": checks}
    if shred_note:
        res["error"] = shred_note
        res["checks"] = dict(checks)
        res["checks"]["proof image shredded"] = False
    elif not ok and err_msg:
        res["error"] = mask_secret(err_msg, pw)
    return res


def step_upgraded_040(
    fw_pair: tuple[str, str],
    kit: str,
    out: str,
    install_timeout: int,
    user: str,
    pw: str,
    mem_mb: int,
    boot_wait: int,
    seed_image: str = "",
    held_pkg: str | None = None,
    held_old_version: str = DEFAULT_U040_HELD_OLD_VERSION,
    u040_diag: bool = False,
) -> dict:
    """Separate VM proof: install 0.4.0 TEST ISO, CLI upgrade to 0.4.5-b, verify Software Center UI & libdnf5 perms."""
    held = validate_u040_held_pkg(held_pkg)
    old_ver = validate_u040_held_old_version(held_old_version)
    vm_name = "upgraded-040-uefi"
    proof_040 = os.path.join(out, "proof-upgraded-040.img")
    combined_checks: dict[str, bool] = {}

    # Phase 1: Install 0.4.0 TEST ISO onto a separate UEFI VM disk.
    disk, inst_res = step_install(
        vm_name, fw_pair, kit, out, install_timeout, proof_040, mem_mb,
        iso_subdir="v040", tag="upgraded-040-install", seed_image=seed_image,
    )
    for k, v in inst_res.get("checks", {}).items():
        combined_checks["install: " + k] = v
    if disk is None or inst_res.get("status") != "PASS":
        res = {
            "status": "FAIL",
            "error": inst_res.get("error", "0.4.0 install failed"),
            "checks": combined_checks,
        }
        write_step_verdict(out, "upgraded_040", res)
        return res

    # Phase 2: First boot on 0.4.0, enable 0.4.5-b test repo, CLI upgrade avalonos* (excluding held pkg), reboot.
    tag_upg = "upgraded-040-upgrade"
    make_proof(proof_040, out, u040_held_pkg=held)
    vm_upg = VM(vm_name, fw_pair, disk, out, tag_upg, ["-no-reboot"], proof_040, kit, mem_mb)
    vm_upg.start()
    log("%s: booting 0.4.0 first boot for CLI upgrade; waiting %ds" % (vm_name, boot_wait))
    time.sleep(boot_wait)
    got_upg = False
    err_upg = ""
    reboot_rc: int | None = None
    try:
        firstboot_tui(vm_upg, user, pw, tz=True)
        vm_upg.shot(os.path.join(out, "greeter-upgraded-040-before.png"))
        vt2_login(vm_upg, user, pw, auth_sudo=True)
        screen(vm_upg)
        got_tls, err_tls = run_guest(vm_upg, proof_040, "tls.sh", "TLS.done", 300)
        if not got_tls:
            err_upg = "TLS setup failed: " + err_tls
        else:
            sudo_auth_vt(vm_upg, pw)
            vm_upg.line("sudo bash /mnt/aosproof/u040-upgrade.sh")
            screen(vm_upg)
            got_upg, err_upg = wait_done(vm_upg, proof_040, "UPG_UPGRADE.done", 1800)
            if got_upg and all(evaluate_upgraded_040_upgrade(
                read_proof(proof_040, "UPG_UPGRADE.txt") or "", 0,
                held_pkg=held, held_old_version=old_ver,
            ).values()):
                sudo_auth_vt(vm_upg, pw)
                vm_upg.line("sudo systemctl reboot")
                reboot_rc = vm_upg.wait_exit(300)
                if reboot_rc is None:
                    err_upg = "timed out waiting for upgraded 0.4.0 VM reboot"
        if not got_upg or reboot_rc != 0:
            screen(vm_upg)
    except Exception:
        lock_credentials_on_exception(vm_upg)
        screen(vm_upg)
        raise
    finally:
        vm_upg.stop()

    ev_upg, leaked_upg = scrub_guest_text(read_proof_final(proof_040, "UPG_UPGRADE.txt"), pw)
    upg_checks = evaluate_upgraded_040_upgrade(
        ev_upg, reboot_rc, held_pkg=held, held_old_version=old_ver,
    )
    if leaked_upg:
        upg_checks = dict(upg_checks)
        upg_checks["guest text has no password"] = False
        err_upg = note_guest_leak(err_upg, True)
    write_evidence_file(
        os.path.join(out, "evidence-%s.txt" % tag_upg),
        ev_upg,
        upg_checks,
        note=("FAIL: " + mask_secret(err_upg, pw)) if err_upg else "",
        extra_diag="" if got_upg else format_serial_console_diag(vm_upg.ser, pw),
    )
    for k, v in upg_checks.items():
        combined_checks["upgrade: " + k] = v
    shred_upg = retire_proof_image(proof_040)
    if shred_upg:
        combined_checks["proof image shredded"] = False
    if not all(upg_checks.values()) or shred_upg:
        err = mask_secret(err_upg, pw) or (
            "0.4.0 -> 0.4.5-b CLI upgrade failed (see evidence-%s.txt)" % tag_upg
        )
        if shred_upg:
            err = (err + "; " + shred_upg).strip("; ")
        res = {
            "status": "FAIL",
            "error": err,
            "checks": combined_checks,
        }
        write_step_verdict(out, "upgraded_040", res)
        return res

    # Phase 3: Post-upgrade boot, Software Center UI Updates parity + Update all + libdnf5 perms.
    tag_sc = "upgraded-040-sc"
    stage_pngs = {stage: os.path.join(out, fname) for stage, fname in U040_SC_STAGE_PNGS.items()}
    stage_pngs["polkit_list_post"] = os.path.join(out, "upgraded-040-polkit-list-post.png")
    shots: dict[str, bool] = {stage: False for stage in stage_pngs}
    got_post = False
    err_msg = ""
    cleanup_failures: list[str] = []
    proof_ready = False
    vm_sc: VM | None = None
    try:
        make_proof(proof_040, out, u040_held_pkg=held)
        proof_ready = True
        write_proof_secret_files(proof_040, pw, U040_PW_FILES)
        vm_sc = VM(vm_name, fw_pair, disk, out, tag_sc, ["-no-reboot"], proof_040, kit, mem_mb)
        vm_sc.start()
        log("%s: booting upgraded 0.4.5-b VM for Software Center proof; waiting %ds" % (vm_name, boot_wait))
        time.sleep(boot_wait)
        vm_sc.shot(os.path.join(out, "greeter-upgraded-040-after-upgrade.png"))
        vt2_login(vm_sc, user, pw, auth_sudo=True)
        screen(vm_sc)
        got_pre, err_pre = run_guest(vm_sc, proof_040, "u040-pre.sh", "UPG_PRE.done", U040_PRE_HOST_TIMEOUT)
        if not got_pre:
            err_msg = "upgraded-040 pre-check failed: " + err_pre
        else:
            if u040_diag:
                for number in (1, 2):
                    if credentials_locked(vm_sc):
                        err_msg = (err_msg + "; " if err_msg else "") + "diag skipped: credentials locked"
                        break
                    try:
                        sudo_auth_vt(vm_sc, pw)
                        vm_sc.line("sudo bash /mnt/aosproof/u040-diag%d.sh" % number)
                        got_diag, err_diag = wait_done(vm_sc, proof_040, "UPG_DIAG%d.done" % number, U040_DIAG_HOST_TIMEOUT)
                    except Exception as exc:
                        lock_credentials(vm_sc)
                        err_msg = "upgraded-040 diag%d failed: %s; diag skipped: credentials locked" % (number, type(exc).__name__)
                        break
                    if not got_diag:
                        lock_credentials(vm_sc)
                        err_msg = "upgraded-040 diag%d failed: %s; diag skipped: credentials locked" % (number, err_diag)
                        break
            if u040_diag and credentials_locked(vm_sc):
                # rkd1 High: VT2 state is unverified after a failed diagnostic; never drive the SC UI.
                err_msg = (err_msg + "; " if err_msg else "") + "Software Center UI skipped: credentials locked"
            else:
                got_sc, err_sc, shots = run_guest_sc_ui(
                    vm_sc, proof_040, "u040-sc.sh", "UPG_SC.done", U040_SC_HOST_TIMEOUT, stage_pngs,
                )
                if not got_sc:
                    err_msg = (err_msg + "; " if err_msg else "") + "Software Center UI run failed: " + err_sc
        if vm_sc.alive():
            err_msg, post_started = begin_post_check(
                vm_sc, pw, "sudo bash /mnt/aosproof/u040-post.sh", err_msg,
            )
            if post_started:
                screen(vm_sc)
                got_post, err_post = wait_done(vm_sc, proof_040, "UPG_POST.done", U040_POST_HOST_TIMEOUT)
                if not got_post and not err_msg:
                    err_msg = "upgraded-040 post-check failed: " + err_post
            else:
                screen(vm_sc)
            if vm_sc.alive():
                vm_sc.powerdown(90)
    except Exception as exc:
        lock_credentials_on_exception(vm_sc)
        if vm_sc is not None:
            try:
                screen(vm_sc)
            except Exception:
                pass
        safe_exc = mask_secret("exception: %r" % (exc,), pw)
        log("upgraded_040: FAIL (%s)" % safe_exc, pw)
        err_msg = (err_msg + "; " + safe_exc) if err_msg else safe_exc
    finally:
        if vm_sc is not None:
            try:
                vm_sc.stop()
            except Exception as exc:
                cleanup_failures.append("vm.stop (%s)" % type(exc).__name__)
        if proof_ready:
            cleanup_failures.extend(remove_proof_secret_files(proof_040, U040_PW_FILES))

    cleanup_ok = not cleanup_failures
    if cleanup_failures:
        cerr = "failed to clean up upgraded-040 secret(s): " + ", ".join(cleanup_failures)
        err_msg = (err_msg + "; " + cerr) if err_msg else cerr

    if u040_diag:
        diag_parts: list[str] = []
        if proof_ready:
            for number in (1, 2):
                try:
                    raw_diag = read_proof_final(proof_040, "UPG_DIAG%d.txt" % number)
                    if raw_diag:
                        clean_diag, leaked_diag = scrub_guest_text(raw_diag, pw)
                        if leaked_diag:
                            err_msg = note_guest_leak(err_msg, True)
                        diag_parts.append(clean_diag)
                except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
                    err_msg = (err_msg + "; " if err_msg else "") + "failed to read diagnostic evidence: %s" % type(exc).__name__
        diag_text = "\n".join(diag_parts)
        if len(diag_text.encode("utf-8")) > MAX_EVIDENCE_BYTES:
            diag_text = diag_text.encode("utf-8")[:MAX_EVIDENCE_BYTES].decode("utf-8", errors="ignore")
        try:
            with open(os.path.join(out, "evidence-upgraded-040-diag.txt"), "w", encoding="utf-8") as fh:
                fh.write(diag_text)
        except OSError as exc:
            err_msg = (err_msg + "; " if err_msg else "") + "failed to write diagnostic evidence: %s" % type(exc).__name__

    ev_post = ""
    if proof_ready:
        try:
            raw_post = read_proof_final(proof_040, "UPG_POST.txt")
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
            rerr = "failed to read UPG_POST.txt: %s" % type(exc).__name__
            err_msg = (err_msg + "; " + rerr) if err_msg else rerr
        else:
            if not raw_post:
                try:
                    raw_post = read_proof_final(proof_040, "UPG_PRE.txt")
                except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
                    rerr = "failed to read UPG_PRE.txt: %s" % type(exc).__name__
                    err_msg = (err_msg + "; " + rerr) if err_msg else rerr
                    raw_post = None
            if raw_post:
                ev_post, leaked_post = scrub_guest_text(raw_post, pw)
                if leaked_post:
                    err_msg = note_guest_leak(err_msg, True)

    sc_checks = evaluate_upgraded_040_evidence(ev_post, got_post, shots, cleanup_ok=cleanup_ok, held_pkg=held)
    write_evidence_file(
        os.path.join(out, "evidence-upgraded-040.txt"),
        ev_post,
        sc_checks,
        note=("FAIL: " + mask_secret(err_msg, pw)) if err_msg else "",
    )
    for k, v in sc_checks.items():
        combined_checks["sc: " + k] = v
    shred_sc = retire_proof_image(proof_040) if proof_ready else ""
    if shred_sc:
        combined_checks["proof image shredded"] = False
        err_msg = (err_msg + "; " + shred_sc) if err_msg else shred_sc
    ok = all(combined_checks.values()) and not err_msg
    res = {"status": "PASS" if ok else "FAIL", "checks": combined_checks}
    if not ok and err_msg:
        res["error"] = mask_secret(err_msg, pw)
    write_step_verdict(out, "upgraded_040", res)
    return res


def step_stock_units(
    name: str,
    fw_pair: tuple[str, str],
    disk: str,
    kit: str,
    out: str,
    user: str,
    pw: str,
    proof: str,
    mem_mb: int,
    boot_wait: int,
    seed_image: str = "",
) -> dict:
    """Main-VM proof of dnf5-automatic.service / dnf-automatic.service drop-ins in off, security, and all modes."""
    tag = "stock-units"
    prompt_shots = {"off": False, "security": False, "all": False}
    final_shot_ok = False
    got = False
    err_msg = ""
    cleanup_failures: list[str] = []
    proof_ready = False
    vm: VM | None = None
    try:
        make_proof(proof, out)
        proof_ready = True
        write_proof_secret_files(proof, pw, SU_PW_FILES)
        vm = VM(name, fw_pair, disk, out, tag, ["-no-reboot"], proof, kit, mem_mb)
        vm.start()
        log("%s: booting main VM for stock-units check; waiting %ds" % (name, boot_wait))
        time.sleep(boot_wait)
        vt2_login(vm, user, pw, auth_sudo=True)
        screen(vm)
        got_prep, err_prep = run_guest(vm, proof, "su-prep.sh", "SU_PREP.done", 300)
        if not got_prep:
            err_msg = "stock-units prep failed: " + err_prep
        else:
            # Mode off: refuse stock units without running a transaction.
            got_set_off, err_set_off, prompt_shots["off"], _ = run_guest_pkexec(
                vm, proof, "su-set-off.sh", "SU_SET_OFF.done", 300,
                prompt_png=os.path.join(out, "pkexec-prompt-stock-off.png"),
            )
            if not got_set_off:
                err_msg = "stock-units set mode off failed: " + err_set_off
            else:
                sudo_auth_vt(vm, pw)
                vm.line("sudo bash /mnt/aosproof/su-run-off.sh")
                screen(vm)
                got_off, err_off = wait_done(vm, proof, "SU_RUN_OFF.done", 300)
                if not got_off:
                    err_msg = "stock-units mode off run failed: " + err_off

            # Mode security: stock unit runs through AvalonOS runner.
            if not err_msg:
                got_set_sec, err_set_sec, prompt_shots["security"], _ = run_guest_pkexec(
                    vm, proof, "su-set-sec.sh", "SU_SET_SEC.done", 300,
                    prompt_png=os.path.join(out, "pkexec-prompt-stock-security.png"),
                )
                if not got_set_sec:
                    err_msg = "stock-units set mode security failed: " + err_set_sec
                else:
                    sudo_auth_vt(vm, pw)
                    vm.line("sudo bash /mnt/aosproof/su-run-sec.sh")
                    screen(vm)
                    got_sec, err_sec = wait_done(vm, proof, "SU_RUN_SEC.done", 1800)
                    if not got_sec:
                        err_msg = "stock-units mode security run failed: " + err_sec
                    else:
                        sudo_auth_vt(vm, pw)
                        vm.line("sudo bash /mnt/aosproof/su-run-sec-dnf.sh")
                        screen(vm)
                        got_secdnf, err_secdnf = wait_done(vm, proof, "SU_RUN_SECDNF.done", 1800)
                        if not got_secdnf:
                            err_msg = "stock-units mode security dnf-automatic run failed: " + err_secdnf

            # Mode all: stock unit runs through AvalonOS runner.
            if not err_msg:
                got_set_all, err_set_all, prompt_shots["all"], _ = run_guest_pkexec(
                    vm, proof, "su-set-all.sh", "SU_SET_ALL.done", 300,
                    prompt_png=os.path.join(out, "pkexec-prompt-stock-all.png"),
                )
                if not got_set_all:
                    err_msg = "stock-units set mode all failed: " + err_set_all
                else:
                    sudo_auth_vt(vm, pw)
                    vm.line("sudo bash /mnt/aosproof/su-run-all.sh")
                    screen(vm)
                    got_all, err_all = wait_done(vm, proof, "SU_RUN_ALL.done", 1800)
                    if not got_all:
                        err_msg = "stock-units mode all run failed: " + err_all
                    else:
                        sudo_auth_vt(vm, pw)
                        vm.line("sudo bash /mnt/aosproof/su-run-all-dnf5.sh")
                        screen(vm)
                        got_alldnf5, err_alldnf5 = wait_done(vm, proof, "SU_RUN_ALLDNF5.done", 1800)
                        if not got_alldnf5:
                            err_msg = "stock-units mode all dnf5-automatic run failed: " + err_alldnf5

        if vm.alive():
            err_msg, collect_started = begin_post_check(
                vm, pw, "sudo bash /mnt/aosproof/su-collect.sh", err_msg,
            )
            if collect_started:
                screen(vm)
                got, err_col = wait_done(vm, proof, "SU_COLLECT.done", 300)
                if not got and not err_msg:
                    err_msg = "stock-units collect failed: " + err_col
            else:
                screen(vm)
            if vm.alive():
                time.sleep(2)
                final_shot_ok = vm.shot(os.path.join(out, "final-stock-units.png"))
                vm.powerdown(90)
    except Exception as exc:
        lock_credentials_on_exception(vm)
        if vm is not None:
            try:
                screen(vm)
            except Exception:
                pass
        safe_exc = mask_secret("exception: %r" % (exc,), pw)
        log("stock_units: FAIL (%s)" % safe_exc, pw)
        err_msg = (err_msg + "; " + safe_exc) if err_msg else safe_exc
    finally:
        if vm is not None:
            try:
                vm.stop()
            except Exception as exc:
                cleanup_failures.append("vm.stop (%s)" % type(exc).__name__)
        if proof_ready:
            cleanup_failures.extend(remove_proof_secret_files(proof, SU_PW_FILES))

    cleanup_ok = not cleanup_failures
    if cleanup_failures:
        cerr = "failed to clean up stock-units secret(s): " + ", ".join(cleanup_failures)
        err_msg = (err_msg + "; " + cerr) if err_msg else cerr

    ev = ""
    if proof_ready:
        try:
            ev, leaked = scrub_guest_text(read_proof_final(proof, "STOCK_UNITS.txt"), pw)
            if leaked:
                err_msg = note_guest_leak(err_msg, True)
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
            rerr = "failed to read STOCK_UNITS.txt: %s" % type(exc).__name__
            err_msg = (err_msg + "; " + rerr) if err_msg else rerr

    checks = evaluate_stock_units_evidence(
        ev, got, prompt_shots, final_shot_ok, cleanup_ok=cleanup_ok,
    )
    write_evidence_file(
        os.path.join(out, "evidence-stock-units.txt"),
        ev,
        checks,
        note=("FAIL: " + mask_secret(err_msg, pw)) if err_msg else "",
    )
    shred_note = retire_proof_image(proof) if proof_ready else ""
    if shred_note:
        checks = dict(checks)
        checks["proof image shredded"] = False
        err_msg = (err_msg + "; " + shred_note) if err_msg else shred_note
    ok = all(checks.values()) and not err_msg
    res: dict = {"status": "PASS" if ok else "FAIL", "checks": checks}
    if not ok and err_msg:
        res["error"] = mask_secret(err_msg, pw)
    write_step_verdict(out, "stock_units", res)
    return res


def step_autoupdate_avalonos_repo(
    name: str,
    fw_pair: tuple[str, str],
    disk: str,
    kit: str,
    out: str,
    user: str,
    pw: str,
    proof: str,
    mem_mb: int,
    boot_wait: int,
    repo_srv: LocalRepoServer,
    bump_repo_dir: str,
    target_pkg: str | None = None,
    seed_image: str = "",
) -> dict:
    """Throwaway fresh-disk proof: mode all upgrades bumped avalonos repo pkg + unreachable repo fails naming avalonos."""
    tag = "avalonos-repo"
    copy_disk = os.path.join(out, "avalonos-repo-fresh.qcow2")
    src_vars = os.path.join(out, "%s-VARS.fd" % name)
    copy_vm_name = "avalonos-repo"
    copy_vars = os.path.join(out, "%s-VARS.fd" % copy_vm_name)

    prompt_shot_ok = False
    final_shot_ok = False
    got = False
    proof_ready = False
    err_msg = ""
    cleanup_failures: list[str] = []
    vm: VM | None = None
    prev_repo_dir: str | None = None
    try:
        for stale_path in (copy_disk, copy_vars):
            if os.path.lexists(stale_path):
                os.unlink(stale_path)

        log("%s: copying fresh disk to throwaway %s" % (name, os.path.basename(copy_disk)))
        try:
            run_cmd(
                [QEMU_IMG, "convert", "-O", "qcow2", disk, copy_disk],
                check=True,
                timeout=UPDATEALL_CONVERT_TIMEOUT,
            )
        except subprocess.TimeoutExpired:
            err_msg = "qemu-img convert timed out after %ds" % UPDATEALL_CONVERT_TIMEOUT
        except RuntimeError as exc:
            err_msg = "qemu-img convert failed: %s" % exc

        if not err_msg:
            if os.path.isfile(src_vars):
                shutil.copyfile(src_vars, copy_vars)
            prev_repo_dir = repo_srv.set_repo_dir(bump_repo_dir)
            repo_srv.set_reachable(True)

            make_proof(proof, out)
            proof_ready = True
            write_proof_secret_files(proof, pw, AR_PW_FILES)
            if target_pkg:
                write_proof_text_file(proof, "AR_TARGET_PKG.txt", target_pkg + "\n")

            vm = VM(copy_vm_name, fw_pair, copy_disk, out, tag, ["-no-reboot"], proof, kit, mem_mb)
            vm.start()
            log("%s: booting throwaway copy (%s); waiting %ds" % (name, tag, boot_wait))
            time.sleep(boot_wait)

            vt2_login(vm, user, pw, auth_sudo=True)
            screen(vm)
            got_tls, err_tls = run_guest(vm, proof, "tls.sh", "TLS.done", 300)
            if not got_tls:
                err_msg = "TLS setup failed: " + err_tls
            else:
                sudo_auth_vt(vm, pw)
                vm.line("sudo bash /mnt/aosproof/ar-prep.sh")
                screen(vm)
                got_prep, err_prep = wait_done(vm, proof, "AR_PREP.done", 600)
                if not got_prep:
                    err_msg = "avalonos-repo prep failed: " + err_prep
                else:
                    got_set, err_set, prompt_shot_ok, _ = run_guest_pkexec(
                        vm, proof, "ar-set-all.sh", "AR_SET_ALL.done", 300,
                        prompt_png=os.path.join(out, "pkexec-prompt-avalonos-repo.png"),
                    )
                    if not got_set:
                        err_msg = "avalonos-repo set mode all failed: " + err_set
                    else:
                        sudo_auth_vt(vm, pw)
                        vm.line("sudo bash /mnt/aosproof/ar-run-ok.sh")
                        screen(vm)
                        got_ok, err_ok = wait_done(vm, proof, "AR_RUN_OK.done", 1800)
                        if not got_ok:
                            err_msg = "avalonos-repo reachable run failed: " + err_ok
                        else:
                            # Make the local avalonos repository unreachable without editing guest repo config.
                            log("%s: disabling local HTTPS repo for unreachable-repo variant" % name)
                            repo_srv.set_reachable(False)
                            try:
                                sudo_auth_vt(vm, pw)
                                vm.line("sudo bash /mnt/aosproof/ar-run-unreach.sh")
                                screen(vm)
                                got_unreach, err_unreach = wait_done(vm, proof, "AR_RUN_UNREACH.done", 600)
                                if not got_unreach:
                                    err_msg = "avalonos-repo unreachable run failed: " + err_unreach
                            finally:
                                repo_srv.set_reachable(True)

            if vm.alive():
                err_msg, collect_started = begin_post_check(
                    vm, pw, "sudo bash /mnt/aosproof/ar-collect.sh", err_msg,
                )
                if collect_started:
                    screen(vm)
                    got, err_col = wait_done(vm, proof, "AR_COLLECT.done", 300)
                    if not got and not err_msg:
                        err_msg = "avalonos-repo collect failed: " + err_col
                else:
                    screen(vm)
                if vm.alive():
                    time.sleep(2)
                    final_shot_ok = vm.shot(os.path.join(out, "final-avalonos-repo.png"))
                    vm.powerdown(90)
    except Exception as exc:
        lock_credentials_on_exception(vm)
        if vm is not None:
            try:
                screen(vm)
            except Exception:
                pass
        safe_exc = mask_secret("exception: %r" % (exc,), pw)
        log("autoupdate_avalonos_repo: FAIL (%s)" % safe_exc, pw)
        err_msg = (err_msg + "; " + safe_exc) if err_msg else safe_exc
    finally:
        repo_srv.set_reachable(True)
        if prev_repo_dir is not None:
            try:
                repo_srv.set_repo_dir(prev_repo_dir)
            except (OSError, ValueError) as exc:
                cleanup_failures.append("repo_srv.restore (%s)" % type(exc).__name__)
        if vm is not None:
            try:
                vm.stop()
            except Exception as exc:
                cleanup_failures.append("vm.stop (%s)" % type(exc).__name__)
        if proof_ready:
            cleanup_failures.extend(remove_proof_secret_files(proof, AR_PW_FILES))
        for temp_path in (copy_disk, copy_vars):
            try:
                if os.path.lexists(temp_path):
                    os.unlink(temp_path)
            except OSError as exc:
                artifact = os.path.basename(temp_path)
                cleanup_failures.append("%s (%s)" % (artifact, type(exc).__name__))
                log("FAIL: failed to remove throwaway %s: %s" % (artifact, type(exc).__name__))

    cleanup_ok = not cleanup_failures
    if cleanup_failures:
        cerr = "failed to remove throwaway artifact(s): " + ", ".join(cleanup_failures)
        err_msg = (err_msg + "; " + cerr) if err_msg else cerr

    ev = ""
    if proof_ready:
        try:
            ev, leaked = scrub_guest_text(read_proof_final(proof, "AVALONOS_REPO.txt"), pw)
            if leaked:
                err_msg = note_guest_leak(err_msg, True)
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
            rerr = "failed to read AVALONOS_REPO.txt: %s" % type(exc).__name__
            err_msg = (err_msg + "; " + rerr) if err_msg else rerr

    checks = evaluate_avalonos_repo_evidence(
        ev, got, prompt_shot_ok, final_shot_ok, cleanup_ok=cleanup_ok,
    )
    write_evidence_file(
        os.path.join(out, "evidence-avalonos-repo.txt"),
        ev,
        checks,
        note=("FAIL: " + mask_secret(err_msg, pw)) if err_msg else "",
    )
    shred_note = retire_proof_image(proof) if proof_ready else ""
    if shred_note:
        checks = dict(checks)
        checks["proof image shredded"] = False
        err_msg = (err_msg + "; " + shred_note) if err_msg else shred_note
    ok = all(checks.values()) and not err_msg
    res: dict = {"status": "PASS" if ok else "FAIL", "checks": checks}
    if not ok and err_msg:
        res["error"] = mask_secret(err_msg, pw)
    write_step_verdict(out, "autoupdate_avalonos_repo", res)
    return res


# ---------------------------------------------------------------------------
# Artifact finalization (RESULT.json, disk cleanup, SHA256SUMS)
# ---------------------------------------------------------------------------

def cleanup_qcow2_disks(out: str) -> list[str]:
    removed: list[str] = []
    for root, _, files in os.walk(out):
        for fname in sorted(files):
            if fname.endswith(".qcow2"):
                full = os.path.join(root, fname)
                os.unlink(full)
                removed.append(os.path.relpath(full, out))
    return removed


def write_sha256sums(out: str, password: str = "") -> None:
    entries: list[str] = []
    for root, _, files in os.walk(out):
        for fname in sorted(files):
            if fname.endswith((".qcow2", ".fd", ".sock", ".img", ".pw")) or fname == "SHA256SUMS":
                continue
            full = os.path.join(root, fname)
            if not os.path.isfile(full) or os.path.islink(full):
                continue
            rel = os.path.relpath(full, out)
            if password and password in rel:
                continue
            entries.append(rel)
    entries.sort()
    sums_path = os.path.join(out, "SHA256SUMS")
    with open_private_text(sums_path) as fh:
        for rel in entries:
            full = os.path.join(out, rel)
            digest = hashlib.sha256()
            with open(full, "rb") as src:
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    digest.update(chunk)
            fh.write("%s  %s\n" % (digest.hexdigest(), rel))


def resolve_default_repo_dir(kit: str) -> str:
    for candidate in (
        os.path.join(kit, "repo-autoupdate"),
        os.path.join(kit, "repo-f"),
        kit,
    ):
        if detect_repo_layout(candidate) is not None:
            return candidate
    return os.path.join(kit, "repo-f")


def resolve_default_bump_repo_dir(kit: str, repo_dir: str) -> str:
    candidate = os.path.join(kit, "repo-avalonos-bump")
    if detect_repo_layout(candidate) is not None:
        return candidate
    return repo_dir


def resolve_active_step_names(args: argparse.Namespace) -> tuple[str, ...]:
    names = list(ALL_STEP_NAMES)
    if getattr(args, "autoupdate_avalonos_repo", False):
        idx = names.index("update_all") + 1
        names.insert(idx, "autoupdate_avalonos_repo")
    if getattr(args, "stock_units", False):
        names.append("stock_units")
    if getattr(args, "upgraded_040", False):
        names.append("upgraded_040")
    return tuple(names)


def build_arg_parser(default_kit: str) -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="AvalonOS 0.4.5 headless KVM automatic-updates proof driver (no host sudo).",
    )
    ap.add_argument(
        "--out",
        default=None,
        help="Output directory for evidence, screenshots, RESULT.json, SHA256SUMS",
    )
    ap.add_argument(
        "--kit",
        default=default_kit,
        help="Kit directory containing iso/f, boot/f, seed/ (default: script directory)",
    )
    ap.add_argument(
        "--repo-dir",
        default=None,
        help="Local HTTPS repository served on 127.0.0.1:18443 (webroot with repo/44/x86_64/ or flat repo dir)",
    )
    ap.add_argument(
        "--install-timeout",
        type=int,
        default=3600,
        help="Timeout in seconds for fresh UEFI installation (default: 3600)",
    )
    ap.add_argument(
        "--keep-disks",
        action="store_true",
        help="Keep *.qcow2 VM disk images after the run instead of deleting them",
    )
    ap.add_argument(
        "--upgraded-040",
        action="store_true",
        help="Run separate 0.4.0 -> 0.4.5-b VM proof (CLI upgrade, Software Center UI Updates/Update all, libdnf5 perms)",
    )
    ap.add_argument("--u040-diag", action="store_true", help="Collect upgraded-040 cache diagnostics and run a cache permission experiment")
    ap.add_argument(
        "--stock-units",
        action="store_true",
        help="Run stock dnf5-automatic/dnf-automatic drop-in proof step on the main VM (off refusal, security/all runner)",
    )
    ap.add_argument(
        "--autoupdate-avalonos-repo",
        action="store_true",
        help="Run avalonos-repo auto-update check (mode all picks up bumped pkg + unreachable repo fails naming avalonos)",
    )
    ap.add_argument(
        "--avalonos-bump-repo-dir",
        default=None,
        help="Optional separate vmrepo directory for --autoupdate-avalonos-repo (default: <kit>/repo-avalonos-bump or --repo-dir)",
    )
    ap.add_argument(
        "--avalonos-test-pkg",
        default=None,
        help="Optional package name for --autoupdate-avalonos-repo and held back during --upgraded-040 CLI upgrade (default: avalonos-docs)",
    )
    ap.add_argument(
        "--u040-held-old-version",
        default=DEFAULT_U040_HELD_OLD_VERSION,
        help=(
            "Version the package held back during --upgraded-040 must have before and after the CLI upgrade "
            "(default: %s). Dotted numeric only, at most %d characters"
            % (DEFAULT_U040_HELD_OLD_VERSION, U040_HELD_OLD_VERSION_MAX)
        ),
    )
    return ap


def scrub_json_value(value, password: str):
    """Remove a run password from JSON-able result text before it is published."""
    if isinstance(value, str):
        return mask_secret(value, password)
    if isinstance(value, dict):
        cleaned = {}
        for key, item in value.items():
            new_key = mask_secret(key, password) if isinstance(key, str) else key
            cleaned[new_key] = scrub_json_value(item, password)
        return cleaned
    if isinstance(value, list):
        return [scrub_json_value(item, password) for item in value]
    return value


def _release_seed(seed_dir: str, seed_path: str) -> str:
    """Shred the per-run seed image. Leave it in place when shredding fails."""
    note = retire_proof_image(seed_path) if seed_path else ""
    if not note and seed_dir:
        shutil.rmtree(seed_dir, ignore_errors=True)
    return note


def main(argv: list[str] | None = None) -> int:
    raw = sys.argv[1:] if argv is None else list(argv)
    if raw and raw[0] == "--scan-only":
        return cmd_scan_only(raw[1:])
    old_umask = os.umask(0o077)
    try:
        return _run_autoupdate_proof(raw)
    finally:
        os.umask(old_umask)


def _run_autoupdate_proof(argv: list[str]) -> int:
    script_dir = os.path.dirname(os.path.abspath(__file__))
    ap = build_arg_parser(script_dir)
    args = ap.parse_args(argv)

    if args.install_timeout <= 0 or args.install_timeout > 86400:
        log("FAIL: --install-timeout must be between 1 and 86400 seconds")
        return 2

    if args.avalonos_test_pkg is not None and not RPM_NAME_RE.fullmatch(args.avalonos_test_pkg):
        log("FAIL: --avalonos-test-pkg contains invalid package name")
        return 2

    try:
        u040_held_old_version = validate_u040_held_old_version(args.u040_held_old_version)
    except ValueError:
        log(
            "FAIL: --u040-held-old-version must match ^[0-9]+(\\.[0-9]+){0,3}$ "
            "and be at most %d characters" % U040_HELD_OLD_VERSION_MAX
        )
        return 2

    try:
        mem_mb = parse_bounded_env_int("VM_MEM", DEFAULT_VM_MEM_MB, 1024, 65536)
        boot_wait = parse_bounded_env_int("VM_BOOT_WAIT", DEFAULT_BOOT_WAIT, 10, 900)
    except ValueError as exc:
        log("FAIL: %s" % exc)
        return 2

    kit = os.path.abspath(args.kit)
    out = os.path.abspath(args.out) if args.out else os.path.join(
        kit, "out-autoupdate-" + time.strftime("%Y%m%d-%H%M%S")
    )
    repo_dir = os.path.abspath(args.repo_dir) if args.repo_dir else resolve_default_repo_dir(kit)
    bump_repo_dir = (
        os.path.abspath(args.avalonos_bump_repo_dir)
        if args.avalonos_bump_repo_dir
        else resolve_default_bump_repo_dir(kit, repo_dir)
    )

    fw_pair = check_host_prereqs(
        kit,
        repo_dir,
        upgraded_040=args.upgraded_040,
        avalonos_bump_repo_dir=bump_repo_dir if args.autoupdate_avalonos_repo else None,
    )
    if fw_pair is None:
        return 2

    global _ACTIVE_SEED_IMAGE
    seed_dir = tempfile.mkdtemp(prefix="vmproof-seed-", dir="/tmp")
    os.chmod(seed_dir, 0o700)
    seed_path = ""
    out_real = os.path.realpath(out)
    seed_real = os.path.realpath(seed_dir)
    if seed_real == out_real or seed_real.startswith(out_real + os.sep):
        log("FAIL: seed directory must stay outside --out")
        _release_seed(seed_dir, seed_path)
        return 2
    try:
        pw, seed_path = prepare_run_credentials(seed_dir, user="qa")
        _ACTIVE_SEED_IMAGE = seed_path
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        log("FAIL: could not prepare run credentials")
        _ACTIVE_SEED_IMAGE = None
        _release_seed(seed_dir, seed_path)
        return 2

    try:
        os.makedirs(out, exist_ok=True)
        os.chmod(out, 0o700)
        repo_srv = make_tls_server(repo_dir, out)
        repo_srv.start()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        log("FAIL: could not start local HTTPS repository: %s" % type(exc).__name__)
        _ACTIVE_SEED_IMAGE = None
        _release_seed(seed_dir, seed_path)
        return 2
    log("serving --repo-dir (%s layout) on 127.0.0.1:%d" % (repo_srv.layout, HTTPS_PORT))

    vm_name = "autoupdate-uefi"
    user = "qa"
    proof = os.path.join(out, "proof.img")
    steps: dict[str, dict] = {}
    all_step_names = resolve_active_step_names(args)

    try:
        disk, res = step_install(
            vm_name, fw_pair, kit, out, args.install_timeout, proof, mem_mb,
            seed_image=seed_path,
        )
        steps["fresh_install"] = res
        log("fresh_install: %s" % res["status"], pw)

        if disk is not None and res["status"] == "PASS":
            res = step_boot_and_check(
                vm_name, fw_pair, disk, kit, out, "fresh", user, pw, proof,
                mem_mb, boot_wait, first_boot=True, seed_image=seed_path,
            )
            steps["fresh_boot"] = res
            log("fresh_boot: %s" % res["status"], pw)

        if disk is not None and steps.get("fresh_boot", {}).get("status") == "PASS":
            try:
                res = step_update_all(
                    vm_name, fw_pair, disk, kit, out, user, pw, proof,
                    mem_mb, boot_wait, seed_image=seed_path,
                )
            except Exception as exc:
                safe_err = mask_secret("exception: %r" % (exc,), pw)
                log("update_all: FAIL (%s)" % safe_err, pw)
                res = {"status": "FAIL", "error": safe_err, "checks": {}}
            steps["update_all"] = res
            log("update_all: %s" % res["status"], pw)

        if args.autoupdate_avalonos_repo and disk is not None and steps.get("fresh_boot", {}).get("status") == "PASS":
            try:
                res = step_autoupdate_avalonos_repo(
                    vm_name, fw_pair, disk, kit, out, user, pw, proof,
                    mem_mb, boot_wait, repo_srv, bump_repo_dir,
                    target_pkg=args.avalonos_test_pkg, seed_image=seed_path,
                )
            except Exception as exc:
                safe_err = mask_secret("exception: %r" % (exc,), pw)
                log("autoupdate_avalonos_repo: FAIL (%s)" % safe_err, pw)
                res = {"status": "FAIL", "error": safe_err, "checks": {}}
                write_step_verdict(out, "autoupdate_avalonos_repo", res)
            steps["autoupdate_avalonos_repo"] = res
            log("autoupdate_avalonos_repo: %s" % res["status"], pw)

        if disk is not None and steps.get("fresh_boot", {}).get("status") == "PASS":
            res = step_prep_downgrade(
                vm_name, fw_pair, disk, kit, out, "security", user, pw, proof,
                mem_mb, boot_wait, install_619=True, seed_image=seed_path,
            )
            steps["prep_security"] = res
            log("prep_security: %s" % res["status"], pw)

        if disk is not None and steps.get("prep_security", {}).get("status") == "PASS":
            res = step_autoupdate_mode(
                vm_name, fw_pair, disk, kit, out, "security", user, pw, proof,
                mem_mb, boot_wait, seed_image=seed_path,
            )
            steps["mode_security"] = res
            log("mode_security: %s" % res["status"], pw)

        if disk is not None and steps.get("mode_security", {}).get("status") == "PASS":
            res = step_boot_and_check(
                vm_name, fw_pair, disk, kit, out, "post-security", user, pw, proof,
                mem_mb, boot_wait, first_boot=False, expect_kernel_vr=NEW_KERNEL_VR,
                seed_image=seed_path,
            )
            steps["post_reboot_security"] = res
            log("post_reboot_security: %s" % res["status"], pw)

        if disk is not None and steps.get("post_reboot_security", {}).get("status") == "PASS":
            res = step_prep_downgrade(
                vm_name, fw_pair, disk, kit, out, "all", user, pw, proof,
                mem_mb, boot_wait, install_619=False, seed_image=seed_path,
            )
            steps["prep_all"] = res
            log("prep_all: %s" % res["status"], pw)

        if disk is not None and steps.get("prep_all", {}).get("status") == "PASS":
            res = step_autoupdate_mode(
                vm_name, fw_pair, disk, kit, out, "all", user, pw, proof,
                mem_mb, boot_wait, seed_image=seed_path,
            )
            steps["mode_all"] = res
            log("mode_all: %s" % res["status"], pw)

        if disk is not None and steps.get("mode_all", {}).get("status") == "PASS":
            res = step_boot_and_check(
                vm_name, fw_pair, disk, kit, out, "post-all", user, pw, proof,
                mem_mb, boot_wait, first_boot=False, expect_kernel_vr=NEW_KERNEL_VR,
                seed_image=seed_path,
            )
            steps["post_reboot_all"] = res
            log("post_reboot_all: %s" % res["status"], pw)

        if args.stock_units and disk is not None and steps.get("post_reboot_all", {}).get("status") == "PASS":
            try:
                res = step_stock_units(
                    vm_name, fw_pair, disk, kit, out, user, pw, proof,
                    mem_mb, boot_wait, seed_image=seed_path,
                )
            except Exception as exc:
                safe_err = mask_secret("exception: %r" % (exc,), pw)
                log("stock_units: FAIL (%s)" % safe_err, pw)
                res = {"status": "FAIL", "error": safe_err, "checks": {}}
                write_step_verdict(out, "stock_units", res)
            steps["stock_units"] = res
            log("stock_units: %s" % res["status"], pw)

        if args.upgraded_040:
            try:
                res = step_upgraded_040(
                    fw_pair, kit, out, args.install_timeout, user, pw,
                    mem_mb, boot_wait, seed_image=seed_path,
                    held_pkg=args.avalonos_test_pkg,
                    held_old_version=u040_held_old_version,
                    u040_diag=args.u040_diag,
                )
            except Exception as exc:
                safe_err = mask_secret("exception: %r" % (exc,), pw)
                log("upgraded_040: FAIL (%s)" % safe_err, pw)
                res = {"status": "FAIL", "error": safe_err, "checks": {}}
                write_step_verdict(out, "upgraded_040", res)
            steps["upgraded_040"] = res
            log("upgraded_040: %s" % res["status"], pw)

    except Exception as exc:
        safe_err = mask_secret("exception: %r" % (exc,), pw)
        log("FAIL: " + safe_err, pw)
        for name in all_step_names:
            if name not in steps:
                steps[name] = {"status": "FAIL", "error": safe_err, "checks": {}}
                break
    finally:
        repo_stop_error = ""
        try:
            repo_srv.stop()
        except Exception as exc:  # cleanup and the plaintext scan must still run (rvmwp High)
            repo_stop_error = "repo server stop failed (%s)" % type(exc).__name__
            log("FAIL: " + repo_stop_error, pw)
        for name in all_step_names:
            if name not in steps:
                steps[name] = {"status": "SKIP", "checks": {}}
        shred_errors = shred_sensitive_outputs(out)
        if repo_stop_error:
            shred_errors.append(repo_stop_error)
        seed_note = _release_seed(seed_dir, seed_path)
        _ACTIVE_SEED_IMAGE = None
        if seed_note:
            shred_errors.append(seed_note)
        if not args.keep_disks:
            try:
                removed = cleanup_qcow2_disks(out)
            except OSError as exc:
                shred_errors.append("qcow2 cleanup (%s)" % type(exc).__name__)
                removed = []
            if removed:
                log("deleted VM disks: %s" % ", ".join(removed))
        scan_res: dict = {
            "status": "PASS",
            "checks": {"no plaintext password in artifacts": True},
        }
        try:
            hits = scan_run_artifacts(out, pw)
        except (OSError, RuntimeError, ValueError) as exc:
            scan_res = {
                "status": "FAIL",
                "error": mask_secret(str(exc), pw),
                "checks": {"no plaintext password in artifacts": False},
            }
        else:
            if hits or shred_errors:
                parts: list[str] = []
                if hits:
                    parts.append(format_scan_failure(hits, pw))
                if shred_errors:
                    parts.append("failed to shred sensitive output")
                scan_res = {
                    "status": "FAIL",
                    "error": mask_secret("; ".join(parts), pw),
                    "checks": {"no plaintext password in artifacts": not bool(hits)},
                }
        proof_pass = all(steps[name]["status"] == "PASS" for name in all_step_names)
        scan_pass = scan_res["status"] == "PASS"
        steps["password_scan"] = scan_res
        ordered = {name: steps[name] for name in all_step_names}
        ordered["password_scan"] = scan_res
        result_doc = scrub_json_value(
            {"overall": "PASS" if proof_pass and scan_pass else "FAIL", "steps": ordered},
            pw,
        )
        with open_private_text(os.path.join(out, "RESULT.json")) as fh:
            json.dump(result_doc, fh, indent=2)
            fh.write("\n")
        write_sha256sums(out, pw)

    return 0 if proof_pass and scan_pass else 1


if __name__ == "__main__":
    sys.exit(main())
