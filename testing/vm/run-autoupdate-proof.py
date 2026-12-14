#!/usr/bin/env python3
"""AvalonOS 0.4.5 automatic-updates VM proof runner.

Headless QEMU/KVM proof driver (no GUI window, never uses sudo on the host)
that validates automatic updates in both 'security' and 'all' modes and proves
that automatic updates NEVER trigger an automatic reboot.

Flow (single UEFI VM, disk under --out):
  1. fresh_install + fresh_boot:
     Install from <kit>/iso/f and run boot_and_check(first_boot=True), saving
     evidence-fresh.txt and greeter-fresh.png.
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
     non-running kernel*-7.3.8-200.fc44*, verify boot-baseline rc=0, poweroff.
  4. mode_security + post_reboot_security:
     Boot, VT2 login as qa, enable mode 'security' via polkit
     (pkexec /usr/libexec/avalonos/sc-autoupdate autoupdate-set with JSON stdin),
     screenshot the pkttyagent prompt before entering the test password,
     run avalonos-autoupdate.service (against host HTTPS --repo-dir serving
     updateinfo.xml for kernel 7.3.8-200), prove kernel 7.3.8-200 is installed
     with NO automatic reboot (boot_id unchanged, list-boots unchanged,
     needs-restarting rc=1, status.json reboot_pending=true, baseline rc=0),
     then perform a manual reboot and run boot_and_check(first_boot=False).
  5. prep_all (manual setup before 'all' mode):
     Set default back to already-installed 6.19, rebaseline boot integrity via
     hardening-recovery rebaseline (after verifying diff is limited to the
     default-kernel change), manually reboot, verify 6.19, remove
     kernel*-7.3.8-200.fc44*, verify boot-baseline rc=0, poweroff.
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

<kit>/seed/pw.txt holds a throwaway password for the test user qa (test VMs
only). The password is never passed in argv, environment, scripts, or logs.
"""

from __future__ import annotations

import argparse
import hashlib
import http.server
import inspect
import json
import os
import posixpath
import re
import shutil
import socket
import ssl
import stat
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
NEW_KERNEL_VR = "7.3.8-200.fc44"
NEW_KERNEL_REMOVE_GLOB = "kernel*-7.3.8-200.fc44*"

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
DNF_CONFIG_SCAN_BIN = "/usr/libexec/avalonos/dnf-config-scan"
HARDENING_RECOVERY_BIN = "/usr/libexec/avalonos/hardening-recovery"
REBASELINE_PROMPT = "Type REBASELINE to accept: "
REBASELINE_OUTPUT_CAP = 65536
REBASELINE_TIMEOUT = 120
SERIAL_TAIL_CAP = 65536
UPDATEALL_WARN_FIXTURE_PATH = "/etc/dnf/repos.override.d/99-avalonos-proof-warn.repo"
UPDATEALL_FIXTURE_HEADER = "TEST-ONLY fixture: forced WARN finding"
UPDATEALL_POLKIT_ACTION = "org.avalonos.softwarecenter.update-all"
UPDATEALL_PW_FILES = ("UA_PLAN.pw", "UA_REPLAN.pw", "UA_APPLY.pw")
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

# Strict parsing patterns (STR02-C).
SECTION_RE = re.compile(r"^=== SECTION: ([a-z0-9_]+) ===$")
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
UNAME_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+-[A-Za-z0-9._-]+$")
RPM_NEVRA_RE = re.compile(r"^[A-Za-z0-9._+:-]+$")
ABS_PATH_RE = re.compile(r"^/[A-Za-z0-9._/-]+$")
PROOF_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
LIST_BOOTS_RE = re.compile(r"^\s*(-?\d+)\s+([0-9a-f]{32})\s+")
LIST_BOOTS_HEADER_RE = re.compile(r"^\s*IDX\s+BOOT\s+ID\b")
MAX_EVIDENCE_BYTES = 4 * 1024 * 1024
MAX_JSON_BYTES = 65536
MAX_PW_BYTES = 256
# Host poll interval while a guest marker is absent or the mounted proof image
# is transiently inconsistent. The wait itself is still bounded by the step timeout.
PROOF_POLL_SECONDS = 5
DEBUGFS_READ_TIMEOUT = 60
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


def log(msg: str, secret: str = "") -> None:
    print(time.strftime("%H:%M:%S"), mask_secret(msg, secret), flush=True)


def run_cmd(args: list[str], *, check: bool = False, capture_output: bool = False,
            text: bool = False, timeout: int | None = None) -> subprocess.CompletedProcess:
    """Execute a fixed-path host command with clean environment and checked rc (ENV03-C, ERR33-C)."""
    if not args or not args[0].startswith("/"):
        raise ValueError("host command must use a fixed absolute path")
    proc = subprocess.run(
        args,
        env=CLEAN_ENV,
        check=False,
        capture_output=capture_output,
        text=text,
        timeout=timeout,
    )
    if check and proc.returncode != 0:
        raise RuntimeError("command %s exited with rc=%d" % (args[0], proc.returncode))
    return proc


def check_host_prereqs(kit: str, repo_dir: str) -> tuple[str, str] | None:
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
    required_kit_files = (
        os.path.join(kit, "iso", "f", "AvalonOS-netinst-x86_64-TEST.iso"),
        os.path.join(kit, "boot", "f", "vmlinuz"),
        os.path.join(kit, "boot", "f", "initrd.img"),
        os.path.join(kit, "boot", "f", "cmdline.txt"),
        os.path.join(kit, "seed", "seed.img"),
        os.path.join(kit, "seed", "pw.txt"),
    )
    for path in required_kit_files:
        if not os.path.isfile(path):
            log("FAIL: missing required kit file: %s" % path)
            return None
    if detect_repo_layout(repo_dir) is None:
        log("FAIL: --repo-dir %s must contain repo/44/x86_64/repodata/repomd.xml or repodata/repomd.xml" % repo_dir)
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


def make_repo_handler(root_dir: str, layout: str):
    """Build a read-only HTTP handler serving --repo-dir on 127.0.0.1."""
    real_root = os.path.realpath(root_dir)

    class RepoHandler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=real_root, **kwargs)

        def translate_path(self, path: str) -> str:
            parsed = urllib.parse.urlsplit(path).path
            decoded = urllib.parse.unquote(parsed)
            if "\x00" in decoded or ".." in decoded.split("/"):
                return os.path.join(real_root, ".__invalid__")
            norm = posixpath.normpath(decoded)
            if not norm.startswith("/AvalonOS/repo/"):
                return os.path.join(real_root, ".__invalid__")
            norm = norm[len("/AvalonOS"):]
            if layout == "flat":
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
        self.layout = layout
        self.port = port
        handler = make_repo_handler(repo_dir, layout)

        class Server(http.server.ThreadingHTTPServer):
            allow_reuse_address = True
            daemon_threads = True

            def process_request_thread(self, request, client_address):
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

    def stop(self) -> None:
        try:
            self.srv.shutdown()
        finally:
            self.srv.server_close()


def validate_typeable(text: str, label: str, *, is_secret: bool = False) -> None:
    """Validate that every character can be sent via QMP US keymap (STR02-C, MSC41-C)."""
    for ch in text:
        if ch.isascii() and (ch.isalpha() or ch.isdigit() or ch in SHIFTED_KEYS or ch in UNSHIFTED_KEYS):
            continue
        if is_secret:
            raise ValueError("%s contains an untypeable character" % label)
        raise ValueError("%s contains untypeable character %r" % (label, ch))


def read_test_password(kit: str) -> str:
    """Read the throwaway VM password from <kit>/seed/pw.txt without logging it (MSC41-C)."""
    pw_path = os.path.join(kit, "seed", "pw.txt")
    with open(pw_path, "r", encoding="utf-8") as fh:
        pw = fh.read(MAX_PW_BYTES + 1).strip()
    if not pw or len(pw) > MAX_PW_BYTES:
        raise ValueError("seed/pw.txt must contain a non-empty password within %d bytes" % MAX_PW_BYTES)
    validate_typeable(pw, "seed/pw.txt", is_secret=True)
    return pw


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
                    check=True, capture_output=True)
            run_cmd([OPENSSL, "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                     "-nodes", "-keyout", server_key, "-out", csr,
                     "-subj", "/CN=avalonwavesoftware.github.io"], check=True, capture_output=True)
            run_cmd([OPENSSL, "x509", "-req", "-in", csr, "-CA", ca_cert, "-CAkey", ca_key,
                     "-CAcreateserial", "-out", cert, "-days", "2", "-extfile", ext],
                    check=True, capture_output=True)
            os.chmod(ca_key, 0o600)
            os.chmod(server_key, 0o600)
            return LocalRepoServer(repo_dir, HTTPS_PORT, cert, server_key)
        finally:
            os.umask(old_umask)


class VM:
    """Headless UEFI KVM virtual machine driven via QMP."""

    def __init__(self, name: str, fw_pair: tuple[str, str], disk: str, out: str,
                 tag: str, extra: list[str], proof: str, kit: str, mem_mb: int):
        self.out = out
        self.tag = tag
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
            "-drive", "file=%s,format=raw,if=none,id=seed,readonly=on" % os.path.join(kit, "seed", "seed.img"),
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
        self._log_fh = open(self.qemu_out, "w", encoding="utf-8")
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
        self.line(secret_text, secret=True)


def make_proof(path: str, out: str) -> None:
    """Create and populate the unmounted ext4 proof image before QEMU starts."""
    if os.path.exists(path):
        os.unlink(path)
    with open(path, "wb") as fh:
        fh.truncate(64 * 1024 * 1024)
    run_cmd([MKE2FS, "-q", "-t", "ext4", "-L", "AOSPROOF", path], check=True)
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
        "mode-pre.sh": wrap_guest_script("{\n" + build_mode_snapshot("before") + "} > \"$P/MODE_PRE.txt\" 2>&1\n", "MODE_PRE"),
        "mode-security.sh": wrap_guest_script(build_guest_mode_script("security"), "AUTOUPDATE"),
        "mode-all.sh": wrap_guest_script(build_guest_mode_script("all"), "AUTOUPDATE"),
        "updateall-pre.sh": wrap_guest_script(build_guest_updateall_pre_script(), "UA_PRE"),
        "updateall-plan.sh": wrap_guest_script(build_guest_updateall_plan_script("UA_PLAN"), "UA_PLAN"),
        "updateall-remediate.sh": wrap_guest_script(build_guest_updateall_remediate_script(), "UA_REMED"),
        "updateall-replan.sh": wrap_guest_script(build_guest_updateall_plan_script("UA_REPLAN"), "UA_REPLAN"),
        "updateall-prep-apply.sh": wrap_guest_script(build_guest_updateall_prepare_apply_script(), "UA_PREP_APPLY"),
        "updateall-apply.sh": wrap_guest_script(build_guest_updateall_apply_script("UA_APPLY"), "UA_APPLY"),
        "updateall-collect.sh": wrap_guest_script(build_guest_updateall_script(), "UPDATE_ALL"),
        "pkexec-pty-driver.py": build_guest_pkexec_pty_driver(),
        "rebaseline-driver.py": build_guest_rebaseline_driver(),
    }
    with tempfile.TemporaryDirectory(prefix="vmproof-") as tmp:
        for name, body in scripts.items():
            source = os.path.join(tmp, name)
            with open(source, "w", encoding="ascii") as fh:
                fh.write(body)
            # The debugfs command language does not safely quote arbitrary paths.
            if not re.fullmatch(r"[A-Za-z0-9_./-]+", source):
                raise ValueError("unsafe temporary path for debugfs")
            proc = run_cmd([DEBUGFS, "-w", "-R", "write %s /%s" % (source, name), path],
                           capture_output=True, text=True, check=True)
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
                               capture_output=True, text=True, check=True)
                if (not re.fullmatch(r"Allocated inode: [0-9]+\n", proc.stdout)
                        or not re.fullmatch(r"(?:debugfs [^\n]*\n)?", proc.stderr)):
                    raise RuntimeError("debugfs failed to write proof secret file %s" % name)
                for field, value in (("mode", "0100600"), ("uid", str(QA_UID)), ("gid", str(QA_GID))):
                    sif = run_cmd(
                        [DEBUGFS, "-w", "-R", "set_inode_field /%s %s %s" % (name, field, value), path],
                        capture_output=True, text=True, check=True,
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
                         capture_output=True, text=True, check=True)
            if "File not found by ext2_lookup" in st.stderr:
                continue
            rm_proc = run_cmd([DEBUGFS, "-w", "-R", "rm /%s" % name, path],
                              capture_output=True, text=True, check=True)
            if not re.fullmatch(r"(?:debugfs [^\n]*\n)?", rm_proc.stderr):
                raise RuntimeError("debugfs rm failed for %s" % name)
            verify = run_cmd([DEBUGFS, "-R", "stat /%s" % name, path],
                             capture_output=True, text=True, check=True)
            if "File not found by ext2_lookup" not in verify.stderr:
                raise RuntimeError("proof secret file still present after rm: %s" % name)
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
            failures.append("proof:%s (%s)" % (name, type(exc).__name__))
            log("FAIL: failed to remove proof secret %s: %s" % (name, type(exc).__name__))
    return failures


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


def wait_done(vm: VM, proof: str, marker: str, timeout: int) -> tuple[bool, str]:
    if not re.fullmatch(r"[A-Z_]+\.done", marker):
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
                screen(vm)
                return False, "invalid script markers"
            if done != "rc=0\n":
                screen(vm)
                return False, "guest script failed (" + done.strip() + ")"
            return True, ""
        if not vm.alive():
            screen(vm)
            return False, "VM exited unexpectedly before writing %s" % marker
        if not seen and now >= start_deadline:
            screen(vm)
            return False, "guest script never started"
        if now >= deadline:
            screen(vm)
            return False, "timed out after %ds waiting for %s" % (timeout, marker)
        if now >= next_shot:
            screen(vm)
            next_shot = now + 300
        time.sleep(PROOF_POLL_SECONDS)


def run_guest(vm: VM, proof: str, script: str, marker: str, timeout: int) -> tuple[bool, str]:
    if not re.fullmatch(r"[a-z0-9-]+\.sh", script):
        raise ValueError("invalid guest script name")
    vm.line("sudo mkdir -p /mnt/aosproof")
    vm.line("sudo mount -o sync -L AOSPROOF /mnt/aosproof 2>/dev/null || sudo mount -o sync /dev/disk/by-label/AOSPROOF /mnt/aosproof")
    vm.line("sudo bash /mnt/aosproof/%s" % script)
    screen(vm)
    return wait_done(vm, proof, marker, timeout)


def run_guest_pkexec(vm: VM, proof: str, script: str, marker: str,
                     timeout: int, *, prompt_png: str | None = None,
                     prompt_wait_timeout: int = UPDATEALL_HOST_PROMPT_WAIT) -> tuple[bool, str, bool, bool]:
    """Run a non-root guest script using the PTY pkexec driver on VT2; screenshot at .waiting and ack without typing pw."""
    if not re.fullmatch(r"[a-z0-9-]+\.sh", script):
        raise ValueError("invalid guest script name")
    if not re.fullmatch(r"[A-Z_]+\.done", marker):
        raise ValueError("invalid marker")
    base = marker[:-5]
    started = base + ".started"
    waiting = base + ".waiting"
    noprompt = base + ".noprompt"
    vm.line("clear")
    time.sleep(1)
    vm.line("bash /mnt/aosproof/%s" % script)
    start_deadline = time.monotonic() + 60
    while time.monotonic() < start_deadline:
        if poll_proof(proof, started) == "STARTED\n":
            break
        if not vm.alive():
            screen(vm)
            return False, "VM exited unexpectedly before starting %s" % script, False, False
        time.sleep(1)
    else:
        screen(vm)
        return False, "guest script never started", False, False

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
            screen(vm)
            return False, "VM exited unexpectedly while waiting for polkit prompt (%s)" % script, False, False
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


def firstboot_tui(vm: VM, user: str, pw: str, tz: bool = True) -> None:
    """Drive the real first-boot UI on tty1 (root stays locked; GRUB pw set)."""
    vm.combo("ctrl", "alt", "f1")
    time.sleep(3)
    if tz:
        vm.keys(["ret"])
        time.sleep(8)  # time zone: Accept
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
    vm.line("sudo -k && sudo -v")
    time.sleep(2)
    vm.line_secret(pw)
    time.sleep(3)


def vt2_login(vm: VM, user: str, pw: str, *, auth_sudo: bool = True) -> None:
    """Switch to VT2 and log in as qa (wheel), optionally priming sudo."""
    vm.combo("ctrl", "alt", "f2")
    time.sleep(4)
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


def parse_prompt_transcripts(text: str) -> dict[str, str]:
    """Parse labeled per-call transcripts from the prompt_transcript section; fail closed on duplicates."""
    if not isinstance(text, str) or len(text) > MAX_EVIDENCE_BYTES or "\x00" in text:
        return {}
    out: dict[str, list[str]] = {}
    current: str | None = None
    for raw_line in split_transcript_lines(text):
        m = TRANSCRIPT_TAG_RE.match(raw_line.strip())
        if m:
            tag = m.group(1)
            if tag in out:
                return {}
            current = tag
            out[current] = []
        elif current is not None:
            out[current].append(raw_line)
    return {k: "\n".join(v).strip() for k, v in out.items()}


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
    /usr/bin/dnf5 -y install kernel-core-6.19.10-300.fc44 kernel-modules-core-6.19.10-300.fc44 kernel-modules-6.19.10-300.fc44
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
    /usr/bin/dnf5 -y remove 'kernel*-7.3.8-200.fc44*'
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
  dnf5 history list 2>&1 | head -20 | head -c __SECTION_CAP__
  diagnostic_rc=("${PIPESTATUS[@]}")
  echo
  echo "history_list_rc=${diagnostic_rc[0]} head_rc=${diagnostic_rc[1]} cap_rc=${diagnostic_rc[2]}"
  dnf5 history info last 2>&1 | tail -200 | tail -c__SECTION_CAP__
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
        "  /usr/bin/dnf5 needs-restarting -r 2>&1\n"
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
    if not re.fullmatch(r"[A-Z_]+", marker):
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
        "        return subprocess.run(argv, env=env, capture_output=True, text=True, timeout=eff, check=False)\n"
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
        "  /usr/bin/dnf5 needs-restarting -r 2>&1\n"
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
    }
    if marker not in evidence_map:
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
        "removed 7.3.8 kernel": remove_rc == 0 and not has_kernel_vr(rpms_after, NEW_KERNEL_VR),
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
        "started on 6.19 without 7.3.8": (
            uname_before is not None
            and uname_before.startswith(OLD_KERNEL_VR)
            and not has_kernel_vr(rpms_before, NEW_KERNEL_VR)
        ),
        "symlink matches mode": symlink_target == AUTOUPDATE_TARGETS[mode],
        "timer enabled": timer_state == "enabled",
        "service rc 0": service_rc == 0,
        "kernel-core-7.3.8-200 installed": has_kernel_vr(rpms_after, NEW_KERNEL_VR),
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


def write_evidence_file(path: str, raw: str, checks: dict[str, bool], note: str = "",
                        extra_diag: str = "") -> None:
    with open(path, "w", encoding="utf-8") as fh:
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


# ---------------------------------------------------------------------------
# VM lifecycle steps
# ---------------------------------------------------------------------------

def step_install(name: str, fw_pair: tuple[str, str], kit: str, out: str,
                 timeout: int, proof: str, mem_mb: int) -> tuple[str | None, dict]:
    disk = os.path.join(out, "%s.qcow2" % name)
    if os.path.exists(disk):
        os.unlink(disk)
    run_cmd([QEMU_IMG, "create", "-q", "-f", "qcow2", disk, "40G"], check=True)
    boot_dir = os.path.join(kit, "boot", "f")
    with open(os.path.join(boot_dir, "cmdline.txt"), "r", encoding="utf-8") as fh:
        cmdline = fh.read().strip() + " console=ttyS0,115200 console=tty0 avalonos.testseed=1"
    iso = os.path.join(kit, "iso", "f", "AvalonOS-netinst-x86_64-TEST.iso")
    extra = [
        "-drive", "file=%s,media=cdrom,readonly=on,if=none,id=cd0" % iso,
        "-device", "ide-cd,drive=cd0,bus=ide.1",
        "-kernel", os.path.join(boot_dir, "vmlinuz"),
        "-initrd", os.path.join(boot_dir, "initrd.img"),
        "-append", cmdline,
        "-no-reboot",
    ]
    make_proof(proof, out)
    vm = VM(name, fw_pair, disk, out, "install", extra, proof, kit, mem_mb)
    log("%s: installing from iso/f (timeout %ds)" % (name, timeout))
    vm.start()
    try:
        rc = vm.wait_exit(timeout)
        if rc is None:
            return None, {
                "status": "FAIL",
                "error": "install timed out after %ds" % timeout,
                "checks": {"install completed rc 0": False},
            }
        if rc != 0:
            return None, {
                "status": "FAIL",
                "error": "qemu install exited with rc=%d (see qemu-install.out)" % rc,
                "checks": {"install completed rc 0": False},
            }
        return disk, {
            "status": "PASS",
            "checks": {"install completed rc 0": True},
        }
    finally:
        vm.stop()


def step_boot_and_check(name: str, fw_pair: tuple[str, str], disk: str, kit: str,
                        out: str, tag: str, user: str, pw: str, proof: str,
                        mem_mb: int, boot_wait: int, *, first_boot: bool = True,
                        expect_kernel_vr: str | None = None) -> dict:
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
        ev = read_proof_final(proof, "EVIDENCE.txt") or ""
        checks = evaluate_boot_evidence(ev, got, shot_ok, expect_kernel_vr=expect_kernel_vr)
        note = ("FAIL: %s" % err_msg) if (not got and err_msg) else ""
        write_evidence_file(os.path.join(out, "evidence-%s.txt" % tag), ev, checks, note=note)
        ok = all(checks.values())
        res: dict = {"status": "PASS" if ok else "FAIL", "checks": checks}
        if not ok and err_msg:
            res["error"] = err_msg
        return res
    except Exception:
        screen(vm)
        raise
    finally:
        vm.stop()


def step_update_all(name: str, fw_pair: tuple[str, str], disk: str, kit: str,
                    out: str, user: str, pw: str, proof: str,
                    mem_mb: int, boot_wait: int) -> dict:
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
                    sudo_auth_vt(vm, pw)
                    vm.line("sudo bash /mnt/aosproof/updateall-collect.sh")
                    screen(vm)
                    got, err_col = wait_done(vm, proof, "UPDATE_ALL.done", 300)
                    if not got and not err_msg:
                        err_msg = "update-all evidence collection failed: " + err_col
                    if vm.alive():
                        time.sleep(2)
                        final_shot_ok = vm.shot(os.path.join(out, "final-update-all.png"))
            if vm.alive():
                vm.powerdown(90)
    except Exception as exc:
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
            ev = mask_secret(read_proof_final(proof, "UPDATE_ALL.txt") or "", pw)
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
    if not ok and err_msg:
        res["error"] = mask_secret(err_msg, pw)
    return res


def step_prep_downgrade(name: str, fw_pair: tuple[str, str], disk: str, kit: str,
                        out: str, label: str, user: str, pw: str, proof: str,
                        mem_mb: int, boot_wait: int, *, install_619: bool) -> dict:
    """Manual setup step (not part of the automatic proof): boot into 6.19 and remove 7.3.8."""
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
        screen(vm_a)
        raise
    finally:
        vm_a.stop()
    ev_a = read_proof_final(proof, "PREP_A.txt") or ""
    checks_a = evaluate_prep_a(ev_a, rc_a, require_rebaseline=not install_619)
    serial_a = "" if got_a else format_serial_console_diag(vm_a.ser, pw)
    write_evidence_file(
        os.path.join(out, "evidence-%s.txt" % tag_a),
        ev_a,
        checks_a,
        note="NOTE: PREP manual setup (not part of automatic proof)" + (("; FAIL: " + err_a) if err_a else ""),
        extra_diag=serial_a,
    )
    if not all(checks_a.values()):
        return {
            "status": "FAIL",
            "note": "manual setup (not part of automatic proof)",
            "error": err_a or "PREP boot A failed (see evidence-%s.txt)" % tag_a,
            "checks": checks_a,
        }

    # Boot B: verify running 6.19, remove non-running 7.3.8, verify baseline rc=0, poweroff.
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
        screen(vm_b)
        raise
    finally:
        vm_b.stop()
    ev_b = read_proof_final(proof, "PREP_B.txt") or ""
    checks_b = evaluate_prep_b(ev_b, rc_b)
    serial_b = format_serial_console_diag(vm_b.ser, pw)
    write_evidence_file(
        os.path.join(out, "evidence-%s.txt" % tag_b),
        ev_b,
        checks_b,
        note="NOTE: PREP manual setup (not part of automatic proof)" + (("; FAIL: " + err_b) if err_b else ""),
        extra_diag=serial_b,
    )
    combined = {}
    for k, v in checks_a.items():
        combined["bootA: " + k] = v
    for k, v in checks_b.items():
        combined["bootB: " + k] = v
    ok = all(combined.values())
    res: dict = {
        "status": "PASS" if ok else "FAIL",
        "note": "manual setup (not part of automatic proof)",
        "checks": combined,
    }
    if not ok:
        res["error"] = err_b or "PREP boot B failed (see evidence-%s.txt)" % tag_b
    return res


def step_autoupdate_mode(name: str, fw_pair: tuple[str, str], disk: str, kit: str,
                         out: str, mode: str, user: str, pw: str, proof: str,
                         mem_mb: int, boot_wait: int) -> dict:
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
        screen(vm)
        raise
    finally:
        vm.stop()

    ev = read_proof_final(proof, "AUTOUPDATE.txt") or ""
    checks = evaluate_mode_evidence(mode, ev, got, pkexec_shot_ok, reboot_exit_rc)
    note = ("FAIL: %s" % err_msg) if err_msg else ""
    write_evidence_file(os.path.join(out, "evidence-%s.txt" % tag), ev, checks, note=note)
    ok = all(checks.values())
    res: dict = {"status": "PASS" if ok else "FAIL", "checks": checks}
    if not ok and err_msg:
        res["error"] = err_msg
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


def write_sha256sums(out: str) -> None:
    entries: list[str] = []
    for root, _, files in os.walk(out):
        for fname in sorted(files):
            if fname.endswith((".qcow2", ".fd", ".sock", ".img")) or fname == "SHA256SUMS":
                continue
            full = os.path.join(root, fname)
            if not os.path.isfile(full) or os.path.islink(full):
                continue
            rel = os.path.relpath(full, out)
            entries.append(rel)
    entries.sort()
    sums_path = os.path.join(out, "SHA256SUMS")
    with open(sums_path, "w", encoding="utf-8") as fh:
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
    return ap


def main(argv: list[str] | None = None) -> int:
    script_dir = os.path.dirname(os.path.abspath(__file__))
    ap = build_arg_parser(script_dir)
    args = ap.parse_args(argv)

    if args.install_timeout <= 0 or args.install_timeout > 86400:
        log("FAIL: --install-timeout must be between 1 and 86400 seconds")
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

    fw_pair = check_host_prereqs(kit, repo_dir)
    if fw_pair is None:
        return 2

    try:
        pw = read_test_password(kit)
    except (OSError, ValueError) as exc:
        log("FAIL: could not read test password: %s" % exc)
        return 2

    try:
        os.makedirs(out, exist_ok=True)
        repo_srv = make_tls_server(repo_dir, out)
        repo_srv.start()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        log("FAIL: could not start local HTTPS repository: %s" % exc)
        return 2
    log("serving --repo-dir (%s layout) on 127.0.0.1:%d" % (repo_srv.layout, HTTPS_PORT))

    vm_name = "autoupdate-uefi"
    user = "qa"
    proof = os.path.join(out, "proof.img")
    steps: dict[str, dict] = {}
    all_step_names = ALL_STEP_NAMES

    try:
        disk, res = step_install(vm_name, fw_pair, kit, out, args.install_timeout, proof, mem_mb)
        steps["fresh_install"] = res
        log("fresh_install: %s" % res["status"], pw)

        if disk is not None and res["status"] == "PASS":
            res = step_boot_and_check(
                vm_name, fw_pair, disk, kit, out, "fresh", user, pw, proof,
                mem_mb, boot_wait, first_boot=True,
            )
            steps["fresh_boot"] = res
            log("fresh_boot: %s" % res["status"], pw)

        if disk is not None and steps.get("fresh_boot", {}).get("status") == "PASS":
            try:
                res = step_update_all(
                    vm_name, fw_pair, disk, kit, out, user, pw, proof,
                    mem_mb, boot_wait,
                )
            except Exception as exc:
                safe_err = mask_secret("exception: %r" % (exc,), pw)
                log("update_all: FAIL (%s)" % safe_err, pw)
                res = {"status": "FAIL", "error": safe_err, "checks": {}}
            steps["update_all"] = res
            log("update_all: %s" % res["status"], pw)

        if disk is not None and steps.get("fresh_boot", {}).get("status") == "PASS":
            res = step_prep_downgrade(
                vm_name, fw_pair, disk, kit, out, "security", user, pw, proof,
                mem_mb, boot_wait, install_619=True,
            )
            steps["prep_security"] = res
            log("prep_security: %s" % res["status"], pw)

        if disk is not None and steps.get("prep_security", {}).get("status") == "PASS":
            res = step_autoupdate_mode(
                vm_name, fw_pair, disk, kit, out, "security", user, pw, proof,
                mem_mb, boot_wait,
            )
            steps["mode_security"] = res
            log("mode_security: %s" % res["status"], pw)

        if disk is not None and steps.get("mode_security", {}).get("status") == "PASS":
            res = step_boot_and_check(
                vm_name, fw_pair, disk, kit, out, "post-security", user, pw, proof,
                mem_mb, boot_wait, first_boot=False, expect_kernel_vr=NEW_KERNEL_VR,
            )
            steps["post_reboot_security"] = res
            log("post_reboot_security: %s" % res["status"], pw)

        if disk is not None and steps.get("post_reboot_security", {}).get("status") == "PASS":
            res = step_prep_downgrade(
                vm_name, fw_pair, disk, kit, out, "all", user, pw, proof,
                mem_mb, boot_wait, install_619=False,
            )
            steps["prep_all"] = res
            log("prep_all: %s" % res["status"], pw)

        if disk is not None and steps.get("prep_all", {}).get("status") == "PASS":
            res = step_autoupdate_mode(
                vm_name, fw_pair, disk, kit, out, "all", user, pw, proof,
                mem_mb, boot_wait,
            )
            steps["mode_all"] = res
            log("mode_all: %s" % res["status"], pw)

        if disk is not None and steps.get("mode_all", {}).get("status") == "PASS":
            res = step_boot_and_check(
                vm_name, fw_pair, disk, kit, out, "post-all", user, pw, proof,
                mem_mb, boot_wait, first_boot=False, expect_kernel_vr=NEW_KERNEL_VR,
            )
            steps["post_reboot_all"] = res
            log("post_reboot_all: %s" % res["status"], pw)

    except Exception as exc:
        safe_err = mask_secret("exception: %r" % (exc,), pw)
        log("FAIL: " + safe_err, pw)
        for name in all_step_names:
            if name not in steps:
                steps[name] = {"status": "FAIL", "error": safe_err, "checks": {}}
                break
    finally:
        repo_srv.stop()
        for name in all_step_names:
            if name not in steps:
                steps[name] = {"status": "SKIP", "checks": {}}
        overall_pass = all(steps[name]["status"] == "PASS" for name in all_step_names)
        result_doc = {
            "overall": "PASS" if overall_pass else "FAIL",
            "steps": {name: steps[name] for name in all_step_names},
        }
        with open(os.path.join(out, "RESULT.json"), "w", encoding="utf-8") as fh:
            json.dump(result_doc, fh, indent=2)
            fh.write("\n")
        if not args.keep_disks:
            removed = cleanup_qcow2_disks(out)
            if removed:
                log("deleted VM disks: %s" % ", ".join(removed))
        write_sha256sums(out)

    return 0 if all(steps[name]["status"] == "PASS" for name in all_step_names) else 1


if __name__ == "__main__":
    sys.exit(main())
