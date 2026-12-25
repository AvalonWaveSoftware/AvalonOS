"""Shared GRUB2 PBKDF2 hashing and installer mode helpers for org_avalonos_grub."""

import re
import subprocess

from pyanaconda.anaconda_loggers import get_module_logger
from pyanaconda.modules.common.constants.objects import USER_INTERFACE
from pyanaconda.modules.common.constants.services import RUNTIME

log = get_module_logger(__name__)

GRUB_POLICY_NAME = "grub"
GRUB_HASH_RE = re.compile(r"^grub\.pbkdf2\.sha512\.[0-9]+\.[0-9A-Fa-f]+\.[0-9A-Fa-f]+$")


def valid_grub_hash(value: str) -> bool:
    """Return True if value is a complete GRUB2 PBKDF2-SHA512 hash."""
    return bool(GRUB_HASH_RE.fullmatch(value))


def hash_grub_password(password: str, mkpasswd_bin: str = "/usr/bin/grub2-mkpasswd-pbkdf2") -> str:
    """Hash a GRUB password with grub2-mkpasswd-pbkdf2 over stdin in a new session."""
    if not password:
        raise ValueError("GRUB password cannot be empty")
    if "\n" in password or "\r" in password or "\x00" in password:
        raise ValueError("GRUB password contains unsupported control characters")

    payload = f"{password}\n{password}\n".encode("utf-8")
    proc = subprocess.run(
        [mkpasswd_bin],
        input=payload,
        capture_output=True,
        start_new_session=True,
        timeout=30,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"grub2-mkpasswd-pbkdf2 exited with status {proc.returncode}")

    stdout = proc.stdout.decode("utf-8", errors="replace")
    hashes = [tok for tok in stdout.split() if valid_grub_hash(tok)]
    if len(hashes) != 1:
        raise RuntimeError("grub2-mkpasswd-pbkdf2 did not emit a valid PBKDF2 hash")
    return hashes[0]


def is_noninteractive() -> bool:
    """Return True when Anaconda is running in non-interactive (cmdline) mode."""
    try:
        ui_proxy = RUNTIME.get_proxy(USER_INTERFACE)
        return bool(ui_proxy.DisplayModeNonInteractive)
    except Exception as exc:  # pylint: disable=broad-except
        log.warning("AvalonOS GRUB spoke: could not query DisplayModeNonInteractive: %s", exc)
        return False
