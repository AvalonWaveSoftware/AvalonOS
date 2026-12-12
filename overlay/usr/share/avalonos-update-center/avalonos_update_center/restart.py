"""needs-restarting via dnf5 (rpmdb only, no repos). Notify-only: nothing in
this package ever reboots, powers off, or asks logind/systemd to."""
from __future__ import annotations

import json
import os
import subprocess
from typing import List

from .backend import RestartStatus

DNF5 = "/usr/bin/dnf5"
NOTIFY_HELPER = "/usr/libexec/avalonos/update-center-notify"


def _hook(name: str, default: str) -> str:
    if os.environ.get("AVALONOS_TEST_HOOKS") == "1" and os.environ.get(name):
        return os.environ[name]
    return default


def check_restart() -> RestartStatus:
    cmd = [_hook("AVALONOS_DNF5", DNF5), "-q", "--disablerepo=*", "needs-restarting", "--json"]
    try:
        cp = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            universal_newlines=True, timeout=60, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return RestartStatus(False, (), "needs-restarting failed: %s" % exc)
    try:
        data = json.loads(cp.stdout or "[]")
    except ValueError:
        return RestartStatus(False, (), "needs-restarting gave no JSON (rc=%d)" % cp.returncode)
    required, reasons = False, []  # type: bool, List[str]
    for entry in data if isinstance(data, list) else []:
        if isinstance(entry, dict) and entry.get("type") == "reboot" and entry.get("reboot_required"):
            required = True
            for p in entry.get("packages", []) or []:
                name = p.get("name") if isinstance(p, dict) else p
                if name and str(name) not in reasons:
                    reasons.append(str(name))
    return RestartStatus(required, tuple(reasons))


def notify_reboot(_status: RestartStatus) -> None:
    """Hand the desktop notification to the shared helper (detached), the
    same one the session runs at login. It only notifies."""
    helper = _hook("AVALONOS_NOTIFY_HELPER", NOTIFY_HELPER)
    try:
        subprocess.Popen([helper], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True, close_fds=True)
    except OSError:
        pass
