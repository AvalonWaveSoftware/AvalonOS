"""Manual Flatpak updates through the flatpak CLI (AvalonOS has no Flatpak
timer). System-installation updates go through Flatpak's own system helper
and polkit. Signature checks stay on: no option that skips verification
is ever passed (flatpak update has none; remote options are never changed).
"""
from __future__ import annotations

import os
import subprocess
from typing import Dict, List, Optional, Sequence

from .backend import BackendError, BackendUnavailable, FlatpakUpdate, Progress, TransactionResult
from .sanitize import strip_controls
def _S(value, keep_newlines=True):
    text = strip_controls(value)
    if not keep_newlines:
        text = text.replace('\n', ' ').replace('\t', ' ')
    return text

FLATPAK = "/usr/bin/flatpak"
COLUMNS = "ref,application,name,branch,origin,version"
INSTALLATIONS = ("system", "user")
TIMEOUT_LIST = 300
TIMEOUT_UPDATE = 4 * 60 * 60


def _flatpak() -> str:
    if os.environ.get("AVALONOS_TEST_HOOKS") == "1" and os.environ.get("AVALONOS_FLATPAK"):
        return os.environ["AVALONOS_FLATPAK"]
    return FLATPAK


class FlatpakCliBackend:
    def __init__(self, runner=subprocess.run) -> None:
        self._run = runner

    def _call(self, args: List[str], timeout: int):
        exe = _flatpak()
        if not os.path.exists(exe):
            raise BackendUnavailable("Flatpak is not installed.")
        try:
            return self._run([exe] + args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             stdin=subprocess.DEVNULL, universal_newlines=True,
                             timeout=timeout, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise BackendError("flatpak failed: %s" % exc)

    def list_updates(self) -> Sequence[FlatpakUpdate]:
        out: List[FlatpakUpdate] = []
        errors = []
        for inst in INSTALLATIONS:
            cp = self._call(["remote-ls", "--updates", "--%s" % inst,
                             "--columns=%s" % COLUMNS], TIMEOUT_LIST)
            if cp.returncode != 0:
                errors.append((cp.stderr or "").strip().splitlines()[-1:] or ["rc=%d" % cp.returncode])
                continue
            for line in (cp.stdout or "").splitlines():
                f = line.split("\t")
                if len(f) < 5 or "/" not in f[0]:
                    continue
                f += [""] * (6 - len(f))
                ref, app, name, branch, origin, version = (x.strip() for x in f[:6])
                out.append(FlatpakUpdate(_S(ref, keep_newlines=False),
                                         _S(app or ref.split("/")[1], keep_newlines=False),
                                         _S(name or app, keep_newlines=False),
                                         _S(branch, keep_newlines=False),
                                         _S(origin, keep_newlines=False), inst,
                                         _S(version, keep_newlines=False)))
        if errors and not out and len(errors) == len(INSTALLATIONS):
            raise BackendError("flatpak remote-ls failed: %s" % "; ".join(e[0] for e in errors))
        out.sort(key=lambda u: (u.app_id, u.installation))
        return out

    def update(self, keys: Sequence[str], progress: Optional[Progress] = None) -> TransactionResult:
        if keys:
            by_inst: Dict[str, List[str]] = {}
            for k in keys:
                inst, _, ref = k.partition(":")
                if inst not in INSTALLATIONS or not ref or ref.startswith("-") or ref.count("/") != 3:
                    raise BackendError("Bad Flatpak key %r" % k)
                by_inst.setdefault(inst, []).append(ref)
        else:
            by_inst = {i: [] for i in INSTALLATIONS}  # everything, both installations
        done, failed = [], []
        for inst in INSTALLATIONS:
            if inst not in by_inst:
                continue
            refs = by_inst[inst]
            if progress:
                progress("Updating %s Flatpaks" % inst, None)
            cp = self._call(["update", "--%s" % inst, "--noninteractive", "-y"] + refs, TIMEOUT_UPDATE)
            if cp.returncode == 0:
                done.extend(refs or ["all %s" % inst])
            else:
                tail = (cp.stderr or cp.stdout or "").strip().splitlines()[-1:] or ["rc=%d" % cp.returncode]
                failed.append("%s: %s" % (inst, tail[0]))
        if failed:
            return TransactionResult(False, "Flatpak update failed: %s" % "; ".join(failed),
                                     tuple(done), tuple(failed))
        return TransactionResult(True, "Flatpak update finished.", tuple(done))
