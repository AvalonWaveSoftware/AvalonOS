"""needs-restarting parsing (notify-only) and Flatpak listing."""
from __future__ import annotations

import os
import re
import subprocess

import pytest

from conftest import ROOT, PKGDIR
from avalonos_update_center import restart
from avalonos_update_center.flatpak import FlatpakCliBackend
from avalonos_update_center.backend import BackendError


def fake_dnf(tmp_path, out, rc):
    p = tmp_path / "dnf5"
    p.write_text("#!/bin/sh\necho \"$@\" > %s/args\ncat <<'J'\n%s\nJ\nexit %d\n" % (tmp_path, out, rc))
    p.chmod(0o755)
    os.environ["AVALONOS_DNF5"] = str(p)


@pytest.fixture(autouse=True)
def _clean():
    yield
    for k in ("AVALONOS_DNF5", "AVALONOS_FLATPAK"):
        os.environ.pop(k, None)


def test_restart_required_with_reasons_rc1(tmp_path):
    fake_dnf(tmp_path, '[{"type":"reboot","reboot_required":true,"packages":[{"name":"kernel-core"},"glibc"]}]', 1)
    s = restart.check_restart()
    assert s.reboot_required and s.reasons == ("kernel-core", "glibc") and not s.error
    assert (tmp_path / "args").read_text().split() == ["-q", "--disablerepo=*", "needs-restarting", "--json"]


def test_restart_not_required(tmp_path):
    fake_dnf(tmp_path, '[{"type":"reboot","reboot_required":false,"packages":[]}]', 0)
    assert not restart.check_restart().reboot_required


def test_restart_garbage_is_error_not_crash(tmp_path):
    fake_dnf(tmp_path, 'oops', 2)
    s = restart.check_restart()
    assert not s.reboot_required and s.error


def test_nothing_ever_reboots():
    pat = re.compile(r"\b(reboot|poweroff|shutdown|halt)\b\s*\(|systemctl|loginctl|org\.freedesktop\.login1|"
                     r"\[\s*['\"](reboot|shutdown|poweroff)['\"]")
    for f in list(PKGDIR.rglob("*.py")) + [ROOT / "overlay/usr/libexec/avalonos/update-center-notify",
                                           ROOT / "overlay/usr/bin/avalonos-update-center-launch"]:
        hits = [ln for ln in f.read_text().splitlines() if pat.search(ln)]
        assert not hits, (f.name, hits)


def test_flatpak_list_parses_both_installations(tmp_path):
    fp = tmp_path / "flatpak"; fp.write_text("#!/bin/sh\n"); fp.chmod(0o755)
    os.environ["AVALONOS_FLATPAK"] = str(fp)

    class CP:
        def __init__(self, out, rc=0):
            self.stdout, self.returncode, self.stderr = out, rc, ""

    def run(argv, **kw):
        if "--system" in argv:
            return CP("app/md.obsidian.Obsidian/x86_64/stable\tmd.obsidian.Obsidian\tObsidian\tstable\tflathub\t1.10.2\n"
                      "runtime/org.freedesktop.Platform/x86_64/25.08\torg.freedesktop.Platform\tFreedesktop Platform\t25.08\tflathub\t\n")
        return CP("", 0)

    ups = FlatpakCliBackend(runner=run).list_updates()
    assert [u.key for u in ups] == ["system:app/md.obsidian.Obsidian/x86_64/stable",
                                    "system:runtime/org.freedesktop.Platform/x86_64/25.08"]
    with pytest.raises(BackendError):
        FlatpakCliBackend(runner=run).update(["system:--evil"])
    with pytest.raises(BackendError):
        FlatpakCliBackend(runner=run).update(["root:app/a/b/c"])
