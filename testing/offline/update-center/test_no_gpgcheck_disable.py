"""gpgcheck is never disabled: no option, flag or config override that
turns off signature checking exists in the shipped Update Center files,
and at runtime every a{sv} sent to dnf5daemon is from the allow-list."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

from conftest import ROOT, PKGDIR
from fakebus import FakeBus
from avalonos_update_center import dnf5daemon as d

SHIPPED = sorted(PKGDIR.rglob("*.py")) + [ROOT / p for p in (
    "overlay/usr/bin/avalonos-update-center",
    "overlay/usr/bin/avalonos-update-center-launch",
    "overlay/usr/libexec/avalonos/update-center-notify",
    "overlay/usr/share/polkit-1/rules.d/50-avalonos-update-center.rules",
)]
BAD = re.compile(r"no[-_]?gpg|nogpgcheck|gpgcheck\s*[=:]\s*['\"]?(0|false|no)|pkg_gpgcheck|localpkg_gpgcheck|"
                 r"repo_gpgcheck|skip[-_]?(signature|digest)|nosignature|nodigest|--no-verify|"
                 r"allow[-_]?untrusted|insecure", re.I)


@pytest.mark.parametrize("path", SHIPPED, ids=lambda p: p.name)
def test_no_signature_disabling_text(path):
    hits = [ln for ln in path.read_text().splitlines() if BAD.search(ln)]
    assert not hits, hits


def test_no_config_override_option_allowed():
    assert "config" not in d.ALLOWED_OPTION_KEYS
    assert not any("gpg" in k for k in d.ALLOWED_OPTION_KEYS)
    with pytest.raises(ValueError):
        d.opts(config={"gpgcheck": "0"})


def test_runtime_options_are_allow_listed():
    bus = FakeBus()
    b = d.Dnf5DaemonBackend(bus=bus, start_loop=False)
    b.refresh(); b.list_updates(); b.package_info("openssl-libs.x86_64")
    b.update_packages(["openssl-libs.x86_64"]); b.full_system_update()
    assert bus.options
    for where, o in bus.options:
        assert set(o) <= d.ALLOWED_OPTION_KEYS, (where, o)
        assert "config" not in o
    sess = [o for w, o in bus.options if w == "open_session"]
    assert sess and all(set(o) <= {"load_system_repo", "load_available_repos", "locale"} for o in sess)


def test_flatpak_update_argv_has_no_verification_bypass(tmp_path):
    from avalonos_update_center.flatpak import FlatpakCliBackend
    calls = []

    class CP:
        returncode, stdout, stderr = 0, "", ""

    def run(argv, **kw):
        calls.append(argv)
        return CP()

    fp = tmp_path / "flatpak"; fp.write_text("#!/bin/sh\n"); fp.chmod(0o755)
    import os
    os.environ["AVALONOS_FLATPAK"] = str(fp)
    try:
        b = FlatpakCliBackend(runner=run)
        b.update(["system:app/md.obsidian.Obsidian/x86_64/stable"]); b.update([])
    finally:
        del os.environ["AVALONOS_FLATPAK"]
    assert calls[0][1:] == ["update", "--system", "--noninteractive", "-y", "app/md.obsidian.Obsidian/x86_64/stable"]
    for argv in calls:
        assert not any(BAD.search(a) or a.startswith("--no-") for a in argv), argv
