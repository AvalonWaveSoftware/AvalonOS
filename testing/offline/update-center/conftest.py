"""Offline Update Center tests. AVALONOS_ROOT (default: this tree) locates
overlay/; the package is imported from overlay/usr/share/avalonos-update-center."""
from __future__ import annotations

import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = Path(os.environ.get("AVALONOS_ROOT", str(HERE.parents[2]))).resolve()
PKGDIR = ROOT / "overlay/usr/share/avalonos-update-center"
PALETTE = ROOT / "overlay/usr/share/AvalonOS/palette.env"
sys.path.insert(0, str(PKGDIR))
sys.path.insert(0, str(HERE))
os.environ["AVALONOS_TEST_HOOKS"] = "1"
os.environ.setdefault("AVALONOS_PALETTE_ENV", str(PALETTE))
# Job B's conftest contract: same variables.
os.environ.setdefault("AVALONOS_UC_PATH", str(PKGDIR))


async def wait_for_workers(pilot, app):
    await pilot.pause()
    await app.workers.wait_for_complete()
    await pilot.pause()

# A real bus uses GLib variants; mock-bus tests do not require GI on macOS.
import pytest

@pytest.fixture(autouse=True)
def mock_variants_without_gi(monkeypatch):
    try:
        from gi.repository import GLib  # noqa: F401
    except ImportError:
        from avalonos_update_center import dnf5daemon
        monkeypatch.setattr(dnf5daemon, "_variant", lambda value: value)
