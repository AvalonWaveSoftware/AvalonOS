"""Architect's additions to Job B's pilot suite (review findings)."""
from __future__ import annotations

import os
from dataclasses import replace

import pytest
from textual.widgets import DataTable, Static

ui = pytest.importorskip("avalonos_update_center.ui")
from avalonos_update_center import palette
from avalonos_update_center.backend import BackendError, RestartStatus, Services
from avalonos_update_center.fake import FakeBackend, FakeFlatpakBackend, FakeRestart
from conftest import wait_for_workers



def text_of(w):
    v = w.render()
    return str(getattr(v, "plain", v))


def test_app_does_not_shadow_textual_internals():
    """Job A used self._closing, which is Textual MessagePump's own flag:
    the app then never exited. Pin that our attributes do not collide."""
    from textual.app import App
    probe = App()
    mine = {"_uc_closing", "_uc_loading", "_uc_theme_message", "selected", "flatpak_selected",
            "busy", "restart_status", "rpm_updates", "flatpak_updates", "services", "apply_theme"}
    assert not (mine & set(vars(probe))), mine & set(vars(probe))


@pytest.mark.asyncio
async def test_quit_exits_and_closes_session():
    rpm = FakeBackend()
    app = ui.UpdateCenterApp(Services(rpm, FakeFlatpakBackend(), FakeRestart()), apply_theme=lambda a: None)
    async with app.run_test() as pilot:
        await wait_for_workers(pilot, app)
        await pilot.press("q")
    assert rpm.closed and app.return_code in (0, None)


@pytest.mark.asyncio
async def test_enter_on_table_opens_info():
    app = ui.UpdateCenterApp(Services(FakeBackend(), FakeFlatpakBackend(), FakeRestart()), apply_theme=lambda a: None)
    async with app.run_test() as pilot:
        await wait_for_workers(pilot, app)
        app.query_one("#rpm-table", DataTable).focus()
        await pilot.press("enter")
        await wait_for_workers(pilot, app)
        assert isinstance(app.screen, ui.PackageInfoScreen)


class InstalledChangelog(FakeBackend):
    def package_info(self, key):
        return replace(super().package_info(key), changelog_source="installed")


@pytest.mark.asyncio
async def test_installed_changelog_is_labelled():
    app = ui.UpdateCenterApp(Services(InstalledChangelog(), FakeFlatpakBackend(), FakeRestart()), apply_theme=lambda a: None)
    async with app.run_test() as pilot:
        await wait_for_workers(pilot, app)
        await pilot.press("i")
        await wait_for_workers(pilot, app)
        body = text_of(app.screen.query_one("#info-body", Static))
        assert "INSTALLED version" in body


class BrokenFlatpak(FakeFlatpakBackend):
    def list_updates(self):
        raise BackendError("flatpak exploded")


@pytest.mark.asyncio
async def test_flatpak_failure_keeps_rpm_list_and_restart_banner():
    app = ui.UpdateCenterApp(Services(FakeBackend(), BrokenFlatpak(), FakeRestart(RestartStatus(True, ("kernel-core",)))),
                             apply_theme=lambda a: None)
    async with app.run_test() as pilot:
        await wait_for_workers(pilot, app)
        assert app.query_one("#rpm-table", DataTable).row_count == 5
        assert app.query_one("#restart-banner").display
        assert "flatpak exploded" in text_of(app.query_one("#status", Static))


class Crashy(FakeBackend):
    def list_updates(self):
        raise RuntimeError("boom")


@pytest.mark.asyncio
async def test_unexpected_exception_does_not_kill_app():
    app = ui.UpdateCenterApp(Services(Crashy(), FakeFlatpakBackend(), FakeRestart()), apply_theme=lambda a: None)
    async with app.run_test() as pilot:
        await wait_for_workers(pilot, app)
        assert app.is_running
        assert "boom" in text_of(app.query_one("#status", Static))


@pytest.mark.asyncio
async def test_failed_result_details_are_shown():
    rpm = FakeBackend()
    rpm.fail_with = "Dependency resolution failed."
    app = ui.UpdateCenterApp(Services(rpm, FakeFlatpakBackend(), FakeRestart()), apply_theme=lambda a: None)
    async with app.run_test() as pilot:
        await wait_for_workers(pilot, app)
        await pilot.press("a", "u")
        await wait_for_workers(pilot, app)
        await pilot.click("#confirm-yes")
        await wait_for_workers(pilot, app)
        st = text_of(app.query_one("#status", Static))
        assert "Dependency resolution failed." in st and "fake resolver problem" in st


@pytest.mark.asyncio
async def test_real_palette_theme_applied_and_screenshot(tmp_path):
    """Default apply_theme = palette.install_theme against the shipped
    palette.env; save an SVG screenshot as interim evidence."""
    app = ui.UpdateCenterApp(Services(FakeBackend(), FakeFlatpakBackend(),
                                      FakeRestart(RestartStatus(True, ("kernel-core",)))))
    async with app.run_test(size=(137, 43)) as pilot:  # ~1100x700 px at 8x16 cells
        await wait_for_workers(pilot, app)
        assert app.theme == palette.THEME_NAME
        pal = palette.load_palette()
        assert str(app.current_theme.background).upper() == pal["AVALONOS_BG"]
        out = os.environ.get("AVALONOS_UC_SCREENSHOT_DIR", str(tmp_path))
        path = app.save_screenshot(filename="update-center.svg", path=out)
        svg = open(path).read()
        assert pal["AVALONOS_BG"].lower() in svg.lower() and pal["AVALONOS_NEON"].lower() in svg.lower()
