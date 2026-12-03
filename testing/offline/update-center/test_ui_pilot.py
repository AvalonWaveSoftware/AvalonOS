from __future__ import annotations

import threading

import pytest
from textual.widgets import DataTable, Static, TabbedContent

ui = pytest.importorskip("avalonos_update_center.ui")
from avalonos_update_center.backend import RestartStatus, Services
from avalonos_update_center.fake import FakeBackend, FakeFlatpakBackend, FakeRestart, sample_updates
from conftest import wait_for_workers

pytestmark = pytest.mark.asyncio


def make_app(rpm=None, flatpak=None, restart=None, notify=None):
    rpm = rpm or FakeBackend()
    flatpak = flatpak or FakeFlatpakBackend()
    restart = restart or FakeRestart()
    services = Services(rpm, flatpak, restart, notify or (lambda status: None))
    return ui.UpdateCenterApp(services, apply_theme=lambda app: None), rpm, flatpak, restart


def text_of(widget):
    value = widget.render()
    return str(getattr(value, "plain", value))


def calls(backend, method):
    return [args for name, args in backend.calls if name == method]

async def confirm_preview(pilot, app):
    await wait_for_workers(pilot, app)
    assert isinstance(app.screen, ui.TransactionPreviewScreen)
    await pilot.click("#confirm-yes")
    await wait_for_workers(pilot, app)


async def test_initial_rows_selection_and_update():
    app, rpm, _, _ = make_app()
    async with app.run_test() as pilot:
        await wait_for_workers(pilot, app)
        table = app.query_one("#rpm-table", DataTable)
        assert table.row_count == 5
        summary = text_of(app.query_one("#rpm-summary", Static)).lower()
        assert "5" in summary and "2 security" in summary
        for item in sample_updates():
            row = table.get_row(item.key)
            if item.is_security:
                assert "SECURITY" in str(row[-1]) and item.severity in str(row[-1])
        await pilot.press("u")
        await wait_for_workers(pilot, app)
        assert not calls(rpm, "update_packages")
        await pilot.press("space")
        assert len(app.selected) == 1
        await pilot.press("space")
        assert not app.selected
        await pilot.press("a")
        assert app.selected == {item.key for item in sample_updates()}
        await pilot.press("a")
        assert not app.selected
        await pilot.press("s")
        expected = {item.key for item in sample_updates() if item.is_security}
        assert app.selected == expected
        await pilot.press("u")
        await confirm_preview(pilot, app)
        assert calls(rpm, "preview_update") == [tuple(sorted(expected))]
        assert calls(rpm, "commit_preview") == [()]
        assert not calls(rpm, "update_packages")
        assert table.row_count == 3 and not app.selected


async def test_confirmation_cancel_and_yes():
    app, rpm, _, _ = make_app()
    async with app.run_test() as pilot:
        await wait_for_workers(pilot, app)
        await pilot.press("f")
        assert isinstance(app.screen, ui.ConfirmFullUpdateScreen)
        await pilot.press("escape")
        assert not calls(rpm, "full_system_update")
        assert not calls(rpm, "preview_full_update")
        await pilot.press("f")
        await pilot.click("#confirm-no")
        assert not calls(rpm, "full_system_update")
        assert not calls(rpm, "preview_full_update")
        await pilot.press("f")
        await pilot.click("#confirm-yes")
        await confirm_preview(pilot, app)
        assert calls(rpm, "preview_full_update") == [()]
        assert calls(rpm, "commit_preview") == [()]
        assert not calls(rpm, "full_system_update")


@pytest.mark.parametrize("mode,message", [("deny_auth", "Not authorized"), ("fail_with", "resolver failed")])
async def test_transaction_errors_leave_app_running(mode, message):
    app, rpm, _, _ = make_app()
    async with app.run_test() as pilot:
        await wait_for_workers(pilot, app)
        setattr(rpm, mode, True if mode == "deny_auth" else message)
        await pilot.press("space", "u")
        await confirm_preview(pilot, app)
        assert message.lower() in text_of(app.query_one("#status")).lower()
        assert app.is_running


async def test_restart_banner_and_notification():
    notifications = []
    restart = FakeRestart()
    app, _, _, _ = make_app(restart=restart, notify=notifications.append)
    async with app.run_test() as pilot:
        await wait_for_workers(pilot, app)
        banner = app.query_one("#restart-banner")
        assert not banner.display
        restart.status = RestartStatus(True, ("kernel", "glibc"))
        await pilot.press("space", "u")
        await confirm_preview(pilot, app)
        assert banner.display
        text = text_of(banner).lower()
        assert all(part in text for part in ("restart required", "kernel", "glibc", "never restarts automatically"))
        assert notifications == [restart.status]


async def test_package_info():
    app, rpm, _, _ = make_app()
    async with app.run_test() as pilot:
        await wait_for_workers(pilot, app)
        await pilot.press("i")
        assert isinstance(app.screen, ui.PackageInfoScreen)
        await wait_for_workers(pilot, app)
        assert calls(rpm, "package_info")
        assert "Fix the thing" in text_of(app.screen.query_one("#info-body"))
        await pilot.press("escape")


async def test_flatpak_update():
    app, _, flatpak, _ = make_app()
    async with app.run_test() as pilot:
        await wait_for_workers(pilot, app)
        app.query_one("#tabs", TabbedContent).active = "tab-flatpak"
        await pilot.pause()
        table = app.query_one("#flatpak-table", DataTable)
        assert table.row_count == 1
        key = flatpak.list_updates()[0].key
        assert "Obsidian" in str(table.get_row(key))
        await pilot.press("space", "u")
        await wait_for_workers(pilot, app)
        assert calls(flatpak, "update") == [(key,)]


async def test_busy_ignores_second_update_and_quit_closes():
    rpm = FakeBackend(delay=0.15)
    app, _, _, _ = make_app(rpm=rpm)
    async with app.run_test() as pilot:
        await wait_for_workers(pilot, app)
        await pilot.press("a", "u")
        await pilot.pause(0.05)
        assert app.busy
        await pilot.press("u")
        await confirm_preview(pilot, app)
        assert len(calls(rpm, "preview_update")) == 1
        assert len(calls(rpm, "commit_preview")) == 1
        await pilot.press("q")
    assert rpm.closed


async def test_backend_calls_run_off_main_thread():
    class ThreadBackend(FakeBackend):
        def __init__(self):
            super().__init__()
            self.threads = []
        def refresh(self, progress=None):
            self.threads.append(threading.current_thread())
            return super().refresh(progress)
        def list_updates(self):
            self.threads.append(threading.current_thread())
            return super().list_updates()
        def preview_update(self, keys):
            self.threads.append(threading.current_thread())
            return super().preview_update(keys)
        def commit_preview(self, progress=None):
            self.threads.append(threading.current_thread())
            return super().commit_preview(progress)
        def package_info(self, key):
            self.threads.append(threading.current_thread())
            return super().package_info(key)
    rpm = ThreadBackend()
    app, _, _, _ = make_app(rpm=rpm)
    async with app.run_test() as pilot:
        await wait_for_workers(pilot, app)
        await pilot.press("i")
        await wait_for_workers(pilot, app)
        await pilot.press("escape", "space", "u")
        await confirm_preview(pilot, app)
        assert len(rpm.threads) >= 4
        assert all(thread is not threading.main_thread() for thread in rpm.threads)


async def test_advisory_error_summary_and_security_filter():
    rpm = FakeBackend()
    rpm.fail_advisories = True
    app, _, _, _ = make_app(rpm=rpm)
    async with app.run_test() as pilot:
        await wait_for_workers(pilot, app)
        summary = text_of(app.query_one("#rpm-summary", Static)).lower()
        assert "advisory data unavailable" in summary
        assert "0 security" not in summary
        status = text_of(app.query_one("#status")).lower()
        assert "advisory data unavailable" in status
        await pilot.press("s")
        assert not app.selected
        assert "advisory data unavailable" in text_of(app.query_one("#status")).lower()
        # table still has all rows
        assert app.query_one("#rpm-table", DataTable).row_count == 5


async def test_preview_cancel_does_not_commit():
    app, rpm, _, _ = make_app()
    async with app.run_test() as pilot:
        await wait_for_workers(pilot, app)
        await pilot.press("space", "u")
        await wait_for_workers(pilot, app)
        assert isinstance(app.screen, ui.TransactionPreviewScreen)
        await pilot.click("#confirm-no")
        await wait_for_workers(pilot, app)
        assert calls(rpm, "preview_update")
        assert calls(rpm, "cancel_preview")
        assert not calls(rpm, "commit_preview")
        assert app.query_one("#rpm-table", DataTable).row_count == 5


async def test_refresh_reopens_session_and_preserves_remaining_selection():
    from fakebus import FakeBus
    from avalonos_update_center.dnf5daemon import Dnf5DaemonBackend
    bus = FakeBus()
    rpm = Dnf5DaemonBackend(bus=bus, start_loop=False)
    app, _, _, _ = make_app(rpm=rpm)
    async with app.run_test() as pilot:
        await wait_for_workers(pilot, app)
        app.selected = {"openssl-libs.x86_64", "vim-data.noarch"}
        bus.available = [p for p in bus.available if p["name"] != "vim-data"]
        bus.available.append({"name": "outside", "arch": "x86_64", "evr": "2-1", "repo_id": "new", "summary": "", "download_size": 1})
        bus.installed.append({"name": "outside", "arch": "x86_64", "evr": "1-1"})
        assert len(rpm.list_updates()) == 2
        before_open = bus.names().count("open_session")
        before_close = bus.names().count("close_session")
        await pilot.press("r")
        await wait_for_workers(pilot, app)
        assert {x.key for x in app.rpm_updates} == {"openssl-libs.x86_64", "outside.x86_64"}
        assert app.selected == {"openssl-libs.x86_64"}
        assert bus.names().count("open_session") == before_open + 1
        assert bus.names().count("close_session") == before_close + 1


async def test_obsolete_preview_label_and_confirmation():
    from avalonos_update_center.backend import TransactionItem
    app, rpm, _, _ = make_app()
    async with app.run_test() as pilot:
        await wait_for_workers(pilot, app)
        key = app.rpm_updates[0].key
        chosen = app.rpm_updates[0]
        rpm.preview_items = [TransactionItem("Package", "Upgrade", chosen.name, "2", chosen.arch),
                             TransactionItem("Package", "Replaced", "old", "1", "i686")]
        app.selected = {key}
        await pilot.press("u")
        await wait_for_workers(pilot, app)
        assert "Obsoleted (will be removed)" in text_of(app.screen.query_one("#tx-body", Static))
        assert "obsoleted old-1.i686" in text_of(app.screen.query_one("#tx-beyond", Static))
        assert "Confirm to continue" in text_of(app.screen.query_one("#tx-beyond", Static))


async def test_status_strips_controls_and_folds_whitespace():
    app, _, _, _ = make_app()
    async with app.run_test() as pilot:
        await wait_for_workers(pilot, app)
        app.set_status('one\x1b]0;title\x07\ntwo\tthree')
        assert text_of(app.query_one('#status', Static)) == 'one]0;title two three'


async def test_large_preview_scrolls_and_markup_is_literal():
    from avalonos_update_center.backend import TransactionItem, TransactionPreview
    from textual.containers import VerticalScroll
    from textual.widgets import Button
    app, _, _, _ = make_app()
    items = tuple(TransactionItem('Package', 'Upgrade', 'pkg%d' % i, '1', 'noarch') for i in range(80))
    reason = '[bold]literal[/]'
    preview = TransactionPreview(True, items, needs_confirm=True, beyond_selection=(reason,))
    async with app.run_test(size=(80, 24)) as pilot:
        await wait_for_workers(pilot, app)
        app.push_screen(ui.TransactionPreviewScreen(preview))
        await pilot.pause()
        scroll = app.screen.query_one('#tx-scroll', VerticalScroll)
        assert app.screen.query_one('#tx-body').parent is scroll
        assert scroll.max_scroll_y > 0
        for button_id in ('confirm-yes', 'confirm-no'):
            button = app.screen.query_one('#' + button_id, Button)
            assert scroll not in button.ancestors
            assert button.region.bottom <= app.screen.region.bottom
        beyond = app.screen.query_one('#tx-beyond', Static)
        rendered = beyond.render()
        assert reason in str(getattr(rendered, 'plain', rendered))
        assert not getattr(rendered, 'spans', [])
