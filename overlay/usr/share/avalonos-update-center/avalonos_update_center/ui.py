"""Textual interface for the AvalonOS Update Center."""
from __future__ import annotations

import asyncio
from datetime import datetime
from typing import Optional

from rich.text import Text
from textual import work
from textual.app import App, ComposeResult
from textual.containers import Container, Horizontal, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, DataTable, Footer, Header, ProgressBar, Static, TabbedContent, TabPane

from . import palette
from .backend import BackendError, SECURITY, Services, TransactionPreview
from .sanitize import rpm_summary_text, strip_controls


def changelog_heading(info) -> str:
    if getattr(info, "changelog_source", "available") == "installed":
        # dnf5 does not download the repos' "other" metadata by default.
        return ("Changelog of the INSTALLED version %s (newest first; the update's "
                "changelog is not in the downloaded repository metadata)" % info.installed_evr)
    return "Changelog (newest first)"


def failure_text(result) -> str:
    extra = [d for d in getattr(result, "details", ()) if d]
    return result.message + ((" — " + "; ".join(extra[:3])) if extra else "")


class PackageInfoScreen(ModalScreen):
    """Load package details without blocking the interface."""

    BINDINGS = [("escape", "dismiss", "Close"), ("q", "dismiss", "Close")]

    def __init__(self, key: str) -> None:
        super().__init__()
        self.key = key

    def compose(self) -> ComposeResult:
        with Container(id="info-dialog"):
            yield Static("Package information", classes="dialog-title")
            with VerticalScroll(id="info-scroll"):
                yield Static("Loading package information…", id="info-body", markup=False)
            yield Static("Esc / q: close", classes="hint")

    def on_mount(self) -> None:
        self.load_info()

    @work(thread=True, exclusive=True, group="package-info")
    def load_info(self) -> None:
        try:
            info = self.app.services.rpm.package_info(self.key)
            advisories = []
            for advisory in info.advisories:
                flag = "SECURITY " if advisory.type == SECURITY else ""
                advisories.append("• %s%s %s %s" % (
                    flag, advisory.advisory_id, advisory.severity, advisory.title))
            changes = []
            for entry in sorted(info.changelog, key=lambda item: item.timestamp, reverse=True):
                date = datetime.fromtimestamp(entry.timestamp).strftime("%Y-%m-%d")
                changes.append("%s  %s\n%s" % (date, entry.author, entry.text))
            body = ("%s.%s\n%s → %s\nRepository: %s\n\n%s\n"
                    "License: %s\nURL: %s\nDownload size: %s bytes\n"
                    "Install size: %s bytes\n\nAdvisories\n%s\n\n"
                    "Description\n%s\n\n%s\n%s" % (
                        info.name, info.arch, info.installed_evr, info.available_evr,
                        info.repo_id, info.summary, info.license or "Unknown",
                        info.url or "None", info.download_size, info.install_size,
                        "\n".join(advisories) or "None", info.description,
                        changelog_heading(info),
                        "\n\n".join(changes) or "None"))
        except BackendError as exc:
            body = str(exc)
        except Exception as exc:  # never let a worker error kill the app
            body = "Unexpected error: %s" % exc
        self.app.call_from_thread(self.show_info, body)

    def show_info(self, body: str) -> None:
        if self.is_mounted:
            self.query_one("#info-body", Static).update(body)


class ConfirmFullUpdateScreen(ModalScreen[bool]):
    """Explicit confirmation before asking the backend for a full update."""

    BINDINGS = [("escape", "cancel", "Cancel")]

    def __init__(self, count: int) -> None:
        super().__init__()
        self.count = count

    def compose(self) -> ComposeResult:
        with Container(id="confirm-dialog"):
            yield Static("Full system update", classes="dialog-title")
            yield Static("There are %d pending updates. The admin password will be asked." % self.count)
            with Horizontal(id="confirm-buttons"):
                yield Button("Update everything", id="confirm-yes", variant="primary")
                yield Button("Cancel", id="confirm-no")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "confirm-yes")

    def action_cancel(self) -> None:
        self.dismiss(False)


class TransactionPreviewScreen(ModalScreen[bool]):
    """Show every resolved action before authorization (P-L13-011)."""

    BINDINGS = [("escape", "cancel", "Cancel")]

    def __init__(self, preview: TransactionPreview) -> None:
        super().__init__()
        self.preview = preview

    def compose(self) -> ComposeResult:
        with Container(id="tx-preview"):
            yield Static("Transaction preview", classes="dialog-title")
            if self.preview.needs_confirm:
                yield Static(
                    "This transaction goes beyond upgrading or installing the selection: "
                    + ("; ".join(self.preview.beyond_selection) or "extra changes")
                    + ". Confirm to continue, or cancel to abort.",
                    id="tx-beyond", markup=False,
                )
            lines = []
            replacements = {(it.name, it.arch) for it in self.preview.items
                            if it.object_type in ("", "Package") and it.action in
                            ("Upgrade", "Downgrade", "Reinstall", "Install")}
            for it in self.preview.items:
                action = it.action
                if it.object_type in ("", "Package") and action == "Replaced" and (it.name, it.arch) not in replacements:
                    action = "Obsoleted (will be removed)"
                lines.append("%s  %s-%s.%s" % (action, it.name, it.evr, it.arch))
            with VerticalScroll(id="tx-scroll"):
                yield Static("\n".join(lines) or "Nothing to do.", id="tx-body", markup=False)
            with Horizontal(id="confirm-buttons"):
                yield Button("Continue", id="confirm-yes", variant="primary")
                yield Button("Cancel", id="confirm-no")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "confirm-yes")

    def action_cancel(self) -> None:
        self.dismiss(False)


class UpdateCenterApp(App):
    """Display available updates and run all service calls in workers."""

    TITLE = "AvalonOS Update Center"
    CSS = """
    Screen { background: $background; color: $foreground; }
    #restart-banner { background: $accent; color: $foreground; text-style: bold;
        height: auto; padding: 0 1; display: none; }
    #tabs { height: 1fr; }
    TabPane { padding: 0 1; }
    DataTable { height: 1fr; background: $surface; }
    #rpm-summary { height: 1; padding: 0 1; }
    #status { height: 1; padding: 0 1; }
    #progress { height: 1; padding: 0 1; }
    ModalScreen { align: center middle; background: $background 70%; }
    #info-dialog, #confirm-dialog, #tx-preview { background: $surface; border: solid $primary;
        padding: 1 2; width: 80%; height: auto; max-height: 90%; }
    #info-dialog { height: 85%; }
    #info-scroll, #tx-scroll { height: 1fr; }
    #info-body { height: auto; }
    .dialog-title { text-style: bold; color: $accent; margin-bottom: 1; }
    .hint { height: 1; margin-top: 1; }
    #confirm-buttons { height: auto; margin-top: 1; }
    #confirm-buttons Button { margin-right: 2; }
    """
    BINDINGS = [
        ("space", "toggle_selection", "Select"),
        ("a", "select_all", "Select all"),
        ("s", "select_security", "Security"),
        ("i", "package_info", "Info"),
        ("enter", "package_info", "Info"),
        ("u", "update_selected", "Update selected"),
        ("f", "full_update", "Full update"),
        ("r", "refresh", "Refresh"),
        ("q", "quit", "Quit"),
    ]

    def __init__(self, services: Services, *, apply_theme=palette.install_theme, **kw) -> None:
        super().__init__(**kw)
        self.services = services
        self.apply_theme = apply_theme
        self.selected = set()
        self.flatpak_selected = set()
        self.busy = False
        self.transaction_running = False
        self.restart_status = None
        self.rpm_updates = []
        self.flatpak_updates = []
        self._uc_loading = False
        self._uc_closing = False
        self._uc_theme_message = None

    def compose(self) -> ComposeResult:
        yield Header()
        yield Static("", id="restart-banner", markup=False)
        with TabbedContent(id="tabs"):
            with TabPane("System", id="tab-system"):
                yield DataTable(id="rpm-table", cursor_type="row")
                yield Static("0 updates, 0 security, 0 selected", id="rpm-summary")
            with TabPane("Flatpak", id="tab-flatpak"):
                yield DataTable(id="flatpak-table", cursor_type="row")
        yield ProgressBar(total=100, show_eta=False, id="progress")
        yield Static("Ready", id="status", markup=False)
        yield Footer()

    def on_mount(self) -> None:
        self._uc_theme_message = self.apply_theme(self)
        if self._uc_theme_message:
            self.set_status(self._uc_theme_message)
        self.query_one("#rpm-table", DataTable).add_columns("Sel", "Package", "Installed", "Available", "Repo", "Type")
        self.query_one("#flatpak-table", DataTable).add_columns("Sel", "App", "Branch", "Origin", "Installation", "Version")
        self.start_load()

    def set_status(self, message: str) -> None:
        self.query_one("#status", Static).update(strip_controls(message).replace("\n", " ").replace("\t", " "))

    def set_progress(self, message: str, fraction: Optional[float]) -> None:
        self.set_status(message)
        bar = self.query_one("#progress", ProgressBar)
        if fraction is None:
            bar.update(total=None)
        else:
            bar.update(total=100, progress=max(0, min(100, fraction * 100)))

    def progress_callback(self, message: str, fraction: Optional[float]) -> None:
        self.call_from_thread(self.set_progress, message, fraction)

    def start_load(self) -> None:
        if self.busy or self._uc_loading or self._uc_closing:
            return
        self._uc_loading = True
        self.load_updates()

    @work(thread=True, exclusive=True, group="load")
    def load_updates(self) -> None:
        try:
            problems = []
            try:
                self.services.rpm.refresh(self.progress_callback)
                rpm = self.services.rpm.list_updates()
                self.call_from_thread(self.show_rpm, rpm)
            except BackendError as exc:
                problems.append(str(exc))
            # Flatpak and the restart check do not depend on the RPM side.
            try:
                flatpak = self.services.flatpak.list_updates()
                self.call_from_thread(self.show_flatpak, flatpak)
            except BackendError as exc:
                problems.append("Flatpak: %s" % exc)
            restart = self.services.check_restart()
            self.call_from_thread(self.show_restart, restart)
            err = getattr(self.services.rpm, "advisory_error", "") or ""
            parts = list(problems)
            if err:
                parts.append(err if "advisory data unavailable" in err else "advisory data unavailable")
            msg = "; ".join(parts) or self._uc_theme_message or "Updates loaded."
            self.call_from_thread(self.load_finished, msg)
        except Exception as exc:  # never let a worker error kill the app
            self.call_from_thread(self.load_finished, "Unexpected error: %s" % exc)

    def load_finished(self, message: str) -> None:
        self._uc_loading = False
        self.query_one("#progress", ProgressBar).update(total=100, progress=0)
        self.set_status(message)

    def show_rpm(self, updates) -> None:
        self.rpm_updates = list(updates)
        self.selected.intersection_update(item.key for item in self.rpm_updates)
        table = self.query_one("#rpm-table", DataTable)
        table.clear()
        for item in self.rpm_updates:
            if item.is_security:
                kind = Text("SECURITY %s" % item.severity, style=self.get_css_variables().get("avalonos-security", self.get_css_variables()["accent"]))
            else:
                kind = Text(", ".join(dict.fromkeys(a.type for a in item.advisories if a.type)))
            mark = Text("[x]" if item.key in self.selected else "[ ]")
            table.add_row(mark, Text(strip_controls(item.name)), Text(strip_controls(item.installed_evr)),
                          Text(strip_controls(item.available_evr)), Text(strip_controls(item.repo_id)), kind, key=item.key)
        self.update_summary()

    def show_flatpak(self, updates) -> None:
        self.flatpak_updates = list(updates)
        self.flatpak_selected.intersection_update(item.key for item in self.flatpak_updates)
        table = self.query_one("#flatpak-table", DataTable)
        table.clear()
        for item in self.flatpak_updates:
            mark = Text("[x]" if item.key in self.flatpak_selected else "[ ]")
            table.add_row(mark, Text(strip_controls(item.name)), Text(strip_controls(item.branch)), Text(strip_controls(item.origin)),
                          Text(strip_controls(item.installation)), Text(strip_controls(item.new_version)), key=item.key)

    def show_restart(self, status) -> None:
        self.restart_status = status
        banner = self.query_one("#restart-banner", Static)
        banner.display = status.reboot_required
        if status.reboot_required:
            reasons = ", ".join(status.reasons) or "system updates"
            banner.update("Restart required: %s. AvalonOS never restarts automatically." % reasons)
        if status.error:
            self.set_status(status.error)

    def update_summary(self) -> None:
        err = getattr(self.services.rpm, "advisory_error", "") or ""
        self.query_one("#rpm-summary", Static).update(rpm_summary_text(
            len(self.rpm_updates),
            sum(item.is_security for item in self.rpm_updates),
            len(self.selected), err))
        if err:
            self.set_status(err if err.startswith("advisory") else "advisory data unavailable")

    def system_active(self) -> bool:
        return self.query_one("#tabs", TabbedContent).active == "tab-system"

    def cursor_key(self, system: bool) -> Optional[str]:
        table = self.query_one("#rpm-table" if system else "#flatpak-table", DataTable)
        if not table.row_count:
            return None
        return table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value

    def action_toggle_selection(self) -> None:
        system = self.system_active()
        key = self.cursor_key(system)
        if key is None:
            return
        selected = self.selected if system else self.flatpak_selected
        if key in selected:
            selected.remove(key)
        else:
            selected.add(key)
        table = self.query_one("#rpm-table" if system else "#flatpak-table", DataTable)
        table.update_cell_at((table.cursor_row, 0), Text("[x]" if key in selected else "[ ]"))
        if system:
            self.update_summary()

    def action_select_all(self) -> None:
        system = self.system_active()
        items = self.rpm_updates if system else self.flatpak_updates
        selected = self.selected if system else self.flatpak_selected
        keys = {item.key for item in items}
        selected.clear() if keys and selected == keys else selected.update(keys)
        (self.show_rpm if system else self.show_flatpak)(items)

    def action_select_security(self) -> None:
        if not self.system_active():
            return
        err = getattr(self.services.rpm, "advisory_error", "") or ""
        if err:
            self.set_status("Cannot filter to security updates: advisory data unavailable")
            return
        self.selected = {item.key for item in self.rpm_updates if item.is_security}
        self.show_rpm(self.rpm_updates)

    def action_package_info(self) -> None:
        if self.system_active():
            key = self.cursor_key(True)
            if key:
                self.push_screen(PackageInfoScreen(key))

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        # DataTable consumes Enter itself; route it to the info view.
        if event.data_table.id == "rpm-table":
            self.action_package_info()

    def action_refresh(self) -> None:
        self.start_load()

    def action_update_selected(self) -> None:
        if self.busy or self._uc_loading or self._uc_closing:
            return
        system = self.system_active()
        keys = sorted(self.selected if system else self.flatpak_selected)
        if not keys:
            self.set_status("Select updates first.")
            return
        if system:
            self.busy = True
            self.prepare_preview("rpm", keys)
        else:
            self.busy = True
            self.transaction_running = True
            self.run_transaction("flatpak", keys)

    def action_full_update(self) -> None:
        if not self.busy and not self._uc_loading and not self._uc_closing:
            self.push_screen(ConfirmFullUpdateScreen(len(self.rpm_updates)), self.confirm_full_update)

    def confirm_full_update(self, confirmed: bool) -> None:
        if confirmed and not self.busy and not self._uc_loading and not self._uc_closing:
            self.busy = True
            self.prepare_preview("full", [])

    def on_preview_ready(self, preview: TransactionPreview) -> None:
        if not preview.ok:
            self.busy = False
            self.transaction_finished("Dependency resolution failed." + (
                (" — " + "; ".join(preview.problems[:3])) if preview.problems else ""))
            return
        self.push_screen(TransactionPreviewScreen(preview), self.on_preview_answered)

    def on_preview_answered(self, confirmed: bool) -> None:
        if confirmed and not self._uc_closing:
            self.transaction_running = True
            self.run_transaction("commit", [])
        else:
            self.cancel_pending_preview()

    def cancel_pending_preview(self) -> None:
        self.busy = True
        self.run_cancel_preview()

    @work(thread=True, exclusive=True, group="preview")
    def prepare_preview(self, kind: str, keys) -> None:
        try:
            if kind == "full":
                preview = self.services.rpm.preview_full_update()
            else:
                preview = self.services.rpm.preview_update(keys)
            self.call_from_thread(self.on_preview_ready, preview)
        except BackendError as exc:
            self.call_from_thread(self.transaction_finished, str(exc))
        except Exception as exc:
            self.call_from_thread(self.transaction_finished, "Unexpected error: %s" % exc)

    @work(thread=True, exclusive=True, group="preview")
    def run_cancel_preview(self) -> None:
        try:
            self.services.rpm.cancel_preview()
        except Exception:
            pass
        self.call_from_thread(self.transaction_finished, "Transaction cancelled.")

    @work(thread=True, exclusive=True, group="transaction")
    def run_transaction(self, kind: str, keys) -> None:
        try:
            if kind == "commit" or kind == "full":
                result = self.services.rpm.commit_preview(self.progress_callback)
            elif kind == "rpm":
                result = self.services.rpm.commit_preview(self.progress_callback)
            else:
                result = self.services.flatpak.update(keys, self.progress_callback)
            if result.ok:
                if kind == "flatpak":
                    updates = self.services.flatpak.list_updates()
                    self.call_from_thread(self.flatpak_transaction_done, updates)
                else:
                    updates = self.services.rpm.list_updates()
                    self.call_from_thread(self.rpm_transaction_done, updates)
                    restart = self.services.check_restart()
                    self.call_from_thread(self.show_restart, restart)
                    if restart.reboot_required:
                        self.services.notify_reboot(restart)
            self.call_from_thread(self.transaction_finished,
                                  result.message if result.ok else failure_text(result))
        except BackendError as exc:
            self.call_from_thread(self.transaction_finished, str(exc))
        except Exception as exc:  # never let a worker error kill the app
            self.call_from_thread(self.transaction_finished, "Unexpected error: %s" % exc)
        finally:
            self.transaction_running = False

    def rpm_transaction_done(self, updates) -> None:
        self.selected.clear()
        self.show_rpm(updates)

    def flatpak_transaction_done(self, updates) -> None:
        self.flatpak_selected.clear()
        self.show_flatpak(updates)

    def transaction_finished(self, message: str) -> None:
        self.busy = False
        self.query_one("#progress", ProgressBar).update(total=100, progress=0)
        self.set_status(message)

    async def action_quit(self) -> None:
        """Close the daemon session off the event loop, then exit. Uses
        asyncio.to_thread (not a Textual worker + call_from_thread, which can
        deadlock while the app is shutting down). main() closes it again
        (idempotent) and stops the helper services after exit."""
        if self._uc_closing:
            return
        self._uc_closing = True
        self.set_status("Closing…")
        if not self.transaction_running:
            try:
                await asyncio.to_thread(self.services.rpm.close)
            except BackendError:
                pass  # exiting anyway; main() retries and stops the helpers
        self.exit()
