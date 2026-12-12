"""In-memory fakes of the backend interface for tests and --demo."""
from __future__ import annotations

import threading
import time
from typing import Dict, List, Optional, Sequence

from .backend import (Advisory, AuthorizationDenied, BackendError, ChangelogEntry,
                      FlatpakUpdate, PackageInfo, Progress, RestartStatus,
                      TransactionItem, TransactionPreview, TransactionResult, UpdateItem,
                      classify_preview, SECURITY, BUGFIX, ENHANCEMENT)
from .sanitize import sanitize_text


def sample_updates() -> List[UpdateItem]:
    return [
        UpdateItem("kernel-core", "x86_64", "6.17.4-300.fc44", "6.17.7-300.fc44",
                   "updates", "The Linux kernel", 18_000_000,
                   (Advisory("FEDORA-2026-a1b2c3d4e5", SECURITY, "Important",
                             "kernel security update"),)),
        UpdateItem("openssl-libs", "x86_64", "1:3.5.1-1.fc44", "1:3.5.1-3.fc44",
                   "updates", "A general purpose cryptography library", 2_400_000,
                   (Advisory("FEDORA-2026-f00dfeed01", SECURITY, "Critical",
                             "openssl security update"),)),
        UpdateItem("waybar", "x86_64", "0.12.0-2.fc44", "0.12.0-4.fc44",
                   "updates", "Highly customizable Wayland bar", 900_000,
                   (Advisory("FEDORA-2026-0badc0de02", BUGFIX, "", "waybar bugfix"),)),
        UpdateItem("python3-textual", "noarch", "4.0.0-4.fc44", "4.0.0-5.fc44",
                   "updates", "TUI framework for Python", 1_100_000,
                   (Advisory("FEDORA-2026-ab12cd34ef", ENHANCEMENT, "", "textual rebuild"),)),
        UpdateItem("avalonos-desktop-tools", "noarch", "0.1.1-2.fc44", "0.1.2-1.fc44",
                   "avalonos", "AvalonOS desktop helpers", 60_000, ()),
    ]


def sample_flatpaks() -> List[FlatpakUpdate]:
    return [FlatpakUpdate("app/md.obsidian.Obsidian/x86_64/stable", "md.obsidian.Obsidian",
                          "Obsidian", "stable", "flathub", "system", "1.10.2")]


class FakeBackend:
    """Configurable fake. Knobs:
       deny_auth: next transaction raises AuthorizationDenied
       fail_with: next transaction returns ok=False with this message
       delay: seconds each blocking call sleeps (exercise worker threads)
       calls: list of (method, args) for assertions
    """

    def __init__(self, updates: Optional[Sequence[UpdateItem]] = None, *,
                 delay: float = 0.0) -> None:
        self._updates: Dict[str, UpdateItem] = {
            u.key: u for u in (sample_updates() if updates is None else updates)}
        self.delay = delay
        self.deny_auth = False
        self.fail_with: Optional[str] = None
        self.fail_advisories = False
        self.advisory_error = ""
        self.preview_items = None  # type: Optional[List[TransactionItem]]
        self._pending = None  # type: Optional[TransactionPreview]
        self._pending_keys = ()  # type: tuple
        self.calls: List[tuple] = []
        self.closed = False
        self._lock = threading.Lock()

    def _sleep(self) -> None:
        if self.delay:
            time.sleep(self.delay)

    def refresh(self, progress: Optional[Progress] = None) -> None:
        self.calls.append(("refresh", ()))
        if progress:
            progress("Loading repositories", None)
        self._sleep()

    def list_updates(self) -> Sequence[UpdateItem]:
        self.calls.append(("list_updates", ()))
        self._sleep()
        if self.fail_advisories:
            self.advisory_error = "advisory data unavailable"
        else:
            self.advisory_error = ""
        with self._lock:
            items = sorted(self._updates.values(), key=lambda u: (u.name, u.arch))
        if self.fail_advisories:
            items = [UpdateItem(u.name, u.arch, u.installed_evr, u.available_evr,
                                u.repo_id, u.summary, u.download_size, ()) for u in items]
        return items

    def package_info(self, key: str) -> PackageInfo:
        self.calls.append(("package_info", (key,)))
        self._sleep()
        u = self._updates.get(key)
        if u is None:
            raise BackendError("No update for %s" % key)
        return PackageInfo(
            u.name, u.arch, u.installed_evr, u.available_evr, u.repo_id, u.summary,
            "%s: long description from the fake backend." % u.summary,
            url="https://example.invalid/%s" % u.name, license="MIT",
            download_size=u.download_size, install_size=u.download_size * 3,
            changelog=(ChangelogEntry(1764288000, "Fake Packager <fake@example.invalid> - %s" % u.available_evr,
                                      "- Fix the thing\n- Rebuild"),
                       ChangelogEntry(1761696000, "Fake Packager <fake@example.invalid> - %s" % u.installed_evr,
                                      "- Initial")),
            advisories=u.advisories)

    def _transact(self, keys: Sequence[str], progress: Optional[Progress]) -> TransactionResult:
        if self.deny_auth:
            self.deny_auth = False
            raise AuthorizationDenied("Not authorized: the administrator password was not accepted.")
        if self.fail_with:
            msg, self.fail_with = self.fail_with, None
            return TransactionResult(False, msg, (), ("fake resolver problem",))
        done = []
        for i, k in enumerate(keys):
            if progress:
                progress("Upgrading %s" % k, (i + 1) / max(1, len(keys)))
            self._sleep()
            with self._lock:
                u = self._updates.pop(k, None)
            if u:
                done.append("%s-%s.%s" % (u.name, u.available_evr, u.arch))
        return TransactionResult(True, "Upgraded %d package(s)." % len(done), tuple(done))

    def update_packages(self, keys: Sequence[str],
                        progress: Optional[Progress] = None) -> TransactionResult:
        self.calls.append(("update_packages", tuple(keys)))
        unknown = [k for k in keys if k not in self._updates]
        if unknown:
            raise BackendError("Not upgradable: %s" % ", ".join(unknown))
        return self._transact(list(keys), progress)

    def full_system_update(self, progress: Optional[Progress] = None) -> TransactionResult:
        self.calls.append(("full_system_update", ()))
        return self._transact(sorted(self._updates), progress)

    def _preview_from(self, keys, full: bool) -> TransactionPreview:
        if self.preview_items is not None:
            items = tuple(self.preview_items)
        else:
            with self._lock:
                src = list(self._updates.values()) if full or not keys else [
                    self._updates[k] for k in keys if k in self._updates]
            items = tuple(TransactionItem("Package", "Upgrade", u.name, u.available_evr, u.arch)
                          for u in src)
        need, reasons = classify_preview(items, keys, full=full)
        preview = TransactionPreview(True, items, (), need, reasons)
        self._pending = preview
        self._pending_keys = tuple(keys) if not full else tuple(it.key for it in items if it.action == "Upgrade")
        return preview

    def preview_update(self, keys: Sequence[str]) -> TransactionPreview:
        self.calls.append(("preview_update", tuple(keys)))
        self._sleep()
        return self._preview_from(list(keys), full=False)

    def preview_full_update(self) -> TransactionPreview:
        self.calls.append(("preview_full_update", ()))
        self._sleep()
        return self._preview_from([], full=True)

    def commit_preview(self, progress: Optional[Progress] = None) -> TransactionResult:
        self.calls.append(("commit_preview", ()))
        if self._pending is None:
            raise BackendError("No pending preview")
        if not self._pending.ok:
            raise BackendError("Cannot commit a failed preview")
        keys = list(self._pending_keys)
        self._pending = None
        return self._transact(keys, progress)

    def cancel_preview(self) -> None:
        self.calls.append(("cancel_preview", ()))
        self._pending = None

    def close(self) -> None:
        self.closed = True
        self._pending = None


class FakeFlatpakBackend:
    def __init__(self, updates: Optional[Sequence[FlatpakUpdate]] = None) -> None:
        self._updates = {u.key: u for u in (sample_flatpaks() if updates is None else updates)}
        self.calls: List[tuple] = []
        self.fail_with: Optional[str] = None

    def list_updates(self) -> Sequence[FlatpakUpdate]:
        self.calls.append(("list_updates", ()))
        return sorted(self._updates.values(), key=lambda u: u.app_id)

    def update(self, keys: Sequence[str], progress: Optional[Progress] = None) -> TransactionResult:
        self.calls.append(("update", tuple(keys)))
        if self.fail_with:
            msg, self.fail_with = self.fail_with, None
            return TransactionResult(False, msg)
        keys = list(keys) or sorted(self._updates)
        done = []
        for k in keys:
            u = self._updates.pop(k, None)
            if u:
                if progress:
                    progress("Updating %s" % u.app_id, None)
                done.append(u.ref)
        return TransactionResult(True, "Updated %d Flatpak(s)." % len(done), tuple(done))


class FakeRestart:
    """Callable RestartChecker. Set .status to change the answer."""

    def __init__(self, status: Optional[RestartStatus] = None) -> None:
        self.status = status or RestartStatus(False)
        self.calls = 0

    def __call__(self) -> RestartStatus:
        self.calls += 1
        return self.status
