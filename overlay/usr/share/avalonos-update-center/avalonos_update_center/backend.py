"""Backend interface for the AvalonOS Update Center.

The UI talks ONLY to these types. Every method here may block (D-Bus,
subprocess, network): the UI must call them from a Textual worker thread
(``@work(thread=True)``) and hand results back with ``call_from_thread``.
Progress callbacks are invoked from that worker thread too.

Implementations:
  - ``dnf5daemon.Dnf5DaemonBackend``: dnf5daemon-server on the system bus
    (dasbus). Authorization is polkit's job (auth_admin for wheel); there
    is no root helper. gpgcheck is never disabled.
  - ``flatpak.FlatpakCliBackend``: the ``flatpak`` CLI, manual updates only.
  - ``restart.check_restart``: needs-restarting (reboot is notify-only).
  - ``fake.FakeBackend`` / ``fake.FakeFlatpakBackend``: in-memory, for tests.

Python 3.9+ compatible on purpose (tests also run on a 3.9 host).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Optional, Sequence, Tuple

try:  # Protocol is 3.8+; keep import local and simple
    from typing import Protocol
except ImportError:  # pragma: no cover
    Protocol = object  # type: ignore

#: Progress callback: (message, fraction 0.0-1.0 or None when unknown).
Progress = Callable[[str, Optional[float]], None]


class BackendError(Exception):
    """A backend operation failed; ``str(exc)`` is safe to show the user."""


class AuthorizationDenied(BackendError):
    """polkit refused (wrong password, cancelled prompt, not in wheel)."""


class BackendUnavailable(BackendError):
    """The service is missing (dnf5daemon-server not installed / no bus)."""


# Advisory types as dnf5 reports them.
SECURITY = "security"
BUGFIX = "bugfix"
ENHANCEMENT = "enhancement"
NEWPACKAGE = "newpackage"


@dataclass(frozen=True)
class Advisory:
    advisory_id: str          # e.g. FEDORA-2026-0123abcd
    type: str                 # security | bugfix | enhancement | newpackage
    severity: str = ""        # Critical | Important | Moderate | Low | "" (none)
    title: str = ""


@dataclass(frozen=True)
class UpdateItem:
    """One available package upgrade."""
    name: str                 # e.g. "openssl-libs"
    arch: str                 # e.g. "x86_64" / "noarch"
    installed_evr: str        # e.g. "1:3.5.1-1.fc44"
    available_evr: str        # e.g. "1:3.5.1-3.fc44"
    repo_id: str              # e.g. "updates"
    summary: str = ""
    download_size: int = 0    # bytes, 0 when unknown
    advisories: Tuple[Advisory, ...] = ()

    @property
    def key(self) -> str:
        """Stable id for selection and package_info(): ``name.arch``."""
        return "%s.%s" % (self.name, self.arch)

    @property
    def is_security(self) -> bool:
        return any(a.type == SECURITY for a in self.advisories)

    @property
    def severity(self) -> str:
        """Highest security severity among advisories, or "" if none."""
        order = {"critical": 4, "important": 3, "moderate": 2, "low": 1}
        best, rank = "", 0
        for a in self.advisories:
            if a.type == SECURITY and order.get(a.severity.lower(), 0) > rank:
                best, rank = a.severity, order[a.severity.lower()]
        return best


@dataclass(frozen=True)
class ChangelogEntry:
    timestamp: int            # unix seconds
    author: str
    text: str


@dataclass(frozen=True)
class PackageInfo:
    """Details for the info / changelog view of one UpdateItem.key."""
    name: str
    arch: str
    installed_evr: str
    available_evr: str
    repo_id: str
    summary: str
    description: str
    url: str = ""
    license: str = ""
    download_size: int = 0
    install_size: int = 0
    changelog: Tuple[ChangelogEntry, ...] = ()   # newest first, at most ~20
    advisories: Tuple[Advisory, ...] = ()
    #: "available" = changelog of the new build; "installed" = the repos had
    #: no changelog metadata ("other" is not downloaded by default), so this
    #: is the installed build's changelog. The UI must label it.
    changelog_source: str = "available"


@dataclass(frozen=True)
class TransactionResult:
    ok: bool
    message: str                       # one line for the UI
    upgraded: Tuple[str, ...] = ()     # "name-evr.arch" strings actually upgraded
    details: Tuple[str, ...] = ()      # extra lines (resolver problems etc.)


@dataclass(frozen=True)
class TransactionItem:
    """One item from a resolved dnf5daemon transaction."""
    object_type: str          # "Package" etc.
    action: str               # Upgrade, Install, Remove, Downgrade, Replaced, ...
    name: str
    evr: str
    arch: str

    @property
    def key(self) -> str:
        return "%s.%s" % (self.name, self.arch)


@dataclass(frozen=True)
class TransactionPreview:
    """Resolve-only result (P-L13-011). do_transaction has not run yet."""
    ok: bool
    items: Tuple[TransactionItem, ...] = ()
    problems: Tuple[str, ...] = ()
    needs_confirm: bool = False
    beyond_selection: Tuple[str, ...] = ()


def classify_preview(items, selected_keys=(), full=False):
    """Return confirmation requirements for resolved transaction items."""
    selected = set(selected_keys)
    reasons = []
    replacements = {(it.name, it.arch) for it in items if it.object_type in ("", "Package")
                    and it.action in ("Upgrade", "Downgrade", "Reinstall", "Install")}
    for it in items:
        if it.object_type != "Package" and it.object_type:
            if it.action != "Replaced":
                reasons.append("%s %s %s" % (it.action or "change", it.object_type, it.name or it.key))
            continue
        if it.action == "Replaced":
            if (it.name, it.arch) not in replacements:
                reasons.append("obsoleted %s-%s.%s" % (it.name, it.evr, it.arch))
            continue
        if it.action in ("Remove", "Downgrade", "Obsoleted"):
            reasons.append("%s %s-%s.%s" % (it.action, it.name, it.evr, it.arch))
            continue
        if it.action in ("Upgrade", "Install"):
            if full:
                if it.action == "Install":
                    reasons.append("extra install %s-%s.%s" % (it.name, it.evr, it.arch))
            elif it.key not in selected:
                reasons.append("extra %s %s-%s.%s" % (it.action.lower(), it.name, it.evr, it.arch))
            continue
        reasons.append("%s %s-%s.%s" % (it.action or "change", it.name, it.evr, it.arch))
    return (bool(reasons), tuple(reasons))


@dataclass(frozen=True)
class RestartStatus:
    reboot_required: bool
    reasons: Tuple[str, ...] = ()      # e.g. ("kernel", "glibc")
    error: str = ""                    # non-empty if the check itself failed


@dataclass(frozen=True)
class FlatpakUpdate:
    ref: str                  # e.g. "app/md.obsidian.Obsidian/x86_64/stable"
    app_id: str               # e.g. "md.obsidian.Obsidian"
    name: str                 # display name ("Obsidian"), may equal app_id
    branch: str
    origin: str               # remote, e.g. "flathub"
    installation: str         # "system" or "user"
    new_version: str = ""

    @property
    def key(self) -> str:
        return "%s:%s" % (self.installation, self.ref)


class Backend(Protocol):
    """RPM updates via dnf5daemon. All methods block; call from a worker."""

    def refresh(self, progress: Optional[Progress] = None) -> None:
        """Load repo metadata (no auth needed)."""

    def list_updates(self) -> Sequence[UpdateItem]:
        """Available upgrades for installed packages, sorted by name."""

    def package_info(self, key: str) -> PackageInfo:
        """Info + changelog for UpdateItem.key. Raises BackendError."""

    def update_packages(self, keys: Sequence[str],
                        progress: Optional[Progress] = None) -> TransactionResult:
        """Upgrade the selected UpdateItem.keys (and needed deps).
        Triggers the polkit prompt. Raises AuthorizationDenied on refusal."""

    def full_system_update(self, progress: Optional[Progress] = None) -> TransactionResult:
        """Upgrade everything (``dnf upgrade`` equivalent). Polkit prompt."""

    def preview_update(self, keys: Sequence[str]) -> TransactionPreview:
        """Resolve an upgrade of the selected keys; do not authorize yet."""

    def preview_full_update(self) -> TransactionPreview:
        """Resolve a full upgrade; do not authorize yet."""

    def commit_preview(self, progress: Optional[Progress] = None) -> TransactionResult:
        """Run the pending resolved transaction (polkit prompt happens here)."""

    def cancel_preview(self) -> None:
        """Drop a pending preview. Safe to call twice."""

    def close(self) -> None:
        """Release the daemon session. Safe to call twice."""


class FlatpakBackend(Protocol):
    """Manual Flatpak updates (AvalonOS has no Flatpak timer)."""

    def list_updates(self) -> Sequence[FlatpakUpdate]:
        ...

    def update(self, keys: Sequence[str],
               progress: Optional[Progress] = None) -> TransactionResult:
        """Update the given FlatpakUpdate.keys; empty = all listed."""


RestartChecker = Callable[[], RestartStatus]


@dataclass
class Services:
    """What the App receives. Tests pass fakes; main() passes the real ones."""
    rpm: Backend
    flatpak: FlatpakBackend
    check_restart: RestartChecker
    #: Called with the result of a successful RPM transaction when a reboot
    #: is now needed. Notify-only: must never reboot.
    notify_reboot: Callable[[RestartStatus], None] = field(default=lambda s: None)
