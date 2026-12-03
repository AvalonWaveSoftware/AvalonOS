"""RPM backend over dnf5daemon-server (org.rpm.dnf.v0) on the system bus.

Security model (approved design):
  * No root helper. The unprivileged app asks dnf5daemon-server; the daemon
    asks polkit. AvalonOS's rule (50-avalonos-update-center.rules) gives
    wheel auth_admin (a password every time) for the transaction actions.
  * gpgcheck is never weakened: sessions are opened WITHOUT a "config"
    override (that is the only way a client could change gpgcheck, and it
    is polkit-gated as org.rpm.dnf.v0.base.Config.override), and no
    option of any call disables signature checks. Repo key import is
    denied by the AvalonOS polkit rule (org.rpm.dnf.v0.rpm.Repo.confirm_key
    returns NO for non-root, and that rule sorts before
    dnf5daemon-server-polkit's org.rpm.dnf.v0.rules). A confirm_key(False)
    handler remains only as defense in depth. New keys must come from a
    package (fedora-gpg-keys, avalonos) or an admin at a shell.
  * Every call blocks; the UI runs them in Textual worker threads.
"""
from __future__ import annotations

import threading
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .backend import (Advisory, AuthorizationDenied, BackendError, BackendUnavailable,
                      ChangelogEntry, PackageInfo, Progress, TransactionItem,
                      TransactionPreview, TransactionResult, UpdateItem, classify_preview)
from .sanitize import strip_controls


def _S(value, keep_newlines=True):
    text = strip_controls(value)
    if not keep_newlines:
        text = text.replace('\n', ' ').replace('\t', ' ')
    return text


SERVICE = "org.rpm.dnf.v0"
MANAGER_PATH = "/org/rpm/dnf/v0"
IFACE_MANAGER = "org.rpm.dnf.v0.SessionManager"
IFACE_BASE = "org.rpm.dnf.v0.Base"
IFACE_RPM = "org.rpm.dnf.v0.rpm.Rpm"
IFACE_GOAL = "org.rpm.dnf.v0.Goal"
IFACE_ADVISORY = "org.rpm.dnf.v0.Advisory"
IFACE_REPO = "org.rpm.dnf.v0.rpm.Repo"

# Long-running calls (metadata download, the transaction itself).
TIMEOUT_MS = 4 * 60 * 60 * 1000
SHORT_TIMEOUT_MS = 10 * 60 * 1000
COMMENT = "AvalonOS Update Center"
LIST_ATTRS = ["name", "arch", "evr", "repo_id", "summary", "download_size"]
INFO_ATTRS = LIST_ATTRS + ["description", "url", "license", "install_size", "changelogs"]
ADVISORY_ATTRS = ["name", "type", "severity", "title", "collections"]
CHANGELOG_LIMIT = 20

# Option keys this module may send. Tests assert nothing else is ever sent;
# in particular no "config" (gpgcheck overrides) and nothing gpg-related.
ALLOWED_OPTION_KEYS = frozenset({
    "load_system_repo", "load_available_repos", "locale",
    "package_attrs", "scope", "patterns", "latest-limit", "with_nevra",
    "with_provides", "with_filenames", "with_binaries", "with_src", "icase",
    "advisory_attrs", "availability", "contains_pkgs",
    "interactive", "allow_erasing", "comment",
})

_AUTH_MARKERS = ("not authorized", "notauthorized", "accessdenied", "access denied",
                 "authentication", "polkit", "authorization")


def _variant(value: Any):
    """Pack a Python value as a GLib.Variant for an a{sv} entry."""
    from gi.repository import GLib
    if isinstance(value, bool):
        return GLib.Variant("b", value)
    if isinstance(value, int):
        return GLib.Variant("i", value)
    if isinstance(value, str):
        return GLib.Variant("s", value)
    if isinstance(value, (list, tuple)):
        return GLib.Variant("as", [str(v) for v in value])
    raise TypeError("unsupported option value %r" % (value,))


def opts(**kw: Any) -> Dict[str, Any]:
    """Build an a{sv} dict. Keys use '_' for '-' (latest_limit)."""
    out = {}
    for k, v in kw.items():
        key = k.replace("_limit", "-limit") if k == "latest_limit" else k
        if key not in ALLOWED_OPTION_KEYS:
            raise ValueError("option %r is not allowed" % key)
        out[key] = _variant(v)
    return out


def _err(exc: BaseException) -> BackendError:
    text = strip_controls(str(exc) or exc.__class__.__name__)
    low = text.lower()
    if any(m in low for m in _AUTH_MARKERS):
        return AuthorizationDenied("Not authorized: %s" % text)
    if "serviceunknown" in low or "name has no owner" in low or "was not provided by any .service" in low:
        return BackendUnavailable("dnf5daemon-server is not available: %s" % text)
    return BackendError(text)


def unpack(value: Any) -> Any:
    """dasbus returns a{sv} values as GLib.Variant: unpack recursively."""
    if hasattr(value, "unpack") and hasattr(value, "get_type_string"):
        return value.unpack()  # GLib.Variant.unpack() is recursive
    if isinstance(value, dict):
        return {unpack(k): unpack(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return type(value)(unpack(v) for v in value)
    return value


def _evr(pkg: Dict[str, Any]) -> str:
    return str(pkg.get("evr", ""))


class _GLibLoop:
    """One GLib main loop thread so dnf5daemon signals (progress, key
    import requests) are dispatched while a worker thread blocks."""

    _lock = threading.Lock()
    _thread: Optional[threading.Thread] = None

    @classmethod
    def ensure(cls) -> None:
        with cls._lock:
            if cls._thread and cls._thread.is_alive():
                return
            from gi.repository import GLib
            loop = GLib.MainLoop()
            cls._thread = threading.Thread(target=loop.run, name="glib-loop", daemon=True)
            cls._thread.start()


class Dnf5DaemonBackend:
    """Implements backend.Backend. ``bus`` is injectable for tests: any object
    with get_proxy(service, path, interface_name=...)."""

    def __init__(self, bus: Any = None, *, start_loop: bool = True,
                 locale: Optional[str] = None) -> None:
        if bus is None:
            try:
                from dasbus.connection import SystemMessageBus
                bus = SystemMessageBus()
            except Exception as exc:  # no system bus
                raise BackendUnavailable("Cannot reach the system bus: %s" % exc)
        self._bus = bus
        self._locale = locale
        if start_loop:
            _GLibLoop.ensure()
        self._lock = threading.RLock()
        self._session: Optional[str] = None
        self._progress: Optional[Progress] = None
        self._signals: List[Tuple[Any, Callable]] = []
        self.refused_keys: List[str] = []
        self.advisory_error = ""
        self._pending = None  # type: Optional[TransactionPreview]
        self._pending_path = None  # type: Optional[str]

    # ---- session plumbing -------------------------------------------------
    def _proxy(self, path: str, iface: str):
        return self._bus.get_proxy(SERVICE, path, interface_name=iface)

    def _open(self) -> str:
        with self._lock:
            if self._session:
                return self._session
            mgr = self._proxy(MANAGER_PATH, IFACE_MANAGER)
            o = {"load_system_repo": True, "load_available_repos": True}
            if self._locale:
                o["locale"] = self._locale
            try:
                # NOTE: never a "config" key: no gpgcheck/repo overrides.
                path = mgr.open_session(opts(**o))
            except Exception as exc:
                raise _err(exc)
            self._session = str(path)
            self._connect_signals(self._session)
            return self._session

    def _connect_signals(self, path: str) -> None:
        base = self._proxy(path, IFACE_BASE)
        rpm = self._proxy(path, IFACE_RPM)
        repo = self._proxy(path, IFACE_REPO)

        def mine(p: Any) -> bool:
            return str(p) == path

        def on_dl_new(p, did, desc, total):
            if mine(p) and self._progress:
                self._progress(strip_controls("Downloading %s" % desc), None)

        def on_elem(p, nevra, done, total):
            if mine(p) and self._progress:
                frac = (float(done) / float(total)) if total else None
                self._progress(strip_controls("Installing %s" % nevra), frac)

        def on_key(p, key_id, user_ids, fpr, url, ts):
            # Refuse: the UI never imports signing keys (see module doc).
            if not mine(p):
                return
            self.refused_keys.append(str(fpr or key_id))
            if self._progress:
                self._progress(strip_controls("Refused to import repository key %s (%s); "
                               "install it from its package or as admin." % (key_id, url)), None)
            try:
                repo.confirm_key(str(key_id), False)
            except Exception:
                pass

        for sig, cb in ((getattr(base, "download_add_new", None), on_dl_new),
                        (getattr(rpm, "transaction_elem_progress", None), on_elem),
                        (getattr(base, "repo_key_import_request", None), on_key)):
            if sig is not None and hasattr(sig, "connect"):
                sig.connect(cb)
                self._signals.append((sig, cb))

    def close(self) -> None:
        with self._lock:
            path, self._session = self._session, None
            for sig, cb in self._signals:
                try:
                    sig.disconnect(cb)
                except Exception:
                    pass
            self._signals = []
            if path:
                try:
                    self._proxy(MANAGER_PATH, IFACE_MANAGER).close_session(path)
                except Exception:
                    pass

    # ---- read side ----------------------------------------------------------
    def refresh(self, progress: Optional[Progress] = None) -> None:
        with self._lock:
            self._progress = progress
            try:
                self.close()
                path = self._open()
                if progress:
                    progress("Loading repositories", None)
                base = self._proxy(path, IFACE_BASE)
                expired, error = base.clean_with_options("expire-cache", opts(interactive=True), timeout=TIMEOUT_MS)
                if not expired and progress:
                    # Not fatal: on a machine that has never cached anything the
                    # daemon reports 'Cannot iterate the cache directory' (live
                    # dnf5daemon 5.4.8); there is nothing stale to expire then.
                    # Real failures (D-Bus, authorization) still raise below.
                    progress(strip_controls("Repository metadata could not be expired (%s); loading repositories anyway" % error), None)
                ok = base.read_all_repos(timeout=TIMEOUT_MS)
            except BackendError:
                raise
            except Exception as exc:
                raise _err(exc)
            finally:
                self._progress = None
            if ok is False:
                raise BackendError("Some repositories could not be loaded.")

    def _list(self, path: str, **o: Any) -> List[Dict[str, Any]]:
        return list(unpack(self._proxy(path, IFACE_RPM).list(opts(**o), timeout=SHORT_TIMEOUT_MS)))

    def _advisories(self, path: str, names: Optional[Sequence[str]] = None) -> Dict[Tuple[str, str], List[Advisory]]:
        o: Dict[str, Any] = {"advisory_attrs": ADVISORY_ATTRS, "availability": "updates"}
        if names:
            o["contains_pkgs"] = list(names)
        try:
            advs = unpack(self._proxy(path, IFACE_ADVISORY).list(opts(**o), timeout=SHORT_TIMEOUT_MS))
        except Exception as exc:
            raise BackendError(strip_controls("advisory data unavailable: %s" % exc))
        out: Dict[Tuple[str, str], List[Advisory]] = {}
        for a in advs:
            # "name" is the public id (FEDORA-2026-...); "advisoryid" is internal.
            typ = _S(str(a.get("type", "")), keep_newlines=False)
            sev = str(a.get("severity", "") or "")
            sev = _S(sev.capitalize() if sev.lower() != "none" else "", keep_newlines=False)
            adv = Advisory(_S(str(a.get("name") or a.get("advisoryid") or ""), keep_newlines=False),
                           typ, sev,
                           _S(str(a.get("title", "")), keep_newlines=False))
            for col in a.get("collections", []) or []:
                for p in (col.get("packages", []) if isinstance(col, dict) else []):
                    # collection packages use short keys n/e/v/r/a
                    k = (str(p.get("n", p.get("name", ""))), str(p.get("a", p.get("arch", ""))))
                    if adv not in out.setdefault(k, []):
                        out[k].append(adv)
        return out

    def list_updates(self) -> Sequence[UpdateItem]:
        with self._lock:
            try:
                path = self._open()
                avail = self._list(path, package_attrs=LIST_ATTRS, scope="upgrades", latest_limit=1)
                inst = self._list(path, package_attrs=["name", "arch", "evr"], scope="upgradable")
            except BackendError:
                raise
            except Exception as exc:
                raise _err(exc)
            try:
                advs = self._advisories(path)
                self.advisory_error = ""
            except BackendError as exc:
                advs = {}
                self.advisory_error = "advisory data unavailable"
                # Keep the reason for the status line; the visible phrase is fixed.
                if "advisory data unavailable" not in str(exc):
                    self.advisory_error = strip_controls("advisory data unavailable: %s" % exc)
        installed = {(str(p["name"]), str(p["arch"])): _evr(p) for p in inst}
        items = []
        for p in avail:
            k = (str(p.get("name", "")), str(p.get("arch", "")))
            if k not in installed:
                continue  # new arch / not an upgrade of an installed package
            items.append(UpdateItem(
                name=_S(k[0], keep_newlines=False), arch=_S(k[1], keep_newlines=False),
                installed_evr=_S(installed[k], keep_newlines=False),
                available_evr=_S(_evr(p), keep_newlines=False),
                repo_id=_S(str(p.get("repo_id", "")), keep_newlines=False),
                summary=_S(str(p.get("summary", "")), keep_newlines=False),
                download_size=int(p.get("download_size", 0) or 0),
                advisories=tuple(advs.get(k, ()))))
        items.sort(key=lambda u: (u.name, u.arch))
        return items

    def package_info(self, key: str) -> PackageInfo:
        name, _, arch = key.rpartition(".")
        if not name:
            raise BackendError("Bad package key %r" % key)
        with self._lock:
            try:
                path = self._open()
                common = dict(patterns=[name], with_provides=False, with_filenames=False,
                              with_binaries=False, with_src=False, icase=False)
                avail = [p for p in self._list(path, package_attrs=INFO_ATTRS, scope="upgrades",
                                               latest_limit=1, **common)
                         if str(p.get("name")) == name and str(p.get("arch")) == arch]
                inst = [p for p in self._list(path, package_attrs=["name", "arch", "evr", "changelogs"],
                                              scope="installed", **common)
                        if str(p.get("name")) == name and str(p.get("arch")) == arch]
                try:
                    advs = self._advisories(path, [name]).get((name, arch), [])
                except BackendError:
                    advs = []
            except BackendError:
                raise
            except Exception as exc:
                raise _err(exc)
        if not avail:
            raise BackendError("No update available for %s" % key)
        p = avail[0]
        log = []
        entries = list(p.get("changelogs", []) or [])
        note = ""
        if not entries and inst:
            # Prefer the new build's changelog (optional_metadata_types=other
            # is enabled by our vendor drop-in). Fall back to the installed
            # build, clearly labelled, if that metadata is missing.
            entries = list(inst[0].get("changelogs", []) or [])
            if entries:
                note = "installed"
        for c in entries[:CHANGELOG_LIMIT]:
            try:
                ts, author, text = c
            except (TypeError, ValueError):
                continue
            log.append(ChangelogEntry(int(ts), _S(str(author), keep_newlines=False), _S(str(text))))
        log.sort(key=lambda e: e.timestamp, reverse=True)
        return PackageInfo(
            name=_S(name, keep_newlines=False), arch=_S(arch, keep_newlines=False),
            installed_evr=_S(_evr(inst[0]) if inst else "", keep_newlines=False),
            available_evr=_S(_evr(p), keep_newlines=False),
            repo_id=_S(str(p.get("repo_id", "")), keep_newlines=False),
            summary=_S(str(p.get("summary", "")), keep_newlines=False),
            description=_S(str(p.get("description", ""))),
            url=_S(str(p.get("url", "")), keep_newlines=False),
            license=_S(str(p.get("license", "")), keep_newlines=False),
            download_size=int(p.get("download_size", 0) or 0),
            install_size=int(p.get("install_size", 0) or 0),
            changelog=tuple(log), advisories=tuple(advs), changelog_source=note or "available")

    # ---- transactions -----------------------------------------------------
    def _parse_items(self, raw) -> List[TransactionItem]:
        out = []
        for it in raw or ():
            try:
                otype, action, _reason, _attrs, obj = it
            except (TypeError, ValueError):
                continue
            obj = obj or {}
            out.append(TransactionItem(
                _S(str(otype), keep_newlines=False), _S(str(action), keep_newlines=False),
                _S(str(obj.get("name", "")), keep_newlines=False),
                _S(str(obj.get("evr", "")), keep_newlines=False),
                _S(str(obj.get("arch", "")), keep_newlines=False)))
        return out

    def _validate_keys(self, keys: Sequence[str]) -> List[str]:
        keys = [k for k in keys if k]
        for k in keys:
            if "/" in k or "*" in k or "?" in k or k.startswith("-") or "." not in k:
                raise BackendError("Bad package key %r" % k)
        return sorted(keys)

    def _preview(self, specs: Sequence[str], full: bool) -> TransactionPreview:
        with self._lock:
            self.cancel_preview()
            try:
                path = self._open()
                rpm = self._proxy(path, IFACE_RPM)
                goal = self._proxy(path, IFACE_GOAL)
                rpm.upgrade(list(specs), opts(interactive=True), timeout=SHORT_TIMEOUT_MS)
                raw, result = unpack(goal.resolve(opts(interactive=True), timeout=TIMEOUT_MS))
                items = self._parse_items(raw)
                if int(result) >= 2:
                    problems = tuple(_S(str(x)) for x in unpack(goal.get_transaction_problems_string()))
                    goal.reset()
                    preview = TransactionPreview(False, items, problems, False, ())
                    self._pending = preview
                    self._pending_path = None
                    return preview
                need, reasons = classify_preview(items, specs, full=full)
                preview = TransactionPreview(True, tuple(items), (), need, reasons)
                self._pending = preview
                self._pending_path = path
                return preview
            except BackendError:
                raise
            except Exception as exc:
                raise _err(exc)

    def preview_update(self, keys: Sequence[str]) -> TransactionPreview:
        keys = self._validate_keys(keys)
        if not keys:
            return TransactionPreview(False, (), ("No packages selected.",), False, ())
        return self._preview(keys, full=False)

    def preview_full_update(self) -> TransactionPreview:
        return self._preview([], full=True)

    def commit_preview(self, progress: Optional[Progress] = None) -> TransactionResult:
        with self._lock:
            preview = self._pending
            path = self._pending_path
            if preview is None:
                raise BackendError("No pending preview")
            if not preview.ok:
                self._pending = None
                self._pending_path = None
                raise BackendError("Cannot commit a failed preview")
            pkgs = ["%s-%s.%s" % (it.name, it.evr, it.arch)
                    for it in preview.items
                    if it.object_type == "Package" and it.action in ("Upgrade", "Install")]
            if not pkgs:
                try:
                    if path:
                        self._proxy(path, IFACE_GOAL).reset()
                except Exception:
                    pass
                self._pending = None
                self._pending_path = None
                return TransactionResult(True, "Nothing to update.")
            self._progress = progress
            try:
                if progress:
                    progress("Waiting for administrator authorization", None)
                self._proxy(path, IFACE_GOAL).do_transaction(
                    opts(interactive=True, comment=COMMENT), timeout=TIMEOUT_MS)
            except BackendError:
                raise
            except Exception as exc:
                raise _err(exc)
            finally:
                self._progress = None
                self._pending = None
                self._pending_path = None
                self.close()
        return TransactionResult(True, "Updated %d package(s)." % len(pkgs), tuple(sorted(pkgs)))

    def cancel_preview(self) -> None:
        with self._lock:
            path, self._pending, self._pending_path = self._pending_path, None, None
            if path:
                try:
                    self._proxy(path, IFACE_GOAL).reset()
                except Exception:
                    pass

    def update_packages(self, keys: Sequence[str],
                        progress: Optional[Progress] = None) -> TransactionResult:
        """Scripting helper: preview then commit. The UI uses the split API."""
        preview = self.preview_update(keys)
        if not preview.ok:
            return TransactionResult(False, "Dependency resolution failed.", (), preview.problems)
        return self.commit_preview(progress)

    def full_system_update(self, progress: Optional[Progress] = None) -> TransactionResult:
        preview = self.preview_full_update()
        if not preview.ok:
            return TransactionResult(False, "Dependency resolution failed.", (), preview.problems)
        return self.commit_preview(progress)
