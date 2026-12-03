"""A mocked system bus for Dnf5DaemonBackend: records every call and every
a{sv} option sent, returns canned dnf5daemon replies (shapes taken from a
live dnf5daemon-server 5.4.8 on Fedora 44)."""
from __future__ import annotations

import threading
import copy

SESSION = "/org/rpm/dnf/v0/s1"


def unv(d):
    if hasattr(d, "unpack"):
        return d.unpack()
    if isinstance(d, dict):
        return {k: unv(v) for k, v in d.items()}
    return d


class Signal:
    def __init__(self):
        self.handlers = []

    def connect(self, cb):
        self.handlers.append(cb)

    def disconnect(self, cb):
        self.handlers.remove(cb)

    def emit(self, *a):
        for h in list(self.handlers):
            h(*a)


AVAIL = [
    {"name": "openssl-libs", "arch": "x86_64", "evr": "1:3.5.1-3.fc44", "repo_id": "updates",
     "summary": "crypto", "download_size": 2400000},
    {"name": "vim-data", "arch": "noarch", "evr": "2:9.2.1302-3.fc44", "repo_id": "updates",
     "summary": "vim data", "download_size": 30000},
    {"name": "newthing", "arch": "x86_64", "evr": "1-1.fc44", "repo_id": "updates",
     "summary": "not installed", "download_size": 1},
]
INST = [
    {"name": "openssl-libs", "arch": "x86_64", "evr": "1:3.5.1-1.fc44",
     "changelogs": [(1700000000, "Old <o@x> - 1:3.5.1-1", "- old")]},
    {"name": "vim-data", "arch": "noarch", "evr": "2:9.2.1302-2.fc44", "changelogs": []},
]
ADV = [
    {"advisoryid": 1, "name": "FEDORA-2026-sec1", "type": "security", "severity": "Critical",
     "title": "openssl", "collections": [{"modules": [], "packages": [
         {"n": "openssl-libs", "a": "x86_64", "e": "1", "v": "3.5.1", "r": "3.fc44",
          "applicability": "related"},
         {"n": "openssl-libs", "a": "i686", "e": "1", "v": "3.5.1", "r": "3.fc44"}]}]},
    {"advisoryid": 2, "name": "FEDORA-2026-bug1", "type": "bugfix", "severity": "None",
     "title": "vim", "collections": [{"packages": [{"n": "vim-data", "a": "noarch"}]}]},
]


class Proxy:
    def __init__(self, bus, path, iface):
        self.bus, self.path, self.iface = bus, path, iface
        for s in ("download_add_new", "transaction_elem_progress", "repo_key_import_request"):
            setattr(self, s, bus.signal(path, s))

    def _rec(self, name, *args, **kw):
        self.bus.calls.append((self.iface, name, args, kw, threading.current_thread().name))

    # SessionManager
    def open_session(self, o, **kw):
        self._rec("open_session", unv(o), **kw)
        self.bus.options.append(("open_session", unv(o)))
        if self.bus.fail_open:
            raise Exception(self.bus.fail_open)
        self.bus.snapshots[SESSION] = (copy.deepcopy(self.bus.available), copy.deepcopy(self.bus.installed))
        return SESSION

    def close_session(self, p, **kw):
        self._rec("close_session", p)
        return True

    # Base
    def clean_with_options(self, cache_type, options, **kw):
        self._rec("clean_with_options", cache_type, unv(options), **kw)
        return getattr(self.bus, "clean_result", (True, ""))

    def read_all_repos(self, **kw):
        self._rec("read_all_repos", **kw)
        return True

    # Rpm / Advisory share "list"
    def list(self, o, **kw):
        o = unv(o)
        self._rec("list", o, **kw)
        self.bus.options.append((self.iface + ".list", o))
        if self.iface.endswith("Advisory"):
            if self.bus.fail_advisories:
                raise Exception("Advisory.list failed")
            return ADV
        scope = o.get("scope")
        if scope == "upgrades":
            rows = [dict(p) for p in self.bus.snapshots[self.path][0] if not o.get("patterns") or p["name"] in o["patterns"]]
            for p in rows:
                extra = self.bus.available_changelogs.get((p["name"], p["arch"]))
                if extra is not None:
                    p["changelogs"] = extra
            return rows
        if scope in ("upgradable", "installed"):
            return [p for p in self.bus.snapshots[self.path][1] if not o.get("patterns") or p["name"] in o["patterns"]]
        return []

    def upgrade(self, specs, o, **kw):
        self._rec("upgrade", list(specs), unv(o), **kw)
        self.bus.options.append(("upgrade", unv(o)))

    # Goal
    def resolve(self, o, **kw):
        self._rec("resolve", unv(o), **kw)
        self.bus.options.append(("resolve", unv(o)))
        if self.bus.resolve_fail:
            return ([], 2)
        if self.bus.transaction_items is not None:
            return (self.bus.transaction_items, 0)
        return ([("Package", "Upgrade", "User", {}, {"name": "openssl-libs", "evr": "1:3.5.1-3.fc44", "arch": "x86_64"}),
                 ("Package", "Replaced", "User", {}, {"name": "openssl-libs", "evr": "1:3.5.1-1.fc44", "arch": "x86_64"})], 0)

    def get_transaction_problems_string(self, **kw):
        return ["nothing provides libfoo"]

    def reset(self, **kw):
        self._rec("reset")

    def do_transaction(self, o, **kw):
        self._rec("do_transaction", unv(o), **kw)
        self.bus.options.append(("do_transaction", unv(o)))
        sig = self.bus.signal(SESSION, "transaction_elem_progress")
        sig.emit(SESSION, "openssl-libs-1:3.5.1-3.fc44.x86_64", 1, 2)
        sig.emit("/org/rpm/dnf/v0/other", "someone-else", 1, 2)  # foreign session: ignored
        if self.bus.key_request:
            self.bus.signal(SESSION, "repo_key_import_request").emit(
                SESSION, "ABCD1234", ["Evil <e@x>"], "FPR", "https://evil.invalid/key", 0)
        if self.bus.deny:
            raise Exception("org.freedesktop.DBus.Error.AccessDenied: Not authorized")

    # Repo
    def confirm_key(self, key_id, confirmed, **kw):
        self._rec("confirm_key", key_id, confirmed)


class FakeBus:
    def __init__(self):
        self.available = copy.deepcopy(AVAIL)
        self.installed = copy.deepcopy(INST)
        self.snapshots = {}
        self.transaction_items = None
        self.calls = []
        self.options = []
        self._signals = {}
        self.fail_open = None
        self.deny = False
        self.resolve_fail = False
        self.key_request = False
        self.fail_advisories = False
        self.available_changelogs = {}

    def signal(self, path, name):
        return self._signals.setdefault((path, name), Signal())

    def get_proxy(self, service, path, interface_name=None):
        assert service == "org.rpm.dnf.v0"
        return Proxy(self, path, interface_name)

    def names(self):
        return [c[1] for c in self.calls]
