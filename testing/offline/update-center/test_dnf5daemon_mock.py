"""Dnf5DaemonBackend against a mocked bus (no daemon, no root)."""
from __future__ import annotations

import pytest

from fakebus import FakeBus, SESSION
from avalonos_update_center import dnf5daemon as d
from avalonos_update_center.backend import AuthorizationDenied, BackendError, BackendUnavailable


def mk():
    bus = FakeBus()
    return bus, d.Dnf5DaemonBackend(bus=bus, start_loop=False)


def test_list_updates_maps_installed_available_and_advisories():
    bus, b = mk()
    b.refresh()
    ups = b.list_updates()
    assert [u.key for u in ups] == ["openssl-libs.x86_64", "vim-data.noarch"]  # newthing not installed
    o = ups[0]
    assert (o.installed_evr, o.available_evr, o.repo_id, o.download_size) == ("1:3.5.1-1.fc44", "1:3.5.1-3.fc44", "updates", 2400000)
    assert o.is_security and o.severity == "Critical"
    assert [a.advisory_id for a in o.advisories] == ["FEDORA-2026-sec1"]  # public id, not internal int
    v = ups[1]
    assert not v.is_security and v.advisories[0].type == "bugfix" and v.advisories[0].severity == ""
    scopes = [c[2][0].get("scope") for c in bus.calls if c[1] == "list" and c[0].endswith("rpm.Rpm")]
    assert scopes == ["upgrades", "upgradable"]


def test_package_info_falls_back_to_installed_changelog():
    bus, b = mk()
    info = b.package_info("openssl-libs.x86_64")
    assert info.available_evr == "1:3.5.1-3.fc44" and info.installed_evr == "1:3.5.1-1.fc44"
    assert info.changelog_source == "installed" and info.changelog[0].text == "- old"
    lists = [c[2][0] for c in bus.calls if c[1] == "list" and c[0].endswith("rpm.Rpm")]
    assert all(o["patterns"] == ["openssl-libs"] and o["with_filenames"] is False for o in lists)
    with pytest.raises(BackendError):
        b.package_info("nosuch.x86_64")
    with pytest.raises(BackendError):
        b.package_info("noarch")


def test_update_selected_runs_upgrade_resolve_do_transaction_interactive():
    bus, b = mk()
    seen = []
    r = b.update_packages(["vim-data.noarch", "openssl-libs.x86_64"], lambda m, f: seen.append((m, f)))
    assert r.ok and r.upgraded == ("openssl-libs-1:3.5.1-3.fc44.x86_64",)
    up = [c for c in bus.calls if c[1] == "upgrade"][0]
    assert up[2][0] == ["openssl-libs.x86_64", "vim-data.noarch"]
    assert [c[1] for c in bus.calls if c[1] in ("upgrade", "resolve", "do_transaction")] == ["upgrade", "resolve", "do_transaction"]
    dt = [c for c in bus.calls if c[1] == "do_transaction"][0]
    assert dt[2][0] == {"interactive": True, "comment": "AvalonOS Update Center"}
    assert dt[3]["timeout"] >= 60 * 60 * 1000  # long transactions do not hit the 25 s D-Bus default
    assert ("Installing openssl-libs-1:3.5.1-3.fc44.x86_64", 0.5) in seen
    assert not any("someone-else" in m for m, _ in seen)  # other sessions' signals ignored
    assert "close_session" in bus.names()  # fresh session after a transaction


def test_full_system_update_is_empty_spec_upgrade():
    bus, b = mk()
    assert b.full_system_update().ok
    assert [c for c in bus.calls if c[1] == "upgrade"][0][2][0] == []


@pytest.mark.parametrize("bad", ["../x.rpm", "http://evil/x.rpm", "/tmp/x.rpm", "*", "-x.y", "noarchsep", "a?.b"])
def test_update_rejects_paths_urls_globs(bad):
    bus, b = mk()
    with pytest.raises(BackendError):
        b.update_packages([bad])
    assert "upgrade" not in bus.names()


def test_resolve_failure_returns_problems_without_transaction():
    bus, b = mk()
    bus.resolve_fail = True
    r = b.update_packages(["openssl-libs.x86_64"])
    assert not r.ok and r.details == ("nothing provides libfoo",)
    assert "do_transaction" not in bus.names() and "reset" in bus.names()


def test_polkit_denial_maps_to_authorization_denied():
    bus, b = mk()
    bus.deny = True
    with pytest.raises(AuthorizationDenied):
        b.update_packages(["openssl-libs.x86_64"])


def test_service_missing_maps_to_unavailable():
    bus, b = mk()
    bus.fail_open = "org.freedesktop.DBus.Error.ServiceUnknown: The name org.rpm.dnf.v0 was not provided by any .service files"
    with pytest.raises(BackendUnavailable):
        b.list_updates()


def test_repo_key_import_is_refused():
    bus, b = mk()
    bus.key_request = True
    b.update_packages(["openssl-libs.x86_64"])
    ck = [c for c in bus.calls if c[1] == "confirm_key"]
    assert ck and ck[0][2] == ("ABCD1234", False)
    assert b.refused_keys == ["FPR"]


def test_close_is_idempotent():
    bus, b = mk()
    b.list_updates()
    b.close(); b.close()
    assert bus.names().count("close_session") == 1


def test_advisory_fetch_failure_keeps_rows_and_sets_error():
    bus, b = mk()
    bus.fail_advisories = True
    ups = b.list_updates()
    assert [u.key for u in ups] == ["openssl-libs.x86_64", "vim-data.noarch"]
    assert b.advisory_error
    assert "advisory data unavailable" in b.advisory_error
    from avalonos_update_center.sanitize import rpm_summary_text
    text = rpm_summary_text(len(ups), 0, 0, b.advisory_error)
    assert "0 security" not in text
    assert "advisory data unavailable" in text


def test_package_info_uses_new_build_changelog_when_present():
    bus, b = mk()
    bus.available_changelogs[("openssl-libs", "x86_64")] = [
        (1800000000, "New <n@x> - 1:3.5.1-3", "- CVE fix")]
    info = b.package_info("openssl-libs.x86_64")
    assert info.changelog_source == "available"
    assert info.changelog[0].text == "- CVE fix"


def test_preview_lists_all_actions_and_commit_runs_transaction():
    bus, b = mk()
    preview = b.preview_update(["openssl-libs.x86_64"])
    assert [it.action for it in preview.items] == ["Upgrade", "Replaced"]
    assert not preview.needs_confirm  # Replaced is ignored
    assert "do_transaction" not in bus.names()
    r = b.commit_preview()
    assert r.ok and "do_transaction" in bus.names()


def test_list_updates_strips_controls_from_names():
    from fakebus import AVAIL
    AVAIL.append({"name": "bad\x1bpkg", "arch": "x86_64", "evr": "1-1", "repo_id": "updates",
                  "summary": "x", "download_size": 1})
    from fakebus import INST
    INST.append({"name": "bad\x1bpkg", "arch": "x86_64", "evr": "1-0", "changelogs": []})
    try:
        bus, b = mk()
        names = [u.name for u in b.list_updates()]
        assert "badpkg" in names
        assert all("\x1b" not in n for n in names)
    finally:
        AVAIL.pop()
        INST.pop()


def test_refresh_reopens_session_and_sees_external_changes():
    bus, b = mk()
    assert len(b.list_updates()) == 2
    bus.available.append({"name": "outside", "arch": "x86_64", "evr": "2-1", "repo_id": "new", "summary": "", "download_size": 1})
    bus.installed.append({"name": "outside", "arch": "x86_64", "evr": "1-1"})
    assert len(b.list_updates()) == 2
    b.refresh()
    assert "outside.x86_64" in [u.key for u in b.list_updates()]
    assert bus.names().count("open_session") == 2
    assert bus.names().count("close_session") == 1
    assert [c[2][0] for c in bus.calls if c[1] == "clean_with_options"] == ["expire-cache"]


def test_refresh_continues_when_cache_dir_does_not_exist_yet():
    # Live dnf5daemon 5.4.8 on a machine that never cached anything:
    # clean_with_options returns (False, 'Cannot iterate the cache directory ...').
    bus, b = mk()
    bus.clean_result = (False, 'Cannot iterate the cache directory: "/var/cache/dnf5daemon-server".')
    seen = []
    b.refresh(lambda text, frac: seen.append(text))
    assert bus.names().count("read_all_repos") >= 1
    assert any("could not be expired" in t and "Cannot iterate" in t for t in seen), seen
    assert len(b.list_updates()) == 2


def test_preview_reports_replaced_obsolete():
    bus, b = mk()
    bus.transaction_items = [("Package", "Upgrade", "User", {}, {"name": "openssl-libs", "evr": "2", "arch": "x86_64"}),
                             ("Package", "Replaced", "User", {}, {"name": "old", "evr": "1", "arch": "i686"})]
    preview = b.preview_update(["openssl-libs.x86_64"])
    assert preview.needs_confirm and "obsoleted old-1.i686" in preview.beyond_selection


def test_progress_and_errors_strip_controls():
    bus, b = mk()
    b._open()
    seen = []
    b._progress = lambda message, fraction: seen.append(message)
    bad = 'before\x1b]0;title\x07after'
    bus.signal(SESSION, 'download_add_new').emit(SESSION, 1, bad, 100)
    bus.signal(SESSION, 'transaction_elem_progress').emit(SESSION, bad, 1, 2)
    bus.signal(SESSION, 'repo_key_import_request').emit(SESSION, bad, [], 'fpr', bad, 0)
    assert len(seen) == 3
    assert all('before]0;titleafter' in message for message in seen)
    assert all('\x1b' not in message and '\x07' not in message for message in seen)
    bus.clean_result = (False, bad)
    b.refresh(lambda message, fraction: seen.append(message))
    assert 'before]0;titleafter' in seen[-1]
    assert '\x1b' not in seen[-1] and '\x07' not in seen[-1]
    assert '\x1b' not in str(d._err(Exception(bad)))


def test_advisory_error_strips_controls(monkeypatch):
    bus, b = mk()
    def fail(path):
        raise BackendError('bad\x1b]0;title\x07')
    monkeypatch.setattr(b, '_advisories', fail)
    b.list_updates()
    assert b.advisory_error == 'advisory data unavailable: bad]0;title'
