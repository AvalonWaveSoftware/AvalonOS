from __future__ import annotations

import pytest

from avalonos_update_center.backend import (Advisory, AuthorizationDenied, BackendError,
    FlatpakUpdate, RestartStatus, SECURITY, UpdateItem)
from avalonos_update_center.fake import FakeBackend, FakeFlatpakBackend, FakeRestart, sample_updates


def test_update_item_key_security_and_severity():
    advisories = (Advisory("1", SECURITY, "low"), Advisory("2", SECURITY, "Moderate"),
                  Advisory("3", "bugfix", "Critical"), Advisory("4", SECURITY, "IMPORTANT"),
                  Advisory("5", SECURITY, "unknown"))
    item = UpdateItem("pkg", "noarch", "1", "2", "repo", advisories=advisories)
    assert item.key == "pkg.noarch"
    assert item.is_security and item.severity == "IMPORTANT"
    assert UpdateItem("x", "a", "1", "2", "r", advisories=(Advisory("x", SECURITY, "Critical"),) + advisories).severity == "Critical"
    plain = UpdateItem("x", "a", "1", "2", "r", advisories=(Advisory("x", "bugfix", "Critical"),))
    assert not plain.is_security and plain.severity == ""


def test_flatpak_key_includes_installation():
    item = FlatpakUpdate("app/example/x86_64/stable", "example", "Example", "stable", "repo", "user")
    assert item.key == "user:app/example/x86_64/stable"


def test_fake_rpm_transactions_and_info():
    rpm = FakeBackend()
    items = rpm.list_updates()
    assert len(items) == 5 and [u.name for u in items] == sorted(u.name for u in items)
    assert len([u for u in items if u.is_security]) == 2
    key = items[0].key
    assert "Fix the thing" in rpm.package_info(key).changelog[0].text
    with pytest.raises(BackendError):
        rpm.package_info("missing")
    with pytest.raises(BackendError):
        rpm.update_packages(["missing"])
    rpm.deny_auth = True
    with pytest.raises(AuthorizationDenied):
        rpm.update_packages([key])
    rpm.fail_with = "resolver failed"
    assert rpm.update_packages([key]).message == "resolver failed"
    assert len(rpm.list_updates()) == 5
    progress = []
    assert rpm.update_packages([key], lambda message, fraction: progress.append((message, fraction))).ok
    assert progress and len(rpm.list_updates()) == 4
    assert rpm.full_system_update().ok and rpm.list_updates() == []
    rpm.close()
    rpm.close()
    assert rpm.closed


def test_fake_flatpak_and_restart():
    flatpak = FakeFlatpakBackend()
    item = flatpak.list_updates()[0]
    flatpak.fail_with = "failed"
    assert not flatpak.update([item.key]).ok
    assert len(flatpak.list_updates()) == 1
    assert flatpak.update([]).ok and flatpak.list_updates() == []
    restart = FakeRestart()
    assert not restart().reboot_required
    restart.status = RestartStatus(True, ("kernel",))
    assert restart().reasons == ("kernel",) and restart.calls == 2
