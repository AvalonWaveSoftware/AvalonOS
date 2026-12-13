"""P-L12-011 polkit rule order and P-L12/changelog drop-in."""
from __future__ import annotations

from pathlib import Path

from conftest import ROOT

RULE = ROOT / "overlay/usr/share/polkit-1/rules.d/50-avalonos-update-center.rules"
# Filename shipped by Fedora 44's optional dnf5daemon-server-polkit.
UPSTREAM_POLKIT_RULE = "org.rpm.dnf.v0.rules"
DROPIN = ROOT / "overlay/usr/share/dnf5/libdnf.conf.d/50-avalonos-update-center.conf"


def test_our_polkit_rule_sorts_before_dnf5daemon_server_polkit():
    ours = RULE.name
    assert ours < UPSTREAM_POLKIT_RULE, (
        "%s would be processed after %s; silent confirm_key YES could win" % (ours, UPSTREAM_POLKIT_RULE)
    )
    # Also before a hypothetical 60- or zz- would be implicit; pin the 50- prefix
    # and that '5' sorts before 'o'.
    assert ours.startswith("50-")


def test_polkit_denies_confirm_key_and_config_override_for_non_root():
    text = RULE.read_text()
    assert "org.rpm.dnf.v0.rpm.Repo.confirm_key" in text
    assert "org.rpm.dnf.v0.base.Config.override" in text
    # Non-root path returns NO for those actions; root is NOT_HANDLED.
    assert "polkit.Result.NO" in text
    assert "subject.user === \"root\"" in text
    assert "NOT_HANDLED" in text
    # Must not Depends/install the optional YES package; the rule exists to
    # override it if an admin installed it anyway.
    spec = (ROOT / "packaging/rpm/avalonos.spec").read_text()
    uc = spec[spec.index("%package software-center"):spec.index("%description software-center")]
    assert "dnf5daemon-server-polkit" not in uc
    assert "dnf5daemon-server-polkit" not in (ROOT / "packaging/rpm/avalonos.spec").read_text().split("%package software-center", 1)[1].split("%package", 1)[0]


def test_changelog_dropin_adds_other_and_lives_in_vendor_dir():
    assert DROPIN.is_file()
    text = DROPIN.read_text()
    assert "[main]" in text
    assert "optional_metadata_types" in text
    assert "other" in text
    # Do not clobber Fedora defaults by listing only a replacement of comps.
    # A single "other" is enough because libdnf merges list options.
    assert str(DROPIN).endswith("/usr/share/dnf5/libdnf.conf.d/50-avalonos-update-center.conf")
    # Packaged by the Software Center, not by -d / hw.
    spec = (ROOT / "packaging/rpm/avalonos.spec").read_text()
    start = spec.index("%files software-center")
    end = spec.find("%files ", start + 1)
    if end == -1:
        end = spec.index("%changelog", start)
    assert "dnf5/libdnf.conf.d/50-avalonos-update-center.conf" in spec[start:end]

