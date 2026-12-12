from __future__ import annotations

import importlib

import pytest

backend = pytest.importorskip('avalonos_update_center.backend', reason='architect has not supplied backend.py')



@pytest.fixture
def fake():
    cls = getattr(backend, 'FakeBackend', None)
    if cls is None:
        for mod in ('avalonos_update_center.fake', 'avalonos_update_center.fake_backend'):
            try:
                cls = importlib.import_module(mod).FakeBackend
                break
            except (ImportError, AttributeError):
                continue
        else:
            pytest.fail('Contract requires FakeBackend in backend, fake, or fake_backend')
    return cls()


def item(action, name='chosen'):
    return backend.TransactionItem(object_type='Package', action=action, name=name, evr='1-1', arch='x86_64')


def test_selected_actions_and_replaced_are_all_listed(fake):
    fake.preview_items = [item('Upgrade'), item('Install'), item('Replaced'), item('Obsoleted')]
    preview = fake.preview_update(['chosen.x86_64'])
    assert isinstance(preview, backend.TransactionPreview)
    assert [x.action for x in preview.items] == ['Upgrade', 'Install', 'Replaced', 'Obsoleted']
    assert preview.needs_confirm
    assert preview.beyond_selection


def test_selected_upgrade_install_and_replaced_need_no_confirmation(fake):
    fake.preview_items = [item('Upgrade'), item('Install'), item('Replaced', 'chosen')]
    preview = fake.preview_update(['chosen.x86_64'])
    assert preview.ok and not preview.needs_confirm
    assert preview.beyond_selection == ()


@pytest.mark.parametrize('action,name', [('Remove', 'chosen'), ('Downgrade', 'chosen'), ('Install', 'extra'), ('Upgrade', 'extra')])
def test_beyond_selection(fake, action, name):
    fake.preview_items = [item(action, name)]
    preview = fake.preview_update(['chosen.x86_64'])
    assert preview.ok and preview.needs_confirm
    assert isinstance(preview.beyond_selection, tuple) and preview.beyond_selection


def test_full_update_upgrade_and_extra_install(fake):
    fake.preview_items = [item('Upgrade', 'arbitrary'), item('Replaced', 'arbitrary')]
    assert not fake.preview_full_update().needs_confirm
    fake.cancel_preview()
    fake.preview_items = [item('Install', 'not-an-available-upgrade')]
    preview = fake.preview_full_update()
    assert preview.needs_confirm and preview.beyond_selection


def test_commit_requires_pending_preview_and_cancel_is_safe(fake):
    with pytest.raises(backend.BackendError):
        fake.commit_preview()
    before = fake.list_updates()
    fake.preview_update([before[0].key])
    assert fake.list_updates() == before
    fake.cancel_preview()
    fake.cancel_preview()
    assert fake.list_updates() == before
    with pytest.raises(backend.BackendError):
        fake.commit_preview()


def test_commit_applies_preview(fake):
    before = fake.list_updates()
    assert before, 'sample fake must supply updates'
    key = before[0].key
    preview = fake.preview_update([key])
    assert preview.ok
    fake.commit_preview()
    assert key not in [row.key for row in fake.list_updates()]
    with pytest.raises(backend.BackendError):
        fake.commit_preview()


def test_replaced_obsolete_and_multilib():
    for arch in ("x86_64", "i686"):
        old = backend.TransactionItem("Package", "Replaced", "old", "1-1", arch)
        need, reasons = backend.classify_preview([item("Upgrade"), old], ["chosen.x86_64"])
        assert need and reasons == ("obsoleted old-1-1." + arch,)
    assert backend.classify_preview([item("Upgrade"), item("Replaced")], ["chosen.x86_64"]) == (False, ())


def test_replaced_same_name_other_arch_is_obsolete():
    """P-I32: a cross-arch Replaced of the same name is still an obsolete."""
    upgrade = item("Upgrade", "openssl-libs")  # arch x86_64
    other = backend.TransactionItem("Package", "Replaced", "openssl-libs", "1-1", "i686")
    need, reasons = backend.classify_preview([upgrade, other], ["openssl-libs.x86_64"])
    assert need and reasons == ("obsoleted openssl-libs-1-1.i686",)
    same = backend.TransactionItem("Package", "Replaced", "openssl-libs", "1-1", "x86_64")
    assert backend.classify_preview([upgrade, same], ["openssl-libs.x86_64"]) == (False, ())

