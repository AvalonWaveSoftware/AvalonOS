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


def summary_helper():
    # The contract specifies the signature, but does not fix its module.
    for module_name in ('avalonos_update_center.sanitize', 'avalonos_update_center.backend', 'avalonos_update_center.ui'):
        try:
            module = importlib.import_module(module_name)
        except ImportError as exc:
            if exc.name != module_name:
                raise
            continue
        helper = getattr(module, 'rpm_summary_text', None)
        if helper is not None:
            return helper
    pytest.fail('Contract requires rpm_summary_text(n_updates, n_security, n_selected, advisory_error="")')


def test_fetch_failure_keeps_rows_and_summary_is_unknown(fake):
    original = fake.list_updates()
    assert original
    fake.fail_advisories = True
    rows = fake.list_updates()
    assert [row.key for row in rows] == [row.key for row in original]
    assert isinstance(fake.advisory_error, str) and fake.advisory_error
    text = summary_helper()(len(rows), 0, 1, fake.advisory_error)
    assert text == '{} updates, advisory data unavailable, 1 selected'.format(len(rows))
    assert '0 security' not in text


def test_success_summary():
    assert summary_helper()(3, 2, 1) == '3 updates, 2 security, 1 selected'


# UI security-selection on advisory error is covered by
# test_ui_pilot.test_advisory_error_summary_and_security_filter.
