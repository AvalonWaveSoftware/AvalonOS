from __future__ import annotations

import pytest
from rich.errors import MarkupError
from rich.text import Text

sanitize = pytest.importorskip('avalonos_update_center.sanitize', reason='architect has not supplied sanitize.py')


def test_all_controls_and_unicode():
    controls = ''.join(chr(n) for n in list(range(32)) + list(range(127, 160)))
    assert sanitize.strip_controls(controls) == '\t\n'
    assert sanitize.strip_controls('openssl-libs café SECURITY') == 'openssl-libs café SECURITY'
    assert sanitize.strip_controls('\x1b]52;c;BASE64\x07') == ']52;c;BASE64'
    assert sanitize.strip_controls('\x1b]0;title\x07\x1b[31m') == ']0;title[31m'


@pytest.mark.parametrize('value, expected', [('', ''), (None, ''), (123, '123')])
def test_non_string_input(value, expected):
    assert sanitize.strip_controls(value) == expected


@pytest.mark.parametrize('value', ['[/x]', '[bold]x[/bold]', '[link=https://evil]x[/link]', 'café'])
def test_markup_round_trip(value):
    assert Text.from_markup(sanitize.escape_markup(value)).plain == value
    assert Text.from_markup(sanitize.sanitize_text(value)).plain == value


def test_sanitize_order_and_whitespace():
    value = '\x1b[/x]\x07\n\tcafé\x80'
    assert Text.from_markup(sanitize.sanitize_text(value)).plain == '[/x]\n\tcafé'
    assert Text.from_markup(sanitize.sanitize_text(value, keep_newlines=False)).plain == '[/x]  café'


def test_table_cell_markup_hazard():
    assert Text(sanitize.strip_controls('[/x]')).plain == '[/x]'
    assert Text.from_markup(sanitize.sanitize_text('[/x]')).plain == '[/x]'
    with pytest.raises(MarkupError):
        Text.from_markup('[/x]')
