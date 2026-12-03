"""Strip terminal control sequences and escape Rich markup in untrusted
metadata (P-L14-011). Applied at the backend boundary. Table cells are
then passed as rich.text.Text, never as a markup string.
"""
from __future__ import annotations

import unicodedata

# C0 except \t (9) and \n (10). Includes BEL (7) and ESC (27), so OSC/CSI
# sequences cannot start. C1: DEL and 0x80-0x9F.
_C0_KEEP = frozenset((0x09, 0x0A))


def _as_str(value) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    return str(value)


def strip_controls(value) -> str:
    """Remove C0 (U+0000–U+001F) and C1 (U+007F–U+009F), except newline and
    tab. ESC/OSC/CSI are therefore removed. BEL is removed."""
    out = []
    for ch in _as_str(value):
        o = ord(ch)
        if o < 0x20 and o not in _C0_KEEP:
            continue
        if 0x7F <= o <= 0x9F:
            continue
        # Also drop other Cc (control) category characters just in case.
        if unicodedata.category(ch) == "Cc" and o not in _C0_KEEP:
            continue
        out.append(ch)
    return "".join(out)


def escape_markup(value) -> str:
    """Escape Rich markup in an already-stripped string."""
    text = _as_str(value)
    try:
        from rich.markup import escape
        return escape(text)
    except Exception:
        return text.replace("\\", "\\\\").replace("[", "\\[")


def sanitize_text(value, keep_newlines: bool = True) -> str:
    """strip_controls then escape_markup. If keep_newlines is False, also
    strip leftover newlines and tabs."""
    text = strip_controls(value)
    if not keep_newlines:
        text = text.replace("\n", " ").replace("\t", " ")
    return escape_markup(text)


def rpm_summary_text(n_updates, n_security, n_selected, advisory_error=""):
    """Summary line for #rpm-summary (P-L15-011). When advisory data is
    unavailable this MUST NOT contain the words '0 security'."""
    if advisory_error:
        return "%d updates, advisory data unavailable, %d selected" % (
            n_updates, n_selected)
    return "%d updates, %d security, %d selected" % (
        n_updates, n_security, n_selected)
