"""AvalonOS palette for the Update Center, read at runtime from the shipped
theme source /usr/share/AvalonOS/palette.env (ADR 0016; the same file
waybar's palette.css mirrors). No colour is hard-coded here: if the file is
missing or malformed the app falls back to Textual's stock dark theme and
says so, rather than inventing hex values.
"""
from __future__ import annotations

import os
import re
from typing import Dict, Optional

PALETTE_ENV = "/usr/share/AvalonOS/palette.env"
THEME_NAME = "avalonos"
REQUIRED = ("AVALONOS_BG", "AVALONOS_BG_ALT", "AVALONOS_BORDER_IDLE", "AVALONOS_FG",
            "AVALONOS_NEON", "AVALONOS_ACCENT", "AVALONOS_ACCENT_DIM")
_LINE = re.compile(r"^(AVALONOS_[A-Z0-9_]+)=(#[0-9A-Fa-f]{6})\s*$")
_MAX = 65536


class PaletteError(Exception):
    pass


def palette_path() -> str:
    # Test hook only; production always reads the packaged file.
    if os.environ.get("AVALONOS_TEST_HOOKS") == "1" and os.environ.get("AVALONOS_PALETTE_ENV"):
        return os.environ["AVALONOS_PALETTE_ENV"]
    return PALETTE_ENV


def load_palette(path: Optional[str] = None) -> Dict[str, str]:
    """Parse KEY=#RRGGBB lines; comments/blank lines ignored, anything else
    rejected. Never sources or executes the file."""
    path = path or palette_path()
    try:
        if os.path.islink(path):
            raise PaletteError("%s is a symlink" % path)
        with open(path, "r", encoding="utf-8") as fh:
            data = fh.read(_MAX + 1)
    except OSError as exc:
        raise PaletteError("cannot read %s: %s" % (path, exc))
    if len(data) > _MAX:
        raise PaletteError("%s is too large" % path)
    out: Dict[str, str] = {}
    for n, raw in enumerate(data.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = _LINE.match(line)
        if not m:
            raise PaletteError("%s:%d: not KEY=#RRGGBB" % (path, n))
        out[m.group(1)] = m.group(2).upper()
    missing = [k for k in REQUIRED if k not in out]
    if missing:
        raise PaletteError("%s lacks %s" % (path, ", ".join(missing)))
    return out


def make_theme(pal: Dict[str, str]):
    """Textual Theme built only from palette tokens."""
    from textual.theme import Theme
    return Theme(
        name=THEME_NAME,
        dark=True,
        primary=pal["AVALONOS_NEON"],
        secondary=pal["AVALONOS_ACCENT_DIM"],
        accent=pal["AVALONOS_ACCENT"],
        foreground=pal["AVALONOS_FG"],
        background=pal["AVALONOS_BG"],
        surface=pal["AVALONOS_BG_ALT"],
        panel=pal["AVALONOS_BORDER_IDLE"],
        boost=pal["AVALONOS_BG_ALT"],
        success=pal["AVALONOS_NEON"],
        warning=pal["AVALONOS_ACCENT_DIM"],
        error=pal["AVALONOS_ACCENT"],
        variables={
            # Security flags and the restart banner use the accent tokens.
            "avalonos-security": pal["AVALONOS_ACCENT"],
            "avalonos-neon": pal["AVALONOS_NEON"],
            "avalonos-border": pal["AVALONOS_BORDER_IDLE"],
            "footer-key-foreground": pal["AVALONOS_NEON"],
            "block-cursor-background": pal["AVALONOS_NEON"],
            "block-cursor-foreground": pal["AVALONOS_BG"],
        },
    )


def install_theme(app) -> Optional[str]:
    """Register + select the AvalonOS theme on ``app``. Returns an error
    string (shown in the UI) when the palette could not be loaded."""
    try:
        theme = make_theme(load_palette())
    except PaletteError as exc:
        return "AvalonOS palette unavailable (%s); using the default theme." % exc
    app.register_theme(theme)
    app.theme = THEME_NAME
    return None
