from __future__ import annotations

from dataclasses import fields
from pathlib import Path

import pytest
from avalonos_update_center import palette

from conftest import PALETTE  # the shipped theme source, overlay/usr/share/AvalonOS/palette.env
EXPECTED = {"AVALONOS_BG": "#0A1628", "AVALONOS_BG_ALT": "#102445",
            "AVALONOS_BORDER_IDLE": "#1A3A5C", "AVALONOS_FG": "#D4FFD4",
            "AVALONOS_NEON": "#39FF14", "AVALONOS_ACCENT": "#C2185B",
            "AVALONOS_ACCENT_DIM": "#8B1450"}


def test_load_given_palette():
    assert palette.load_palette(str(PALETTE)) == EXPECTED


def test_reject_symlink(tmp_path):
    link = tmp_path / "link.env"
    link.symlink_to(PALETTE)
    with pytest.raises(palette.PaletteError, match="symlink"):
        palette.load_palette(str(link))


@pytest.mark.parametrize("content", ["#" * 65537, "AVALONOS_BG=$(rm -rf /)\n", "AVALONOS_BG=#000000\n"])
def test_reject_invalid_files(tmp_path, content):
    path = tmp_path / "palette.env"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(palette.PaletteError):
        palette.load_palette(str(path))


def test_theme_colors_come_from_palette():
    theme = palette.make_theme(EXPECTED)
    for name in ("primary", "secondary", "accent", "foreground", "background", "surface", "panel", "boost", "success", "warning", "error"):
        assert getattr(theme, name) in EXPECTED.values(), name
    assert all(value in EXPECTED.values() for value in theme.variables.values())


def test_install_missing_returns_error(monkeypatch, tmp_path):
    monkeypatch.setenv("AVALONOS_TEST_HOOKS", "1")
    monkeypatch.setenv("AVALONOS_PALETTE_ENV", str(tmp_path / "missing"))
    result = palette.install_theme(object())
    assert isinstance(result, str) and result
