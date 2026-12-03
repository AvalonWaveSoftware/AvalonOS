"""The Textual theme and the Alacritty window colours come from the shipped
theme source (overlay/usr/share/AvalonOS/palette.env, ADR 0016), the file
waybar's palette.css mirrors; nothing is hand-copied."""
from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

from conftest import ROOT, PKGDIR, PALETTE
from avalonos_update_center import palette

HEX = re.compile(r"#[0-9A-Fa-f]{6}\b")


def source_tokens():
    out = {}
    for line in PALETTE.read_text().splitlines():
        m = re.match(r"^(AVALONOS_[A-Z0-9_]+)=(#[0-9A-Fa-f]{6})$", line.strip())
        if m:
            out[m.group(1)] = m.group(2).upper()
    return out


def test_palette_env_is_the_waybar_theme_source():
    css = (ROOT / "overlay/usr/share/AvalonOS/palette.css").read_text()
    assert "source of truth (ADR 0016)" in PALETTE.read_text()
    assert '@import url("/usr/share/AvalonOS/palette.css")' in (ROOT / "overlay/etc/xdg/avalonos/waybar/style.css").read_text()
    for k, v in source_tokens().items():
        assert v.lower() in css.lower(), k  # palette.css mirrors palette.env


def test_production_path_is_the_packaged_file():
    assert palette.PALETTE_ENV == "/usr/share/AvalonOS/palette.env"
    env = dict(os.environ); env.pop("AVALONOS_TEST_HOOKS", None)
    os.environ.pop("AVALONOS_TEST_HOOKS")
    try:
        assert palette.palette_path() == palette.PALETTE_ENV
    finally:
        os.environ["AVALONOS_TEST_HOOKS"] = "1"


def test_theme_colours_all_come_from_palette_env():
    tok = source_tokens()
    th = palette.make_theme(palette.load_palette(str(PALETTE)))
    vals = set(tok.values())
    for field in ("primary", "secondary", "accent", "foreground", "background", "surface",
                  "panel", "boost", "success", "warning", "error"):
        assert str(getattr(th, field)).upper() in vals, field
    for k, v in th.variables.items():
        if HEX.fullmatch(str(v)):
            assert v.upper() in vals, k


def test_no_hex_literal_in_shipped_update_center_code():
    files = list(PKGDIR.rglob("*.py")) + [ROOT / "overlay/usr/bin/avalonos-update-center-launch",
                                          ROOT / "overlay/usr/bin/avalonos-update-center"]
    for f in files:
        if f.name == "fake.py":
            continue
        hits = [ln for ln in f.read_text().splitlines() if HEX.search(ln)]
        assert not hits, (f.name, hits)


def test_changed_palette_changes_theme_and_alacritty(tmp_path):
    """Swap the palette file: both the theme and the launcher follow it."""
    alt = tmp_path / "palette.env"
    toks = source_tokens()
    new = {k: "#%06X" % ((i + 1) * 0x111111) for i, k in enumerate(sorted(toks))}
    alt.write_text("".join("%s=%s\n" % kv for kv in new.items()))
    th = palette.make_theme(palette.load_palette(str(alt)))
    assert str(th.background).upper() == new["AVALONOS_BG"]
    term = tmp_path / "term"
    term.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$OUT"\n'); term.chmod(0o755)
    out = tmp_path / "argv"
    env = dict(os.environ, AVALONOS_TEST_HOOKS="1", AVALONOS_PALETTE_ENV=str(alt),
               AVALONOS_TERM=str(term), OUT=str(out))
    env.pop("NIRI_SOCKET", None)
    subprocess.run([str(ROOT / "overlay/usr/bin/avalonos-update-center-launch")], env=env, check=True)
    argv = out.read_text().splitlines()
    assert argv[:2] == ["--class", "avalonos-update-center"] and argv[-2:] == ["-e", "/usr/bin/avalonos-update-center"]
    assert 'colors.primary.background="%s"' % new["AVALONOS_BG"] in argv
    assert 'colors.primary.foreground="%s"' % new["AVALONOS_FG"] in argv
    assert argv.count("-o") == 23  # 22 palette overrides + font.size (0.3.0 item 5)
    assert argv[2:4] == ["-o", "font.size=13.0"]
