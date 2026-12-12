#!/usr/bin/env python3
"""Regression tests for the smoke gate's Wayland protocol parser."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

checker = Path(__file__).with_name('rust-net-menu-smoke.sh')

class WaylandTraceTests(unittest.TestCase):
    def check_trace(self, text, expected):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'trace'
            path.write_text(text)
            result = subprocess.run([str(checker), '--check-wayland-log', str(path)], check=False, capture_output=True, text=True)
        self.assertEqual(result.returncode == 0, expected)

    def trace(self, marker):
        return (f' -> xdg_surface{marker}4.get_toplevel(new id xdg_toplevel{marker}5)\n'
                f' -> xdg_toplevel{marker}5.set_app_id("AvalonOS-net")\n'
                f'xdg_toplevel{marker}5.configure(0, 0, array[0])\n'
                f' -> xdg_surface{marker}4.ack_configure(1)\n')

    def test_hash_and_at_formats(self):
        for marker in ('#', '@'):
            self.check_trace(self.trace(marker), True)

    def test_recorded_weston_trace(self):
        fixture = Path(__file__).parent / 'fixtures/rust-parity/net-menu-ui/weston-hash.trace'
        self.check_trace(fixture.read_text(), True)

    def test_exact_identity(self):
        self.check_trace(self.trace('#').replace('AvalonOS-net', 'AvalonOS-net-other'), False)

    def test_missing_configure_and_ack(self):
        lines = self.trace('#').splitlines(keepends=True)
        for missing in (0, 1, 2, 3):
            self.check_trace(''.join(line for i, line in enumerate(lines) if i != missing), False)

    def test_events_must_belong_to_same_window(self):
        text = self.trace('#').replace('xdg_toplevel#5.configure', 'xdg_toplevel#9.configure')
        self.check_trace(text, False)
        text = self.trace('#').replace('xdg_surface#4.ack_configure', 'xdg_surface#8.ack_configure')
        self.check_trace(text, False)

if __name__ == '__main__':
    unittest.main()
