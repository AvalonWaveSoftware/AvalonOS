#!/usr/bin/env python3
"""Offline checks for the Update Center parity driver's paths and PTY transport."""
import contextlib
import importlib.util
import io
import json
import sys
import unittest
from unittest.mock import patch
from pathlib import Path

DRIVER_PATH = Path(__file__).with_name("rust-parity-update-center.py")
SPEC = importlib.util.spec_from_file_location("update_center_parity_driver", DRIVER_PATH)
DRIVER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(DRIVER)


class DriverTest(unittest.TestCase):
    def test_integrated_tree_paths(self):
        self.assertTrue(DRIVER.FIXTURE.is_file())
        self.assertTrue((DRIVER.PKG / "avalonos_update_center" / "main.py").is_file())
        self.assertTrue(DRIVER.PALETTE.is_file())
        cases = json.loads(DRIVER.FIXTURE.read_text())
        self.assertTrue(cases)
        self.assertEqual(cases[0]["name"], "initial")

    def test_screen_tracks_incremental_cursor_updates(self):
        screen = DRIVER.TerminalScreen(40, 4)
        screen.feed(b"\x1b[2;3H5 updates, 2 security, 0 selected")
        self.assertIn("0 selected", screen.snapshot())
        # A terminal redraw can emit just the changed digit, not the full line.
        screen.feed(b"\x1b[2;")
        screen.feed(b"26H5")
        self.assertIn("5 selected", screen.snapshot())
        self.assertNotIn("0 selected", screen.snapshot())
        screen.feed(b"\x1b[2;3H\x1b[K")
        self.assertNotIn("selected", screen.snapshot())

    def test_visible_label_click_and_absent_condition(self):
        screen = DRIVER.TerminalScreen(40, 4)
        screen.feed(b"\x1b[3;11HFlatpak")
        self.assertEqual(screen.click("Flatpak", top_only=True), b"\x1b[<0;11;3M\x1b[<0;11;3m")
        self.assertTrue(DRIVER.matches(screen.snapshot(), {"expect": ["Flatpak"], "absent": ["preview"]}))
        self.assertFalse(DRIVER.matches(screen.snapshot(), {"expect": ["Flatpak"], "absent": ["Flatpak"]}))

    def test_capture_waits_for_incremental_screen_changes(self):
        program = (
            "import os,tty; tty.setraw(0); "
            "os.write(1,b'\\x1b[2;3H5 updates, 2 security, 0 selected'); "
            "os.read(0,1); os.write(1,b'\\x1b[2;26H5'); "
            "os.read(0,1); os.write(1,b'\\x1b[2;26H0'); os.read(0,1)"
        )
        cases = [
            {"keys": "", "expect": ["0 selected"]},
            {"keys": "a", "expect": ["5 selected"], "absent": ["0 selected"]},
            {"keys": "a", "expect": ["0 selected"], "absent": ["5 selected"]},
        ]
        screens, _ = DRIVER.capture([sys.executable, "-u", "-c", program], cases)
        self.assertIn("0 selected", screens[0])
        self.assertIn("5 selected", screens[1])
        self.assertIn("0 selected", screens[2])
        self.assertNotIn("5 selected", screens[2])

    def test_negative_control_detects_a_changed_fixture(self):
        def frames(_argv, cases):
            return ([" ".join(case["expect"]) for case in cases], None)

        output = io.StringIO()
        with patch.object(DRIVER, "capture", side_effect=frames), patch.object(sys, "argv", [str(DRIVER_PATH), "--negative-control"]), contextlib.redirect_stdout(output):
            self.assertEqual(DRIVER.main(), 0)
        self.assertIn("PASS negative control detected", output.getvalue())

    def test_baseline_rejects_wrong_rust_screen(self):
        def frames(argv, cases):
            if argv[0] == sys.executable:
                return ([" ".join(case["expect"]) for case in cases], None)
            return (["" for _ in cases], None)

        with patch.object(DRIVER, "capture", side_effect=frames), patch.object(sys, "argv", [str(DRIVER_PATH)]), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(DRIVER.main(), 1)

    def test_baseline_rejects_missing_output(self):
        def frames(_argv, cases):
            return (["" for _ in cases], None)

        with patch.object(DRIVER, "capture", side_effect=frames), patch.object(sys, "argv", [str(DRIVER_PATH)]), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(DRIVER.main(), 1)

    def test_capture_exchanges_keys_over_pty(self):
        program = (
            "import os,sys,tty; tty.setraw(0); "
            "print('FIRST', flush=True); "
            "data=os.read(0,1); print('SECOND' if data==b'x' else 'BAD', flush=True); "
            "os.read(0,1)"
        )
        cases = [
            {"keys": "", "expect": ["FIRST"]},
            {"keys": "x", "expect": ["SECOND"]},
        ]
        frames, _ = DRIVER.capture([sys.executable, "-u", "-c", program], cases)
        self.assertIn("FIRST", frames[0])
        self.assertIn("SECOND", frames[1])


if __name__ == "__main__":
    unittest.main()
