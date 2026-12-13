#!/usr/bin/env python3
"""Regression tests for the launcher pane state file descriptor checks."""
import importlib.machinery
import contextlib
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
module = importlib.machinery.SourceFileLoader("rofi_grouped", str(ROOT / "overlay/usr/share/AvalonOS/rofi-grouped")).load_module()

class PaneTest(unittest.TestCase):
    def test_regular_and_symlink_and_fifo(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = root / "state"
            state.write_text("original")
            with patch.dict(os.environ, {"AVALONOS_LAUNCHER_STATE": str(state)}):
                self.assertTrue(module.request_pane("programs", "all"))
                self.assertTrue(state.read_text().startswith("programs\t"))
            link = root / "link"
            link.symlink_to(state)
            with patch.dict(os.environ, {"AVALONOS_LAUNCHER_STATE": str(link)}):
                self.assertFalse(module.request_pane("categories", "all"))
            fifo = root / "fifo"
            os.mkfifo(fifo)
            with patch.dict(os.environ, {"AVALONOS_LAUNCHER_STATE": str(fifo)}):
                self.assertFalse(module.request_pane("categories", "all"))
    def test_trace_requires_test_hook(self):
        with tempfile.TemporaryDirectory() as directory:
            trace = Path(directory) / "trace"
            env = {"AVALONOS_LAUNCHER_TRACE": str(trace), "ROFI_RETV": "2", "XDG_RUNTIME_DIR": directory}
            with patch.dict(os.environ, env, clear=True), patch.object(module, "mode_from_argv", return_value=("all", "")), patch.object(module, "load_apps", return_value=[]), patch.object(module, "apps_for_mode", return_value=[]), contextlib.redirect_stdout(io.StringIO()):
                module.main()
                self.assertFalse(trace.exists())
                os.environ["AVALONOS_TEST_HOOKS"] = "1"
                module.main()
                self.assertTrue(trace.exists())
                trace.unlink()
                os.environ["XDG_RUNTIME_DIR"] = str(Path(directory) / "other")
                module.main()
                self.assertFalse(trace.exists())
                os.environ["XDG_RUNTIME_DIR"] = directory
                os.environ["AVALONOS_TEST_HOOKS"] = "true"
                module.main()
                self.assertFalse(trace.exists())
    def test_unowned_file_is_not_truncated(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory) / "state"
            state.write_text("original")
            with patch.dict(os.environ, {"AVALONOS_LAUNCHER_STATE": str(state)}), patch.object(module.os, "getuid", return_value=os.getuid() + 1):
                self.assertFalse(module.request_pane("programs", "all"))
            self.assertEqual(state.read_text(), "original")

if __name__ == "__main__":
    unittest.main()
