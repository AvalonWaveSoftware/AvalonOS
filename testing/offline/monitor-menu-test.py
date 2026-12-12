#!/usr/bin/python3
"""Offline tests for monitor-layout: parse, apply argv, save/merge, failures.

Run: testing/offline/monitor-menu-test.py
"""
from __future__ import annotations

import importlib.util
import fcntl
import json
import os
import stat
import sys
import tempfile
import threading
import time
import traceback
import unittest
from unittest import mock
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LAYOUT = ROOT / "overlay/usr/share/AvalonOS/monitor-layout"


def load_layout():
    import importlib.machinery
    loader = importlib.machinery.SourceFileLoader("avalonos_monitor_layout", str(LAYOUT))
    spec = importlib.util.spec_from_loader("avalonos_monitor_layout", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


layout = load_layout()
LayoutError = layout.LayoutError

SAMPLE = {
    "HDMI-A-1": {
        "name": "HDMI-A-1",
        "make": "Dell Inc.",
        "model": "DELL U2720Q",
        "serial": "ABC123",
        "modes": [
            {"width": 3840, "height": 2160, "refresh_rate": 60000, "is_preferred": True},
            {"width": 1920, "height": 1080, "refresh_rate": 59994, "is_preferred": False},
        ],
        "current_mode": 0,
        "logical": {
            "x": 1920,
            "y": 0,
            "width": 1920,
            "height": 1080,
            "scale": 2.0,
            "transform": "Normal",
        },
    },
    "eDP-1": {
        "name": "eDP-1",
        "make": "AU Optronics",
        "model": "0x5A2D",
        "serial": None,
        "modes": [
            {"width": 1920, "height": 1080, "refresh_rate": 60000, "is_preferred": True},
        ],
        "current_mode": 0,
        "logical": {
            "x": 0,
            "y": 0,
            "width": 1920,
            "height": 1080,
            "scale": 1.25,
            "transform": "Flipped90",
        },
    },
}

DISABLED = {
    "name": "DP-1",
    "make": "Unknown",
    "model": "Unknown",
    "serial": None,
    "modes": [{"width": 1280, "height": 720, "refresh_rate": 60000, "is_preferred": True}],
    "current_mode": None,
    "logical": None,
}


class ParseTests(unittest.TestCase):
    def test_parse_sorts_and_maps_fields(self):
        outs = layout.parse_outputs(json.dumps(SAMPLE))
        self.assertEqual([o["name"] for o in outs], ["HDMI-A-1", "eDP-1"])
        edp = outs[1]
        self.assertTrue(edp["enabled"])
        self.assertEqual(edp["x"], 0)
        self.assertEqual(edp["scale"], 1.25)
        self.assertEqual(edp["transform"], "flipped-90")
        self.assertEqual(edp["current_mode"]["width"], 1920)
        hdmi = outs[0]
        self.assertEqual(hdmi["serial"], "ABC123")
        self.assertEqual(hdmi["scale"], 2.0)

    def test_disabled_output(self):
        blob = {"DP-1": DISABLED}
        outs = layout.parse_outputs(blob)
        self.assertFalse(outs[0]["enabled"])
        self.assertIsNone(outs[0]["current_mode"])
        self.assertIsNone(outs[0]["x"])

    def test_format_mode(self):
        mode = {"width": 1920, "height": 1080, "refresh_rate": 59994}
        self.assertEqual(layout.format_mode(mode), "1920x1080@59.994")
        self.assertEqual(layout.format_mode(mode, kanshi=True), "1920x1080@59.994Hz")
        pref = {"width": 3840, "height": 2160, "refresh_rate": 60000}
        self.assertEqual(layout.format_mode(pref), "3840x2160@60.000")

    def test_bad_json(self):
        with self.assertRaises(LayoutError):
            layout.parse_outputs("[]")
        with self.assertRaises(LayoutError):
            layout.parse_outputs("{")
        with self.assertRaises(LayoutError):
            layout.parse_outputs({"eDP-1": "nope"})


class ApplyArgvTests(unittest.TestCase):
    def test_on_off_mode_scale_transform_position(self):
        self.assertEqual(
            layout.apply_argv("eDP-1", "off"),
            ["/usr/bin/niri", "msg", "output", "eDP-1", "off"],
        )
        self.assertEqual(
            layout.apply_argv("eDP-1", "on"),
            ["/usr/bin/niri", "msg", "output", "eDP-1", "on"],
        )
        self.assertEqual(
            layout.apply_argv("HDMI-A-1", "mode", "1920x1080@59.994"),
            ["/usr/bin/niri", "msg", "output", "HDMI-A-1", "mode", "1920x1080@59.994"],
        )
        self.assertEqual(
            layout.apply_argv("eDP-1", "mode", "auto"),
            ["/usr/bin/niri", "msg", "output", "eDP-1", "mode", "auto"],
        )
        self.assertEqual(
            layout.apply_argv("eDP-1", "scale", "1.5"),
            ["/usr/bin/niri", "msg", "output", "eDP-1", "scale", "1.5"],
        )
        self.assertEqual(
            layout.apply_argv("eDP-1", "scale", "auto"),
            ["/usr/bin/niri", "msg", "output", "eDP-1", "scale", "auto"],
        )
        self.assertEqual(
            layout.apply_argv("eDP-1", "transform", "90"),
            ["/usr/bin/niri", "msg", "output", "eDP-1", "transform", "90"],
        )
        self.assertEqual(
            layout.apply_argv("eDP-1", "position", "1920", "0"),
            ["/usr/bin/niri", "msg", "output", "eDP-1", "position", "set", "1920", "0"],
        )
        self.assertEqual(
            layout.apply_argv("eDP-1", "position", "auto"),
            ["/usr/bin/niri", "msg", "output", "eDP-1", "position", "auto"],
        )
        self.assertEqual(
            layout.apply_argv("eDP-1", "position", "-1920", "-100"),
            ["/usr/bin/niri", "msg", "output", "eDP-1", "position", "set", "-1920", "-100"],
        )

    def test_niri_bin_override(self):
        os.environ["AVALONOS_TEST"] = "1"
        os.environ["AVALONOS_NIRI"] = "/tmp/fake-niri"
        try:
            cmd = layout.apply_argv("eDP-1", "on")
            self.assertEqual(cmd[0], "/tmp/fake-niri")
        finally:
            del os.environ["AVALONOS_NIRI"]
            del os.environ["AVALONOS_TEST"]

    def test_niri_bin_override_ignored_without_test_gate(self):
        os.environ.pop("AVALONOS_TEST", None)
        os.environ["AVALONOS_NIRI"] = "/tmp/fake-niri"
        try:
            cmd = layout.apply_argv("eDP-1", "on")
            self.assertEqual(cmd[0], "/usr/bin/niri")
        finally:
            del os.environ["AVALONOS_NIRI"]

    def test_invalid(self):
        with self.assertRaises(LayoutError):
            layout.apply_argv("-evil", "on")
        with self.assertRaises(LayoutError):
            layout.apply_argv("eDP-1", "mode")
        with self.assertRaises(LayoutError):
            layout.apply_argv("eDP-1", "off", "extra")
        with self.assertRaises(LayoutError):
            layout.apply_argv("eDP-1", "transform", "sideways")
        with self.assertRaises(LayoutError):
            layout.apply_argv("eDP-1", "position", "left")
        with self.assertRaises(LayoutError):
            layout.apply_argv("eDP-1", "position", "1.5", "0")
        with self.assertRaises(LayoutError):
            layout.apply_argv("eDP-1", "zoom", "2")


class ApplyGuardTests(unittest.TestCase):
    def setUp(self):
        self.outs = layout.parse_outputs(SAMPLE)
        self.calls = []

        def runner(cmd, timeout):
            self.calls.append(list(cmd))
            return 0, "", ""

        self.runner = runner

    def test_refuse_last_enabled_off(self):
        only = [o for o in self.outs if o["name"] == "eDP-1"]
        with self.assertRaises(LayoutError) as ctx:
            layout.apply_output("eDP-1", "off", outputs=only, runner=self.runner)
        self.assertIn("last enabled", str(ctx.exception))
        self.assertEqual(self.calls, [])

    def test_allow_off_when_two_enabled(self):
        layout.apply_output("eDP-1", "off", outputs=self.outs, runner=self.runner)
        self.assertEqual(self.calls[-1], ["/usr/bin/niri", "msg", "output", "eDP-1", "off"])

    def test_niri_failure(self):
        def runner(cmd, timeout):
            return 1, "", "Compositor is not running\n"

        with self.assertRaises(LayoutError) as ctx:
            layout.apply_output("eDP-1", "on", outputs=self.outs, runner=runner)
        self.assertIn("Compositor is not running", str(ctx.exception))

    def test_query_outputs_uses_json(self):
        def runner(cmd, timeout):
            self.assertEqual(cmd[1:], ["msg", "--json", "outputs"])
            return 0, json.dumps(SAMPLE), ""

        outs = layout.query_outputs(runner)
        self.assertEqual(len(outs), 2)

    def test_query_failure(self):
        def runner(cmd, timeout):
            return 127, "", "niri not found"

        with self.assertRaises(LayoutError):
            layout.query_outputs(runner)

    def test_query_empty_stdout(self):
        with self.assertRaisesRegex(LayoutError, "returned no data"):
            layout.query_outputs(lambda cmd, timeout: (0, " \n", ""))


class SaveProfileTests(unittest.TestCase):
    def setUp(self):
        self.outs = layout.parse_outputs(SAMPLE)
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "kanshi" / "config"

    def tearDown(self):
        self.tmp.cleanup()

    def test_default_profile_name(self):
        self.assertEqual(layout.default_profile_name(self.outs), "avalonos-HDMI-A-1-eDP-1")
        self.assertEqual(layout.default_profile_name([{"name": " / "}]), "avalonos-output")
        self.assertEqual(len(layout.default_profile_name([{"name": "a" * 100}])), 80)

    def test_save_empty_or_missing_outputs(self):
        for outputs in ([], None):
            with self.subTest(outputs=outputs):
                calls = []
                def runner(cmd, timeout):
                    calls.append(cmd)
                    return 0, "{}", ""
                with self.assertRaisesRegex(LayoutError, "no outputs to save"):
                    layout.save_current_profile("empty", outputs=outputs, path=self.path, runner=runner)
                self.assertFalse(self.path.exists())
                self.assertEqual(len(calls), 1 if outputs is None else 0)

    def test_negative_position_saved(self):
        self.outs[0]["x"], self.outs[0]["y"] = -1920, -100
        self.assertIn("position -1920,-100", layout.kanshi_profile_body("docked", self.outs))

    def test_merge_replaces_last_duplicate(self):
        first = "profile docked {\n\toutput first enable\n}\n"
        middle = "# between\nprofile laptop {\n\toutput eDP-1 enable\n}\n"
        last = "profile docked {\n\toutput second {\n\t\tenable\n\t}\n}\n"
        tail = "# after\n"
        body = "profile docked {\n\toutput replacement enable\n}\n"
        self.assertEqual(layout.merge_kanshi_config(first + middle + last + tail, "docked", body),
                         first + middle + body + tail)

    def test_merge_quoted_braces_and_comments(self):
        for criterion in ('Make } Model', 'Make { Model', r'Make \" } Model'):
            with self.subTest(criterion=criterion):
                old = f'profile docked {{\n output "{criterion}" enable # comment with }}\n}}\n'
                later = 'profile laptop {\n output eDP-1 enable\n}\n'
                body = 'profile docked {\n output new enable\n}\n'
                self.assertEqual(layout.merge_kanshi_config(old + later, "docked", body), body + later)
                duplicate = 'profile docked {\n output last enable\n}\n'
                self.assertEqual(layout.merge_kanshi_config(old + later + duplicate, "docked", body),
                                 old + later + body)

    def test_concurrent_saves_wait_for_lock(self):
        self.path.parent.mkdir(parents=True)
        lock_path = self.path.with_name(self.path.name + ".lock")
        errors = []
        def save():
            try:
                layout.write_kanshi_profile("second", self.outs, self.path)
            except Exception as exc:
                errors.append(exc)
        with lock_path.open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            thread = threading.Thread(target=save)
            thread.start()
            time.sleep(0.2)
            self.assertTrue(thread.is_alive())
            self.path.write_text('profile first {\n output eDP-1 enable\n}\n')
        thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(errors, [])
        text = self.path.read_text()
        self.assertIn('profile first {', text)
        self.assertIn('profile second {', text)

    def test_save_through_symlink_and_refuse_dangling(self):
        self.path.parent.mkdir(parents=True)
        target = self.path.parent / "real-config"
        target.write_text('# existing\n')
        self.path.symlink_to(target)
        layout.write_kanshi_profile("docked", self.outs, self.path)
        self.assertTrue(self.path.is_symlink())
        self.assertIn('profile docked {', target.read_text())
        target.unlink()
        with self.assertRaises(LayoutError):
            layout.write_kanshi_profile("docked", self.outs, self.path)
        self.assertTrue(self.path.is_symlink())

    def test_criteria_prefers_make_model_serial(self):
        hdmi = self.outs[0]
        self.assertEqual(layout.output_criteria(hdmi), "Dell Inc. DELL U2720Q ABC123")
        edp = self.outs[1]
        # serial missing -> Unknown
        self.assertEqual(layout.output_criteria(edp), "AU Optronics 0x5A2D Unknown")
        unk = layout.parse_outputs({"DP-1": DISABLED})[0]
        self.assertEqual(layout.output_criteria(unk), "DP-1")

    def test_body_includes_mode_position_scale_transform_and_disable(self):
        outs = self.outs + layout.parse_outputs({"DP-1": DISABLED})
        body = layout.kanshi_profile_body("docked", outs)
        self.assertIn("profile docked {", body)
        self.assertIn('output "Dell Inc. DELL U2720Q ABC123" {', body)
        self.assertIn("mode 3840x2160@60.000Hz", body)
        self.assertIn("position 1920,0", body)
        self.assertIn("scale 2", body)
        self.assertIn("transform normal", body)
        self.assertIn('output "AU Optronics 0x5A2D Unknown" {', body)
        self.assertIn("mode 1920x1080@60.000Hz", body)
        self.assertIn("position 0,0", body)
        self.assertIn("scale 1.25", body)
        self.assertIn("transform flipped-90", body)
        self.assertIn("output DP-1 disable", body)
        self.assertNotIn("@60.000\n", body.replace("@60.000Hz", ""))

    def test_bad_profile_name(self):
        with self.assertRaises(LayoutError):
            layout.kanshi_profile_body("has space", self.outs)
        with self.assertRaises(LayoutError):
            layout.kanshi_profile_body("../etc", self.outs)
        with self.assertRaises(LayoutError):
            layout.kanshi_profile_body("", self.outs)

    def test_write_mode_0600_and_merge(self):
        starter = "# comment-only starter\n# no profiles yet\n"
        self.path.parent.mkdir(parents=True)
        self.path.write_text(starter)
        os.chmod(self.path, 0o644)
        layout.write_kanshi_profile("docked", self.outs, self.path)
        mode = stat.S_IMODE(self.path.stat().st_mode)
        self.assertEqual(mode, 0o600)
        text = self.path.read_text()
        self.assertTrue(text.startswith("# comment-only starter"))
        self.assertIn("profile docked {", text)
        # Replace same-named profile; keep comments and other profiles
        other = self.path.read_text() + "\nprofile laptop {\n\toutput eDP-1 enable\n}\n"
        self.path.write_text(other)
        # Move HDMI to a new position and rewrite docked
        self.outs[0]["x"] = 0
        layout.write_kanshi_profile("docked", self.outs, self.path)
        merged = self.path.read_text()
        self.assertIn("profile laptop {", merged)
        self.assertIn("# comment-only starter", merged)
        self.assertEqual(merged.count("profile docked {"), 1)
        self.assertIn("position 0,0", merged)
        self.assertNotIn("position 1920,0", merged)
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)

    def test_merge_unclosed_profile_fails(self):
        with self.assertRaises(LayoutError):
            layout.merge_kanshi_config("profile docked {\n\toutput eDP-1 enable\n", "docked", "profile docked {\n}\n")

    def test_save_reloads_kanshi(self):
        calls = []

        def runner(cmd, timeout):
            calls.append(list(cmd))
            return 0, "", ""

        os.environ.pop("AVALONOS_TEST", None)
        os.environ.pop("AVALONOS_KANSHICTL", None)
        layout.save_current_profile("docked", outputs=self.outs, path=self.path, runner=runner)
        self.assertEqual(calls, [["/usr/bin/kanshictl", "reload"]])
        self.assertTrue(self.path.is_file())

    def test_save_keeps_file_if_reload_fails(self):
        def runner(cmd, timeout):
            return 1, "", "not running"

        with self.assertRaises(LayoutError) as cm:
            layout.save_current_profile("docked", outputs=self.outs, path=self.path, runner=runner)
        self.assertIn("kanshi reload failed", str(cm.exception))
        self.assertTrue(self.path.is_file())
        self.assertIn("profile docked {", self.path.read_text())

    def test_no_secrets_in_profile(self):
        body = layout.kanshi_profile_body("docked", self.outs)
        for needle in ("psk", "password", "secret", "BEGIN ", "KEY"):
            self.assertNotIn(needle.lower() if needle.islower() else needle, body)


# Exact strings from niri 26.04 (niri-ipc Transform serde + src/ipc/client.rs
# print_output). JSON uses Normal/90/180/270/Flipped/Flipped90/... ; text uses
# the human phrases below. kanshi 1.9 wants normal/90/.../flipped-90/...
JSON_TRANSFORMS = {
    "Normal": "normal",
    "90": "90",
    "180": "180",
    "270": "270",
    "Flipped": "flipped",
    "Flipped90": "flipped-90",
    "Flipped180": "flipped-180",
    "Flipped270": "flipped-270",
}
TEXT_TRANSFORMS = {
    "normal": "normal",
    "90° counter-clockwise": "90",
    "180°": "180",
    "270° counter-clockwise": "270",
    "flipped horizontally": "flipped",
    "90° counter-clockwise, flipped horizontally": "flipped-90",
    "flipped vertically": "flipped-180",
    "270° counter-clockwise, flipped horizontally": "flipped-270",
}


def _json_output(name, transform, make="Dell Inc.", model="DELL U2720Q", serial="ABC123"):
    return {
        name: {
            "name": name,
            "make": make,
            "model": model,
            "serial": serial,
            "modes": [{"width": 1920, "height": 1080, "refresh_rate": 60000, "is_preferred": True}],
            "current_mode": 0,
            "logical": {
                "x": 0,
                "y": 0,
                "width": 1920,
                "height": 1080,
                "scale": 1.0,
                "transform": transform,
            },
        }
    }


def _text_output(name, transform, make="Dell Inc.", model="DELL U2720Q", serial="ABC123", header="v26"):
    mms = f"{make} {model} {serial}"
    if header == "v26":
        head = f'Output "{mms}" ({name})'
    else:
        # Older / issue-style header still seen in the wild.
        head = f'Output "{name}" ({make} - {model} - {serial})'
    return (
        f"{head}\n"
        "  Current mode: 1920x1080 @ 60.000 Hz (preferred)\n"
        "  Variable refresh rate: not supported\n"
        "  Physical size: 300x190 mm\n"
        "  Logical position: 0, 0\n"
        "  Logical size: 1920x1080\n"
        "  Scale: 1\n"
        f"  Transform: {transform}\n"
        "  Available modes:\n"
        "    1920x1080@60.000 (current, preferred)\n"
    )


class TransformTranslationTests(unittest.TestCase):
    def test_json_pascal_and_serde_names(self):
        for raw, want in JSON_TRANSFORMS.items():
            with self.subTest(raw=raw):
                self.assertEqual(layout.kanshi_transform(raw), want)
                outs = layout.parse_outputs(_json_output("DP-1", raw))
                self.assertEqual(outs[0]["transform"], want)
                body = layout.kanshi_profile_body("docked", outs)
                self.assertIn(f"transform {want}", body)
                self.assertEqual(
                    layout.apply_argv("DP-1", "transform", raw),
                    ["/usr/bin/niri", "msg", "output", "DP-1", "transform", want],
                )

    def test_already_kanshi_names(self):
        for want in JSON_TRANSFORMS.values():
            with self.subTest(want=want):
                self.assertEqual(layout.kanshi_transform(want), want)

    def test_text_print_output_phrases(self):
        for raw, want in TEXT_TRANSFORMS.items():
            with self.subTest(raw=raw):
                self.assertEqual(layout.kanshi_transform(raw), want)
                blob = _text_output("HDMI-A-1", raw)
                outs = layout.parse_outputs_text(blob)
                self.assertEqual(outs[0]["name"], "HDMI-A-1")
                self.assertTrue(outs[0]["enabled"])
                self.assertEqual(outs[0]["transform"], want)
                self.assertEqual(outs[0]["current_mode"]["width"], 1920)
                body = layout.kanshi_profile_body("docked", outs)
                self.assertIn(f"transform {want}", body)

    def test_text_older_header(self):
        blob = _text_output("DP-1", "90° counter-clockwise, flipped horizontally", header="old")
        outs = layout.parse_outputs_text(blob)
        self.assertEqual(outs[0]["name"], "DP-1")
        self.assertEqual(outs[0]["make"], "Dell Inc.")
        self.assertEqual(outs[0]["model"], "DELL U2720Q")
        self.assertEqual(outs[0]["serial"], "ABC123")
        self.assertEqual(outs[0]["transform"], "flipped-90")

    def test_text_disabled(self):
        blob = (
            'Output "Unknown Unknown Unknown" (DP-2)\n'
            "  Disabled\n"
            "  Variable refresh rate: not supported\n"
            "  Physical size: unknown\n"
            "  Available modes:\n"
            "    1280x720@60.000 (preferred)\n"
        )
        outs = layout.parse_outputs_text(blob)
        self.assertEqual(outs[0]["name"], "DP-2")
        self.assertFalse(outs[0]["enabled"])
        self.assertIsNone(outs[0]["transform"])

    def test_unknown_transform_refuses_save(self):
        with self.assertRaises(LayoutError):
            layout.kanshi_transform("sideways")
        with self.assertRaises(LayoutError):
            layout.parse_outputs(_json_output("DP-1", "Rotate90"))
        with self.assertRaises(LayoutError):
            layout.parse_outputs_text(_text_output("DP-1", "clockwise 90"))
        with self.assertRaises(LayoutError):
            layout.kanshi_profile_body("docked", [{"name": "DP-1", "enabled": True, "current_mode": None,
                                                   "scale": 1, "transform": "FlippedNinety", "x": 0, "y": 0}])


class MalformedNiriTests(unittest.TestCase):
    def test_non_object_and_bad_logical(self):
        with self.assertRaises(LayoutError):
            layout.parse_outputs("[]")
        with self.assertRaises(LayoutError):
            layout.parse_outputs({"eDP-1": []})
        blob = _json_output("eDP-1", "Normal")
        blob["eDP-1"]["logical"] = "nope"
        with self.assertRaises(LayoutError):
            layout.parse_outputs(blob)
        blob = _json_output("eDP-1", "Normal")
        del blob["eDP-1"]["logical"]["scale"]
        with self.assertRaises(LayoutError):
            layout.parse_outputs(blob)

    def test_oversized_rejected(self):
        with self.assertRaises(LayoutError):
            layout.parse_outputs("{" + "x" * 1_000_001)
        with self.assertRaises(LayoutError):
            layout.parse_outputs_text("Output " + "x" * 1_000_001)


class PidfileIdentityTests(unittest.TestCase):
    def test_rejects_reused_pid_and_accepts_self(self):
        # Load already_running without bringing up GTK: exec only the helpers.
        src = (ROOT / "overlay/usr/share/AvalonOS/monitor-menu").read_text()
        start = src.find("def _pid_is_monitor_menu")
        end = src.find("class MonitorMenu")
        self.assertGreater(start, 0)
        ns = {"os": os, "signal": __import__("signal"), "Path": Path, "APP_ID": "AvalonOS-mon"}
        exec(src[start:end], ns)
        self.assertTrue(ns["_pid_is_monitor_menu"](os.getpid()) is False)
        # Our test process cmdline is the test runner, not monitor-menu.
        with tempfile.TemporaryDirectory() as td:
            pidfile = Path(td) / "avalonos-mon.pid"
            pidfile.write_text(str(os.getpid()))
            ns["PIDFILE"] = pidfile
            # Must not SIGTERM this test process.
            self.assertFalse(ns["already_running"]())
            self.assertFalse(pidfile.exists())

        # A fake cmdline that looks like the menu should be accepted.
        class FakePid:
            def __init__(self, text):
                self._text = text
            def read_bytes(self):
                return self._text
        orig = Path.read_bytes
        try:
            def fake_read_bytes(self):
                if str(self).endswith("/cmdline"):
                    return b"python3\x00/usr/share/AvalonOS/monitor-menu\x00"
                return orig(self)
            Path.read_bytes = fake_read_bytes
            self.assertTrue(ns["_pid_is_monitor_menu"](os.getpid()))
        finally:
            Path.read_bytes = orig




class ControlCharacterTests(unittest.TestCase):
    def test_newline_tab_cr_in_edid_fall_back_to_connector(self):
        blob = _json_output("DP-1", "Normal", model="Panel\ninjected profile/exec", serial="AB\tC\rD")
        outs = layout.parse_outputs(blob)
        self.assertEqual(outs[0]["name"], "DP-1")
        self.assertEqual(outs[0]["model"], "")
        self.assertIsNone(outs[0]["serial"])
        self.assertEqual(layout.output_criteria(outs[0]), "DP-1")
        body = layout.kanshi_profile_body("docked", outs)
        self.assertNotIn("injected", body)
        self.assertNotIn("profile/exec", body)
        self.assertIn("output DP-1", body)
        self.assertNotIn("\n", layout.output_criteria(outs[0]))

    def test_c1_next_line_and_nul(self):
        blob = _json_output("HDMI-A-1", "Normal", model="Panel\u0085odd", serial="S")
        outs = layout.parse_outputs(blob)
        self.assertEqual(layout.output_criteria(outs[0]), "HDMI-A-1")
        blob = _json_output("HDMI-A-1", "Normal")
        blob["HDMI-A-1"]["serial"] = "ABC\x00DEF"
        outs = layout.parse_outputs(json.dumps(blob))
        self.assertEqual(layout.output_criteria(outs[0]), "HDMI-A-1")

    def test_output_criteria_defends_raw_controls(self):
        out = {
            "name": "eDP-1",
            "make": "Dell Inc.",
            "model": "U27\n20Q",
            "serial": "ABC123",
            "enabled": True,
        }
        self.assertEqual(layout.output_criteria(out), "eDP-1")

    def test_dry_parse_rejects_unterminated_quote(self):
        with self.assertRaises(LayoutError) as ctx:
            layout.validate_kanshi_config('profile x {\n\toutput "foo\n')
        self.assertIn("unterminated", str(ctx.exception))

    def test_write_rejects_controls_before_replace(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "config"
            path.write_text("# previous\n")
            outs = [{
                "name": "eDP-1",
                "enabled": True,
                "current_mode": None,
                "scale": 1,
                "transform": "normal",
                "x": 0,
                "y": 0,
                "make": "Dell",
                "model": "X\nY",
                "serial": "1",
            }]
            # criteria falls back, so write succeeds using connector name
            layout.write_kanshi_profile("docked", outs, path)
            text = path.read_text()
            self.assertIn("output eDP-1", text)
            self.assertNotIn("X\nY", text)
            self.assertIn("# previous", text)


class ReloadEmptyProfileTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.path = Path(self.td.name) / "kanshi" / "config"
        self.path.parent.mkdir(parents=True)

    def tearDown(self):
        self.td.cleanup()

    def test_reload_ok_when_no_profile_yet(self):
        self.path.write_text("# comment-only starter\n# no profiles yet\n")
        def runner(cmd, timeout):
            self.assertEqual(cmd[-1], "reload")
            return 1, "", "Profile does not match the current output configuration\n"
        layout.reload_kanshi(runner, path=self.path)

    def test_reload_mismatch_with_profile_is_error(self):
        self.path.write_text("profile docked {\n\toutput eDP-1 enable\n}\n")
        def runner(cmd, timeout):
            return 1, "", "Profile does not match the current output configuration\n"
        with self.assertRaises(LayoutError) as ctx:
            layout.reload_kanshi(runner, path=self.path)
        self.assertIn("Profile does not match", str(ctx.exception))

    def test_reload_other_errors_still_surface(self):
        self.path.write_text("# comment-only starter\n")
        def runner(cmd, timeout):
            return 1, "", "not running"
        with self.assertRaises(LayoutError) as ctx:
            layout.reload_kanshi(runner, path=self.path)
        self.assertIn("not running", str(ctx.exception))


class LastDisplayRequeryTests(unittest.TestCase):
    def test_off_requeries_and_refuses_stale_last(self):
        stale_two = layout.parse_outputs(SAMPLE)
        self.assertGreater(len(layout.enabled_names(stale_two)), 1)
        only = {"eDP-1": SAMPLE["eDP-1"]}
        calls = []

        def runner(cmd, timeout):
            calls.append(list(cmd))
            if cmd[-2:] == ["--json", "outputs"]:
                return 0, json.dumps(only), ""
            return 0, "", ""

        with self.assertRaises(LayoutError) as ctx:
            layout.apply_output("eDP-1", "off", outputs=None, runner=runner)
        self.assertIn("last enabled", str(ctx.exception))
        self.assertTrue(any(c[-2:] == ["--json", "outputs"] for c in calls))
        self.assertFalse(any(c[-1] == "off" for c in calls))

    def test_off_revert_seconds_is_ten(self):
        src = (ROOT / "overlay/usr/share/AvalonOS/monitor-menu").read_text()
        self.assertIn("OFF_REVERT_SECONDS = 10", src)
        self.assertIn("timeout_add_seconds(OFF_REVERT_SECONDS", src)

    def test_off_revert_on_destroy_and_sigterm(self):
        src = (ROOT / "overlay/usr/share/AvalonOS/monitor-menu").read_text()
        self.assertIn('self.connect("destroy", self._on_destroy)', src)
        self.assertIn("def _on_destroy(self", src)
        self.assertIn("self._revert_off()", src)
        self.assertIn("signal.signal(signal.SIGTERM, _on_sigterm)", src)
        self.assertIn("win.destroy()", src)



class MonitorMenuCloseTests(unittest.TestCase):
    def test_close_without_off_including_after_save(self):
        # Minimal widgets retain signal handlers so destroy exercises the same
        # callback that GTK would invoke, without requiring GTK or a display.
        class Widget:
            def __init__(self, *args, **kwargs):
                self.handlers = {}
                self.text = kwargs.get("label", "")

            def connect(self, signal, callback, *args):
                self.handlers[signal] = (callback, args)

            def destroy(self):
                if "destroy" in self.handlers:
                    callback, args = self.handlers["destroy"]
                    callback(self, *args)

            def get_style_context(self):
                return self

            def get_children(self):
                return []

            def set_text(self, text):
                self.text = text

            def get_text(self):
                return self.text

            def __getattr__(self, name):
                return lambda *args, **kwargs: None

        for save_first in (False, True):
            with self.subTest(save_first=save_first), tempfile.TemporaryDirectory() as runtime:
                pending = {}
                def add_timer(_seconds, callback, *args):
                    source = len(pending) + 1
                    pending[source] = (callback, args)
                    return source

                def remove_timer(source):
                    return pending.pop(source, None) is not None

                gtk = types.SimpleNamespace(
                    Window=Widget, Label=Widget, Box=Widget, ScrolledWindow=Widget,
                    Entry=Widget, Button=Widget, ListStore=Widget,
                    WindowType=types.SimpleNamespace(TOPLEVEL=0),
                    Orientation=types.SimpleNamespace(VERTICAL=0, HORIZONTAL=1),
                    PolicyType=types.SimpleNamespace(NEVER=0, AUTOMATIC=1),
                    main_quit=mock.Mock(),
                )
                glib = types.SimpleNamespace(
                    timeout_add_seconds=mock.Mock(side_effect=add_timer),
                    source_remove=mock.Mock(side_effect=remove_timer),
                )
                gi = types.ModuleType("gi")
                gi.require_version = lambda *args: None
                repository = types.ModuleType("gi.repository")
                repository.Gtk, repository.GLib = gtk, glib
                repository.Gdk, repository.Pango = types.SimpleNamespace(), types.SimpleNamespace()
                gi.repository = repository
                modules = {"gi": gi, "gi.repository": repository}
                with mock.patch.dict(sys.modules, modules), \
                     mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": runtime}), \
                     mock.patch("subprocess.Popen") as popen:
                    import importlib.machinery
                    path = ROOT / "overlay/usr/share/AvalonOS/monitor-menu"
                    loader = importlib.machinery.SourceFileLoader("offline_monitor_menu", str(path))
                    spec = importlib.util.spec_from_loader(loader.name, loader)
                    menu = importlib.util.module_from_spec(spec)
                    loader.exec_module(menu)
                    with mock.patch.object(menu.layout, "query_outputs", return_value=[]) as query, \
                         mock.patch.object(menu.layout, "save_current_profile", return_value="/fake/config") as save:
                        win = menu.MonitorMenu()
                        query.assert_called_once_with()
                        self.assertIsNone(win._pending_off)
                        self.assertIsNone(win._off_timer)
                        self.assertIsNone(win._off_bar)
                        if save_first:
                            name = Widget()
                            name.set_text("docked")
                            win.on_save(None, name)
                            save.assert_called_once_with("docked", outputs=None)
                        else:
                            save.assert_not_called()
                        win.destroy()  # Any exception fails the test.
                        gtk.main_quit.assert_called_once_with()
                        self.assertIsNone(win._off_timer)
                        self.assertEqual(pending, {})
                        popen.assert_not_called()


class MonitorMenuPaintTests(unittest.TestCase):
    """QA L-A: set_app_paintable(True) made GTK skip the CSS window background,
    so niri's neon focus border showed through and hid the title."""

    def _tree(self):
        import ast
        path = ROOT / "overlay/usr/share/AvalonOS/monitor-menu"
        return ast.parse(path.read_text(), filename=str(path))

    def test_no_set_app_paintable_call(self):
        import ast
        calls = [n for n in ast.walk(self._tree())
                 if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                 and n.func.attr == "set_app_paintable"]
        self.assertEqual(calls, [], "monitor-menu must let GTK paint the window background")

    def test_css_paints_window_and_scrolled_background(self):
        src = (ROOT / "overlay/usr/share/AvalonOS/monitor-menu").read_text()
        self.assertIn("background: {BG};", src)
        self.assertIn("scrolledwindow {{ background: {BG}; }}", src)
        self.assertIn('label.title {{ color: {NEON}', src)



class MonitorMenuChromeTests(unittest.TestCase):
    """Master Chief 2026-11-29: drop kanshi helper copy; thin accent border from palette.env."""

    def setUp(self):
        self.src = (ROOT / "overlay/usr/share/AvalonOS/monitor-menu").read_text()
        self.palette = (ROOT / "overlay/usr/share/AvalonOS/palette.env").read_text()

    def test_kanshi_helper_lines_removed(self):
        self.assertNotIn("Changes are temporary until saved as a kanshi profile", self.src)
        self.assertNotIn("Writes ~/.config/kanshi/config (0600) and reloads kanshi.", self.src)
        # The save action itself stays.
        self.assertIn("Save as kanshi profile", self.src)

    def test_palette_is_read_from_shipped_file(self):
        self.assertIn("_load_palette", self.src)
        self.assertIn("palette.env", self.src)
        # Border colour comes from the ACCENT token, not a hardcoded neon.
        self.assertIn("border: 2px solid {ACCENT}", self.src)
        self.assertNotIn("#39FF14", self.src)
        self.assertIn("AVALONOS_ACCENT=#C2185B", self.palette)

    def test_borders_are_thin_and_use_accent(self):
        import re
        # Window chrome: 1 or 2 px accent.
        self.assertRegex(self.src, r"border:\s*[12]px solid \{ACCENT\}")
        # Widget outlines are 1px accent, never neon.
        borders = re.findall(r"border:\s*(\d+)px solid \{(\w+)\}", self.src)
        self.assertTrue(borders)
        for width, color in borders:
            self.assertIn(width, ("1", "2"))
            self.assertEqual(color, "ACCENT")
        self.assertNotRegex(self.src, r"border:\s*\d+px solid \{NEON\}")

    def test_niri_does_not_stack_a_neon_focus_ring_on_the_menu(self):
        kdl = (ROOT / "overlay/etc/niri/config.kdl").read_text()
        # The AvalonOS-mon rule turns the default 2px neon focus-ring off so
        # the menu's own 2px accent border is the only chrome.
        mon = kdl.split('match app-id="^AvalonOS-mon$"')[1].split("window-rule")[0]
        self.assertIn("focus-ring { off }", mon)

    def test_load_palette_returns_shipped_accent(self):
        # Execute just the palette helpers against the tree's palette.env.
        import importlib.machinery, importlib.util, os
        path = ROOT / "overlay/usr/share/AvalonOS/monitor-menu"
        # Avoid Gtk import: compile and exec only the helpers by running the
        # file with a stub gi if needed — _load_palette runs at import, so
        # point the hook at the tree palette and stub gi.
        import sys, types
        gi = types.ModuleType("gi")
        gi.require_version = lambda *a, **k: None
        repo = types.ModuleType("gi.repository")
        class _Dummy:
            def __getattr__(self, name):
                return type(name, (), {})
        repo.Gtk = _Dummy()
        repo.Gdk = _Dummy()
        repo.GLib = _Dummy()
        repo.Pango = _Dummy()
        sys.modules.setdefault("gi", gi)
        sys.modules.setdefault("gi.repository", repo)
        os.environ["AVALONOS_TEST_HOOKS"] = "1"
        os.environ["AVALONOS_PALETTE_ENV"] = str(ROOT / "overlay/usr/share/AvalonOS/palette.env")
        os.environ.setdefault("XDG_RUNTIME_DIR", "/tmp")
        loader = importlib.machinery.SourceFileLoader("avalonos_monitor_menu_palette", str(path))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        mod = importlib.util.module_from_spec(spec)
        # monitor-menu also loads monitor-layout; that file is a sibling and has no gi.
        try:
            loader.exec_module(mod)
        except SystemExit:
            self.fail("palette load exited")
        self.assertEqual(mod.ACCENT, "#C2185B")
        self.assertEqual(mod.BG, "#0A1628")
        self.assertEqual(mod.NEON, "#39FF14")
        self.assertNotEqual(mod.ACCENT, mod.NEON)


def main():
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
