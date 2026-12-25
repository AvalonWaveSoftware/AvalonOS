#!/usr/bin/env python3
"""Offline tests for the Anaconda GRUB password spoke, 90-avalonos.conf, and install-user-finalize."""

from __future__ import annotations

import configparser
import importlib.machinery
import importlib.util
import os
import stat
import sys
sys.dont_write_bytecode = True
import tempfile
import types
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ADDON = ROOT / "installer/updates/usr/share/anaconda/addons/org_avalonos_grub"
CONF = ROOT / "installer/updates/etc/anaconda/conf.d/90-avalonos.conf"
FINALIZE = ROOT / "overlay/usr/libexec/avalonos/install-user-finalize"


def load_grub_hash():
    # Stub minimal pyanaconda modules so grub_hash.py can be unit-tested offline.
    stub_mods = {}
    for name in (
        "pyanaconda",
        "pyanaconda.anaconda_loggers",
        "pyanaconda.modules",
        "pyanaconda.modules.common",
        "pyanaconda.modules.common.constants",
        "pyanaconda.modules.common.constants.objects",
        "pyanaconda.modules.common.constants.services",
    ):
        m = types.ModuleType(name)
        stub_mods[name] = m
        sys.modules.setdefault(name, m)

    import logging

    stub_mods["pyanaconda.anaconda_loggers"].get_module_logger = logging.getLogger
    stub_mods["pyanaconda.modules.common.constants.objects"].USER_INTERFACE = "UI"

    class _FakeRuntime:
        @staticmethod
        def get_proxy(_obj):
            class _Proxy:
                DisplayModeNonInteractive = False

            return _Proxy()

    stub_mods["pyanaconda.modules.common.constants.services"].RUNTIME = _FakeRuntime

    spec = importlib.util.spec_from_file_location("grub_hash_under_test", ADDON / "grub_hash.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def load_finalize():
    loader = importlib.machinery.SourceFileLoader("install_user_finalize_under_test", str(FINALIZE))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class AnacondaGrubSpokeTests(unittest.TestCase):
    def test_glade_xml_and_signals(self):
        tree = ET.parse(ADDON / "gui/spokes/grub_password.glade")
        root = tree.getroot()
        ids = {el.attrib.get("id") for el in root.iter("object")}
        for required in (
            "grubPasswordWindow",
            "password_entry",
            "password_confirmation_entry",
            "password_bar",
            "password_label",
        ):
            self.assertIn(required, ids)

        py_src = (ADDON / "gui/spokes/grub_password.py").read_text(encoding="utf-8")
        for sig in root.iter("signal"):
            handler = sig.attrib["handler"]
            self.assertIn(f"def {handler}(", py_src)

    def test_python_spokes_compile(self):
        for path in (
            ADDON / "grub_hash.py",
            ADDON / "gui/spokes/grub_password.py",
            ADDON / "tui/spokes/grub_password.py",
        ):
            src = path.read_text(encoding="utf-8")
            compile(src, str(path), "exec")
            # Spokes must load grub_hash.py relative to __file__ because Anaconda's
            # fallback loader does not put /usr/share/anaconda/addons on sys.path.
            if path.name == "grub_password.py":
                self.assertNotIn("from org_avalonos_grub", src)
                self.assertIn("spec_from_file_location", src)

    def test_anaconda_conf_policies(self):
        cp = configparser.ConfigParser()
        cp.read(CONF, encoding="utf-8")
        self.assertEqual(cp.get("Payload", "default_source"), "CLOSEST_MIRROR")
        self.assertEqual(cp.get("Payload", "verify_ssl"), "True")
        self.assertEqual(cp.get("User Interface", "can_change_root"), "True")
        self.assertEqual(cp.get("User Interface", "can_change_users"), "True")
        policies = cp.get("User Interface", "password_policies")
        for name in ("root", "user", "luks", "grub"):
            self.assertIn(f"{name} (quality 1, length 14, strict)", policies)

    def test_grub_hash_parsing_and_rejection(self):
        mod = load_grub_hash()
        sample = "grub.pbkdf2.sha512.10000.ABCD1234.5678EF90"
        self.assertTrue(mod.valid_grub_hash(sample))
        self.assertFalse(mod.valid_grub_hash("grub.pbkdf2.sha512.bad.ABCD.1234"))
        self.assertFalse(mod.valid_grub_hash("plaintext"))

        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "fake-mkpasswd"
            fake.write_text(
                f"#!/bin/sh\ncat >/dev/null\nprintf 'PBKDF2 hash of your password is {sample}\\n'\n",
                encoding="utf-8",
            )
            fake.chmod(0o755)
            self.assertEqual(mod.hash_grub_password("CorrectHorseBattery14!", str(fake)), sample)
            with self.assertRaises(ValueError):
                mod.hash_grub_password("", str(fake))
            with self.assertRaises(ValueError):
                mod.hash_grub_password("bad\nnewline", str(fake))

    def test_install_user_finalize_home_setup(self):
        mod = load_finalize()
        uid, gid = os.getuid(), os.getgid()
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            skel = t / "skel"
            (skel / ".config/rofi").mkdir(parents=True)
            (skel / ".config/rofi/config.rasi").write_text("@theme \"avalon\"\n", encoding="utf-8")
            docs = t / "docs"
            docs.mkdir()
            (docs / "Welcome.md").write_text("# Welcome\n", encoding="utf-8")
            home = t / "home"
            home.mkdir()
            (home / ".bashrc").write_text("# bashrc\n", encoding="utf-8")
            (home / ".bashrc").chmod(0o644)

            mod.harden_home(home, uid, gid, skel_dir=skel, docs_dir=docs)

            self.assertEqual((home / ".config/rofi/config.rasi").read_text(encoding="utf-8"), '@theme "avalon"\n')
            self.assertEqual((home / "AvalonOS-Docs/Welcome.md").read_text(encoding="utf-8"), "# Welcome\n")
            self.assertEqual(stat.S_IMODE((home / ".config").stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE((home / ".config/kanshi").stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE((home / ".bashrc").stat().st_mode), 0o640)

            state = t / "state"
            mod.write_user_ready(state)
            self.assertEqual(stat.S_IMODE(state.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE((state / "user-ready").stat().st_mode), 0o600)

            shadow = t / "shadow"
            shadow.write_text(
                "root:!:20000:0:99999:7:::\n"
                "alice:$y$j9T$abc$def:20000:0:99999:7:::\n"
                "empty::20000:0:99999:7:::\n",
                encoding="utf-8",
            )
            self.assertEqual(mod.shadow_state(mod.shadow_password_field("root", shadow)), "locked")
            self.assertEqual(mod.shadow_state(mod.shadow_password_field("alice", shadow)), "usable")
            self.assertEqual(mod.shadow_state(mod.shadow_password_field("empty", shadow)), "empty")
            self.assertEqual(mod.shadow_state(mod.shadow_password_field("missing", shadow)), "empty")
            self.assertTrue(mod.ensure_root_safe(shadow))


if __name__ == "__main__":
    unittest.main()
