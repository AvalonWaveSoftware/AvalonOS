#!/usr/bin/env python3
"""P-H2-011: 0600 is not required on vfat; required on a Unix fs. Stops the UEFI loop."""
import importlib.machinery
import importlib.util
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
HASH = "grub.pbkdf2.sha512.10000.ABCD.1234"


def load_mu(user_cfg: str):
    os.environ["AVALONOS_GRUB_USER_CFG"] = user_cfg
    os.environ.setdefault("AVALONOS_GRUB_CONFIG", user_cfg + ".grub.cfg")
    loader = importlib.machinery.SourceFileLoader("firstboot_vfat", str(ROOT / "overlay/usr/bin/avalonos-make-user"))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mu = importlib.util.module_from_spec(spec)
    loader.exec_module(mu)
    return mu


class VfatMode(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cfg = Path(self.tmp.name) / "user.cfg"
        self.cfg.write_text("GRUB2_PASSWORD=" + HASH + "\n", encoding="ascii")
        os.chmod(self.cfg, 0o700)  # what vfat reports; 0600 would be ignored
        self.mu = load_mu(str(self.cfg))

    def test_vfat_0700_is_ready(self):
        with patch.object(self.mu, "_fstype", return_value="vfat"):
            self.assertFalse(self.mu._mode_enforced(str(self.cfg)))
            self.assertTrue(self.mu.grub_ready())

    def test_xfs_0700_is_not_ready(self):
        with patch.object(self.mu, "_fstype", return_value="xfs"):
            self.assertTrue(self.mu._mode_enforced(str(self.cfg)))
            self.assertFalse(self.mu.grub_ready())
        os.chmod(self.cfg, 0o600)
        with patch.object(self.mu, "_fstype", return_value="xfs"):
            self.assertTrue(self.mu.grub_ready())

    def test_no_efi_copy_in_grub_paths(self):
        self.assertEqual(self.mu.grub_paths(), [str(self.cfg)])
        self.assertFalse(hasattr(self.mu, "GRUB_EFI_USER_CFG"))


if __name__ == "__main__":
    unittest.main()
