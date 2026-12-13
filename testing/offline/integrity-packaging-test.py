#!/usr/bin/env python3
"""Static checks for the staged integrity integration; this is not a VM test."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
PKG = ROOT / "packaging/integrity"


class PackagingTests(unittest.TestCase):
    def test_actions_are_unfiltered_and_ordered(self):
        self.assertEqual((PKG / "actions.d/avalonos-boot-baseline.actions").read_text().splitlines(), [
            "pre_transaction::::/usr/libexec/avalonos/boot-baseline pre",
            "post_transaction::::/usr/libexec/avalonos/boot-baseline post",
        ])

    def test_all_akmods_units_have_hooks(self):
        for unit in ("akmods.service", "akmods@.service", "akmods-shutdown.service"):
            data = (PKG / f"systemd/{unit}.d/50-avalonos-boot-baseline.conf").read_text()
            self.assertIn("ExecStartPre=-/usr/libexec/avalonos/boot-baseline pre", data)
            self.assertIn("ExecStartPost=-/usr/libexec/avalonos/boot-baseline post", data)

    def test_firstboot_explicitly_starts_init_after_real_akmods_units(self):
        first = (PKG / "systemd/avalonos-firstboot-user.service.d/20-avalonos-gate.conf").read_text()
        init = (PKG / "systemd/avalonos-boot-baseline-init.service").read_text()
        self.assertIn("ExecStartPost=/usr/bin/systemctl --no-block start avalonos-boot-baseline-init.service", first)
        self.assertIn("After=avalonos-firstboot-user.service akmods.service akmods-shutdown.service", init)
        self.assertNotIn("akmods@.service", init)

    def test_pam_stack_order_and_persistent_lockout(self):
        lines = [line for line in (PKG / "avalonos-rebaseline.pam").read_text().splitlines() if line and not line.startswith("#")]
        self.assertEqual(len(lines), 6)
        self.assertIn("pam_faillock.so preauth", lines[0])
        self.assertIn("pam_unix.so", lines[1])
        self.assertIn("pam_faillock.so authfail", lines[2])
        self.assertIn("pam_faillock.so", lines[4])
        self.assertIn("pam_unix.so", lines[5])
        for line in (lines[0], lines[2]):
            for option in ("deny=3", "unlock_time=900", "even_deny_root", "dir=/var/lib/avalonos/faillock"):
                self.assertIn(option, line)


if __name__ == "__main__":
    unittest.main()
