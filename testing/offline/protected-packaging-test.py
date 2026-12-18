#!/usr/bin/env python3
"""Regression checks for the shipped DNF protected-package policy."""
from pathlib import Path
import re
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[2]
REQUIRED_CORE = {
    "avalonos",
    "avalonos-branding",
    "avalonos-cis",
    "avalonos-desktop-config",
    "avalonos-desktop-tools",
    "avalonos-dnf-config",
    "avalonos-firstboot",
    "avalonos-greeter",
    "avalonos-hw",
    "avalonos-integrity",
    "avalonos-network",
    "avalonos-rs",
    "avalonos-scap-l2",
    "avalonos-session",
    "avalonos-software-center",
    "dnf5",
    "rpm",
    "systemd",
}


def spec_packages() -> set[str]:
    packages: set[str] = set()
    for spec in sorted((ROOT / "packaging/rpm").glob("*.spec")):
        base_name = None
        for raw in spec.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if line.startswith("Name:") and base_name is None:
                base_name = line.split(":", 1)[1].strip()
                packages.add(base_name)
            elif line.startswith("%package") and base_name is not None:
                parts = line.split()[1:]
                if len(parts) >= 2 and parts[0] == "-n":
                    packages.add(parts[1])
                elif parts:
                    packages.add(f"{base_name}-{parts[0]}")
    return packages


class ProtectedPackaging(unittest.TestCase):
    def test_policy_uses_literal_core_package_names(self):
        policy = ROOT / "overlay/etc/dnf/protected.d/avalonos.conf"
        entries = [
            line.split("#", 1)[0].strip()
            for line in policy.read_text(encoding="utf-8").splitlines()
        ]
        entries = [entry for entry in entries if entry]
        self.assertEqual(len(entries), len(set(entries)), "duplicate protected.d entries")
        for entry in entries:
            self.assertRegex(
                entry,
                r"^[A-Za-z0-9._+-]+$",
                f"protected.d must list literal package names (no globs): {entry!r}",
            )
        entry_set = set(entries)
        self.assertNotIn("avalonos-*", entry_set)
        self.assertNotIn("kernel-core", entry_set)
        self.assertNotIn("avalonos-testseed", entry_set)
        self.assertTrue(REQUIRED_CORE.issubset(entry_set), f"missing: {sorted(REQUIRED_CORE - entry_set)}")
        defined = spec_packages()
        for entry in entries:
            if entry.startswith("avalonos"):
                self.assertIn(entry, defined, f"{entry} is not defined in packaging/rpm/*.spec")

    def test_spec_owns_dir_and_tracks_config(self):
        spec = (ROOT / "packaging/rpm/avalonos.spec").read_text(encoding="utf-8")
        section = spec.split("%files dnf-config", 1)[1].split("%files integrity", 1)[0]
        self.assertIn("%dir %attr(0755,root,root) %{_sysconfdir}/dnf/protected.d", section)
        self.assertRegex(
            section,
            r"(?m)^(?:%attr\([^)]+\)\s+)?%config\(noreplace\)\s+%\{_sysconfdir\}/dnf/protected\.d/avalonos\.conf$",
        )

    def test_packaged_dirs_tree_passes(self):
        proc = subprocess.run(
            ["bash", str(ROOT / "scripts/check-packaged-dirs.sh"), "--tree", str(ROOT)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")


if __name__ == "__main__":
    unittest.main()
