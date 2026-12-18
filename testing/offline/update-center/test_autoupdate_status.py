import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
NOTIFY_SCRIPT = ROOT / "overlay/usr/libexec/avalonos/update-center-notify"
loader = importlib.machinery.SourceFileLoader("update_center_notify", str(NOTIFY_SCRIPT))
spec = importlib.util.spec_from_loader(loader.name, loader)
notify = importlib.util.module_from_spec(spec)
loader.exec_module(notify)


class StatusTest(unittest.TestCase):
    def test_epoch_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "status.json"
            for timestamp in (0, 1730000000, 2**64 - 1, -1, 2**64, True, "123"):
                data = {"verb": "autoupdate", "mode": "security", "result": "failed", "reboot_pending": False, "time": timestamp}
                path.write_text(json.dumps(data))
                result = notify._read_autoupdate_status(str(path), True)
                self.assertEqual(result is not None, type(timestamp) is int and 0 <= timestamp <= 2**64 - 1)

    def test_failed_step_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "status.json"
            valid_steps = ("update", "verify", "needs-restarting", "history", "status", "boot_verify", "a" * 32)
            for step in valid_steps:
                data = {
                    "verb": "autoupdate",
                    "mode": "security",
                    "result": "failed",
                    "reboot_pending": False,
                    "failed_step": step,
                    "time": 1730000000,
                }
                path.write_text(json.dumps(data))
                parsed = notify._read_autoupdate_status(str(path), True)
                self.assertIsNotNone(parsed, f"expected valid failed_step {step!r}")
                self.assertEqual(parsed["failed_step"], step)

            invalid_steps = (
                "",
                "a" * 33,
                "Update",
                "step1",
                "update\n",
                "update fail",
                "update;id",
                "../bad",
                "\u00e9",
                123,
                True,
                None,
                ["update"],
            )
            for bad in invalid_steps:
                data = {
                    "verb": "autoupdate",
                    "mode": "security",
                    "result": "failed",
                    "reboot_pending": False,
                    "failed_step": bad,
                    "time": 1730000000,
                }
                path.write_text(json.dumps(data))
                self.assertIsNone(notify._read_autoupdate_status(str(path), True), f"expected rejection for {bad!r}")

            for non_failed in ("ok", "refused"):
                data = {
                    "verb": "autoupdate",
                    "mode": "security",
                    "result": non_failed,
                    "reboot_pending": False,
                    "failed_step": "update",
                    "time": 1730000000,
                }
                path.write_text(json.dumps(data))
                self.assertIsNone(notify._read_autoupdate_status(str(path), True))

            extra = {
                "verb": "autoupdate",
                "mode": "security",
                "result": "failed",
                "reboot_pending": False,
                "failed_step": "update",
                "extra": "nope",
                "time": 1730000000,
            }
            path.write_text(json.dumps(extra))
            self.assertIsNone(notify._read_autoupdate_status(str(path), True))

    def test_failed_status_notifies_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            dnf = t / "dnf"
            notify_bin = t / "notify-send"
            launch = t / "launch"
            status_path = t / "status.json"
            notify_args = t / "notify-args"
            action_file = t / "action"
            launched = t / "launched"

            dnf.write_text('#!/bin/sh\nprintf \'[{"type":"reboot","reboot_required":false}]\'\n')
            notify_bin.write_text(
                "#!/bin/sh\n"
                f'printf "%s\\0" "$@" > "{notify_args}"\n'
                f'cat "{action_file}"\n'
            )
            launch.write_text(f'#!/bin/sh\nprintf "launched\\n" >> "{launched}"\n')
            for p in (dnf, notify_bin, launch):
                p.chmod(0o755)

            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "AVALONOS_TEST_HOOKS": "1",
                "AVALONOS_DNF5": str(dnf),
                "AVALONOS_NOTIFY_SEND": str(notify_bin),
                "AVALONOS_LAUNCH": str(launch),
                "AVALONOS_AUTOUPDATE_STATUS": str(status_path),
            }

            for step, action, expect_launch in (
                ("update", "default\n", True),
                ("needs-restarting", "", False),
                ("history", "", False),
            ):
                notify_args.unlink(missing_ok=True)
                launched.unlink(missing_ok=True)
                action_file.write_text(action)
                status_payload = {
                    "verb": "autoupdate",
                    "mode": "security",
                    "result": "failed",
                    "reboot_pending": False,
                    "failed_step": step,
                    "time": 1730000000,
                }
                status_path.write_text(json.dumps(status_payload) + "\n")
                status_path.chmod(0o644)

                res = subprocess.run([str(NOTIFY_SCRIPT)], env=env, check=False)
                self.assertEqual(res.returncode, 0)
                self.assertTrue(notify_args.is_file(), f"expected failure notice for failed_step={step}")
                argv = [a.decode("utf-8") for a in notify_args.read_bytes().split(b"\0")[:-1]]
                self.assertEqual(
                    argv,
                    [
                        "--app-name=AvalonOS Update Center",
                        "--urgency=normal",
                        "--action=default=Open Update Center",
                        "--wait",
                        "Automatic update failed",
                        "Automatic update failed - open Update Center",
                    ],
                )
                self.assertEqual(launched.is_file(), expect_launch)

            for bad_step in ("update;bad", "a" * 33, "UPPER"):
                notify_args.unlink(missing_ok=True)
                launched.unlink(missing_ok=True)
                action_file.write_text("default\n")
                status_path.write_text(
                    json.dumps(
                        {
                            "verb": "autoupdate",
                            "mode": "security",
                            "result": "failed",
                            "reboot_pending": False,
                            "failed_step": bad_step,
                            "time": 1730000000,
                        }
                    )
                    + "\n"
                )
                res = subprocess.run([str(NOTIFY_SCRIPT)], env=env, check=False)
                self.assertEqual(res.returncode, 0)
                self.assertFalse(notify_args.is_file(), f"unexpected notice for bad failed_step={bad_step!r}")
                self.assertFalse(launched.is_file())

            self.assertEqual(stat.S_IMODE(NOTIFY_SCRIPT.stat().st_mode), 0o755)

    def test_recovery_required_validation_and_notice(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            path = t / "status.json"
            for val in (True, False):
                data = {
                    "verb": "autoupdate",
                    "mode": "security",
                    "result": "failed",
                    "reboot_pending": False,
                    "failed_step": "update",
                    "recovery_required": val,
                    "time": 1730000000,
                }
                path.write_text(json.dumps(data))
                parsed = notify._read_autoupdate_status(str(path), True)
                self.assertIsNotNone(parsed)
                self.assertIs(parsed["recovery_required"], val)

            for bad in (1, 0, "true", "1", None, [], {}):
                data = {
                    "verb": "autoupdate",
                    "mode": "security",
                    "result": "failed",
                    "reboot_pending": False,
                    "failed_step": "verify",
                    "recovery_required": bad,
                    "time": 1730000000,
                }
                path.write_text(json.dumps(data))
                self.assertIsNone(notify._read_autoupdate_status(str(path), True), f"expected rejection for {bad!r}")

            for non_failed in ("ok", "refused"):
                for val in (True, False):
                    data = {
                        "verb": "autoupdate",
                        "mode": "security",
                        "result": non_failed,
                        "reboot_pending": False,
                        "recovery_required": val,
                        "time": 1730000000,
                    }
                    path.write_text(json.dumps(data))
                    self.assertIsNone(notify._read_autoupdate_status(str(path), True))

            dnf = t / "dnf"
            notify_bin = t / "notify-send"
            launch = t / "launch"
            notify_args = t / "notify-args"
            action_file = t / "action"
            launched = t / "launched"
            dnf.write_text('#!/bin/sh\nprintf \'[{"type":"reboot","reboot_required":false}]\'\n')
            notify_bin.write_text(
                "#!/bin/sh\n"
                f'printf "%s\\0" "$@" > "{notify_args}"\n'
                f'cat "{action_file}"\n'
            )
            launch.write_text(f'#!/bin/sh\nprintf "launched\\n" >> "{launched}"\n')
            for p in (dnf, notify_bin, launch):
                p.chmod(0o755)
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "AVALONOS_TEST_HOOKS": "1",
                "AVALONOS_DNF5": str(dnf),
                "AVALONOS_NOTIFY_SEND": str(notify_bin),
                "AVALONOS_LAUNCH": str(launch),
                "AVALONOS_AUTOUPDATE_STATUS": str(path),
            }

            action_file.write_text("default\n")
            path.write_text(
                json.dumps(
                    {
                        "verb": "autoupdate",
                        "mode": "security",
                        "result": "failed",
                        "reboot_pending": False,
                        "failed_step": "update",
                        "recovery_required": True,
                        "time": 1730000000,
                    }
                )
                + "\n"
            )
            path.chmod(0o644)
            res = subprocess.run([str(NOTIFY_SCRIPT)], env=env, check=False)
            self.assertEqual(res.returncode, 0)
            self.assertTrue(notify_args.is_file())
            argv = [a.decode("utf-8") for a in notify_args.read_bytes().split(b"\0")[:-1]]
            self.assertEqual(
                argv,
                [
                    "--app-name=AvalonOS Update Center",
                    "--urgency=critical",
                    "--action=default=Open Update Center",
                    "--wait",
                    "Boot recovery required",
                    "Automatic update failed and boot integrity verification failed; boot recovery is required before restarting - open Update Center",
                ],
            )
            self.assertTrue(launched.is_file())

            # Invalid recovery_required type fails closed with no notice.
            notify_args.unlink(missing_ok=True)
            launched.unlink(missing_ok=True)
            path.write_text(
                json.dumps(
                    {
                        "verb": "autoupdate",
                        "mode": "security",
                        "result": "failed",
                        "reboot_pending": False,
                        "failed_step": "update",
                        "recovery_required": "yes",
                        "time": 1730000000,
                    }
                )
                + "\n"
            )
            res = subprocess.run([str(NOTIFY_SCRIPT)], env=env, check=False)
            self.assertEqual(res.returncode, 0)
            self.assertFalse(notify_args.is_file())
            self.assertFalse(launched.is_file())

    def test_rpm_source_staging(self):
        script = (ROOT / "scripts/build-rpms.sh").read_text()
        for path in ("installer/updates/etc/anaconda.repos.d/avalonos-rpmfusion.repo", "kickstart/AvalonOS.ks"):
            self.assertIn(path, script)
            self.assertTrue((ROOT / path).is_file())
        spec_text = (ROOT / "packaging/rpm/avalonos-rs.spec").read_text()
        for line in spec_text.splitlines():
            if line.startswith("install -Dpm 0644 rust/sc-helper/data/"):
                self.assertTrue((ROOT / line.split()[3]).is_file())
        self.assertIn('cp -a "$ROOT/rust/."', script)


if __name__ == "__main__":
    unittest.main()
