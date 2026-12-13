import importlib.machinery
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
loader = importlib.machinery.SourceFileLoader("update_center_notify", str(ROOT / "overlay/usr/libexec/avalonos/update-center-notify"))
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
