#!/usr/bin/env python3
"""Exercise smoke-gate success and failure reporting with disposable fake processes."""
import os
from pathlib import Path
import subprocess
import socket
import tempfile
import unittest

SMOKE = Path(__file__).with_name('rust-net-menu-smoke.sh')
WESTON = '''#!/usr/bin/env python3
import os, signal, socket, sys, time
name = next(x.split('=', 1)[1] for x in sys.argv if x.startswith('--socket='))
s = socket.socket(socket.AF_UNIX)
s.bind(os.path.join(os.environ['XDG_RUNTIME_DIR'], name))
signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
while True: time.sleep(0.1)
'''
MENU = '''#!/usr/bin/env python3
import os, signal, sys, time
from pathlib import Path
runtime = os.environ.get('XDG_RUNTIME_DIR')
if not runtime:
    print('avalonos-net-menu: XDG_RUNTIME_DIR is not set', file=sys.stderr)
    sys.exit(1)
pidfile = Path(runtime) / 'avalonos-net.pid'
if pidfile.exists():
    os.kill(int(pidfile.read_text()), signal.SIGTERM)
    pidfile.unlink(missing_ok=True)
    sys.exit(0)
for stale in Path(runtime).glob('avalonos-nm-*'): stale.unlink()
def stop(*_):
    pidfile.unlink(missing_ok=True)
    sys.exit(0)
signal.signal(signal.SIGTERM, stop)
pidfile.write_text(str(os.getpid()))
actions = {'home-edit': 'editor', 'home-copy': 'copy 192.0.2.1',
           'home-nmtui': 'nmtui --class AvalonOS-nmtui -e nmtui',
           'home-disconnect': 'disconnect wlan0'}
mode = os.environ.get('AVALONOS_NET_MENU_UI_PROBE', '')
if mode in ('wifi-toggle', 'wifi-forget', 'wifi-connect', 'wifi-success', 'vpn-profile', 'vpn-certificate', 'vpn-success'):
    (Path(runtime) / 'avalonos-net-ui-probe').write_text('PASS')
    stop()
if mode in actions:
    with open(os.environ['AVALONOS_UI_ACTION_LOG'], 'a') as log:
        print(actions[mode], file=log)
    stop()
print(' -> xdg_surface#4.get_toplevel(new id xdg_toplevel#5)', file=sys.stderr, flush=True)
print(' -> xdg_toplevel#5.set_app_id("AvalonOS-net")', file=sys.stderr, flush=True)
print('xdg_toplevel#5.configure(0, 0, array[0])', file=sys.stderr, flush=True)
print(' -> xdg_surface#4.ack_configure(1)', file=sys.stderr, flush=True)
(Path(runtime) / 'avalonos-net-ui-probe').write_text(os.environ.get('FAKE_PROBE_RESULT', 'PASS'))
(Path(runtime) / 'avalonos-net-helper-mask').write_text('0000000000000000')
while True: time.sleep(0.1)
'''

class SmokeGateTests(unittest.TestCase):
    def setUp(self):
        with tempfile.TemporaryDirectory() as directory:
            sock = socket.socket(socket.AF_UNIX)
            try:
                sock.bind(str(Path(directory) / 'probe'))
            except PermissionError:
                self.skipTest('sandbox disallows Unix socket creation')
            finally:
                sock.close()

    def run_smoke(self, probe):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            tools = root / 'tools'; tools.mkdir()
            bins = root / 'bins'; bins.mkdir()
            for path, text in ((tools / 'weston', WESTON), (bins / 'avalonos-net-menu', MENU)):
                path.write_text(text); path.chmod(0o755)
            env = dict(os.environ, PATH=str(tools) + os.pathsep + os.environ.get('PATH', ''),
                       AVALONOS_RS_BIN_DIR=str(bins), FAKE_PROBE_RESULT=probe)
            return subprocess.run([str(SMOKE)], env=env, capture_output=True, text=True, timeout=30)

    def test_success_reports_probe_and_summary(self):
        result = self.run_smoke('PASS')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('PASS: extended UI probe and helper signal mask', result.stdout)
        self.assertIn('14 pass / 0 fail', result.stdout)

    def test_probe_failure_is_reported(self):
        result = self.run_smoke('FAIL: fake probe failure')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('FAIL: control probe', result.stderr)
        self.assertIn('1 pass / 1 fail', result.stdout)

if __name__ == '__main__':
    unittest.main()
