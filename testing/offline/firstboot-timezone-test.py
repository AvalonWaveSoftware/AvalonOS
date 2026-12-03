#!/usr/bin/env python3
"""Offline checks for first-boot timezone selection."""
import importlib.machinery
import importlib.util
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

PROGRAM = Path(__file__).resolve().parents[2] / 'overlay/usr/libexec/avalonos/firstboot-timezone'
loader = importlib.machinery.SourceFileLoader('firstboot_timezone', str(PROGRAM))
spec = importlib.util.spec_from_loader(loader.name, loader)
tz = importlib.util.module_from_spec(spec)
loader.exec_module(tz)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == '/slow':
            time.sleep(10)
        body = {'/good': b'{"timezone":"Europe/Berlin", "ip":"203.0.113.7"}',
                '/traversal': b'{"timezone":"../../etc/shadow"}',
                '/mars': b'{"timezone":"Mars/Olympus"}',
                '/bad': b'not json'}.get(self.path, b'{}')
        try:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def log_message(self, *args):
        pass


class TimezoneTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        cls.server.daemon_threads = True
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        for zone in ('Europe/Berlin', 'America/Chicago'):
            path = self.root / 'zones' / zone
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b'fixture')
        (self.root / 'zones/zone1970.tab').write_text('DE\t+0000\tEurope/Berlin\nUS\t+0000\tAmerica/Chicago\n')
        self.env = dict(os.environ, AVALONOS_ZONEINFO=str(self.root / 'zones'),
                        AVALONOS_TZ_STAMP=str(self.root / 'stamp'))

    def run_case(self, path):
        self.env['AVALONOS_TZ_URL'] = 'http://127.0.0.1:{}/{}'.format(self.server.server_port, path)
        return subprocess.run([sys.executable, str(PROGRAM), '--non-interactive', '--dry-run'],
                              env=self.env, capture_output=True, text=True, timeout=6)

    def test_good_and_no_ip(self):
        result = self.run_case('good')
        self.assertEqual(result.returncode, 0)
        self.assertIn('Europe/Berlin', result.stdout)
        self.assertNotIn('203.0.113.7', result.stdout + result.stderr)

    def assert_default(self, result):
        self.assertIn('Chosen zone: America/Chicago', result.stdout)
        self.assertIn('Could not detect (offline?), using America/Chicago', result.stderr)

    def test_invalid_responses(self):
        for path in ('traversal', 'mars', 'bad'):
            with self.subTest(path=path):
                self.assert_default(self.run_case(path))

    def test_slow(self):
        start = time.monotonic()
        self.assert_default(self.run_case('slow'))
        self.assertLess(time.monotonic() - start, 6)

    def test_refused(self):
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
        self.env['AVALONOS_TZ_URL'] = 'http://127.0.0.1:{}/'.format(port)
        result = subprocess.run([sys.executable, str(PROGRAM), '--non-interactive', '--dry-run'],
                                env=self.env, capture_output=True, text=True, timeout=6)
        self.assert_default(result)

    def test_dry_run_no_changes(self):
        before = os.readlink('/etc/localtime') if os.path.islink('/etc/localtime') else Path('/etc/localtime').read_bytes()
        result = self.run_case('good')
        self.assertIn("['timedatectl', 'set-timezone', 'Europe/Berlin']", result.stdout)
        self.assertFalse((self.root / 'stamp').exists())
        after = os.readlink('/etc/localtime') if os.path.islink('/etc/localtime') else Path('/etc/localtime').read_bytes()
        self.assertEqual(before, after)

    def test_symlink_fallback(self):
        localtime = self.root / 'etc/localtime'
        localtime.parent.mkdir()
        localtime.write_text('old')
        tz.replace_localtime('Europe/Berlin', localtime)
        self.assertEqual(os.readlink(localtime), '../usr/share/zoneinfo/Europe/Berlin')

    def test_broken_validator_negative_control(self):
        with patch.object(tz, 'URL', 'http://127.0.0.1:{}/traversal'.format(self.server.server_port)), \
             patch.object(tz, 'valid_zone', return_value=True):
            zone, _ = tz.detect([])
        with self.assertRaises(AssertionError):
            self.assertEqual(zone, 'America/Chicago')


if __name__ == '__main__':
    unittest.main()
