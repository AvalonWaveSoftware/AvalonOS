#!/usr/bin/env python3
"""Exercise the real Fedora pwquality binding and shipped policy offline."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
HELPER = ROOT / 'overlay/usr/libexec/avalonos/pwquality-check'
POLICY = ROOT / 'overlay/etc/security/pwquality.conf.d/50-avalonos.conf'
NEGATIVE = '--negative-control' in sys.argv
if NEGATIVE:
    sys.argv.remove('--negative-control')


class HelperTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.policy = Path(self.tmp.name) / 'policy.conf'
        content = POLICY.read_text()
        if NEGATIVE:
            content = content.replace('minlen = 14', 'minlen = 8')
        self.policy.write_text(content)
        self.env = {'PATH': os.defpath, 'LANG': 'C', 'AVALONOS_TEST_HOOKS': '1',
                    'AVALONOS_PWQUALITY_CONF': str(self.policy)}

    def call(self, data=b'', *args):
        return subprocess.run([sys.executable, str(HELPER), *args], input=data,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              env=self.env, timeout=5)

    def test_minimum_above_eight(self):
        result = self.call(b'', '--minlen')
        self.assertEqual(result.returncode, 0)
        self.assertGreater(int(result.stdout), 8)

    def test_missing_policy_fails_closed(self):
        self.policy.unlink()
        result = self.call()
        self.assertEqual(result.returncode, 2)
        self.assertEqual(json.loads(result.stdout)['fatal'], 'missing-policy')

    def test_oversized_and_malformed_requests(self):
        for data in (b'not-json\n', b'{}\n', b'{"user":"root","check":"root"}\n' + b'x' * 1025):
            result = self.call(data)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(json.loads(result.stdout)['fatal'], 'bad-request')

    def test_missing_binding_fails_closed(self):
        result = subprocess.run([sys.executable, '-S', str(HELPER)],
                                input=b'{"user":"root","check":"root"}\nfixture',
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                env=self.env, timeout=5)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(json.loads(result.stdout)['fatal'], 'missing-module')

    def test_real_binding_rejects_short_root(self):
        # This fixture is synthetic and remains in memory only.
        secret = b'Ab3!zQ7?'
        result = self.call(b'{"user":"root","check":"root"}\n' + secret)
        response = json.loads(result.stdout)
        self.assertEqual(result.returncode, 1, 'requires real python3-pwquality and cracklib dictionary')
        self.assertFalse(response['ok'])
        self.assertIn('error', response)
        self.assertNotIn(secret, result.stdout + result.stderr)

    def test_real_binding_policy_boundary_for_root_and_grub(self):
        # Construct the public synthetic fixture in memory; it is never logged.
        strong = bytes((120, 75, 55, 45, 109, 80, 50, 113, 82, 57, 119, 76, 51, 110))
        minimum = int(self.call(b'', '--minlen').stdout)
        self.assertEqual(len(strong), minimum, 'fixture must match the shipped policy')
        for kind, user in (('root', 'root'), ('grub', '')):
            header = json.dumps({'user': user, 'check': kind}).encode() + b'\n'
            with self.subTest(kind=kind, length='one below'):
                result = self.call(header + strong[:-1])
                self.assertEqual(result.returncode, 1)
                self.assertIn('error', json.loads(result.stdout))
                self.assertNotIn(strong[:-1], result.stdout + result.stderr)
            with self.subTest(kind=kind, length='at minimum'):
                result = self.call(header + strong)
                self.assertEqual(result.returncode, 0)
                self.assertEqual(json.loads(result.stdout), {'ok': True})
                self.assertNotIn(strong, result.stdout + result.stderr)

    def test_real_binding_accepts_synthetic_strong_input(self):
        secret = b'Qz7!' + os.urandom(12).hex().encode()
        result = self.call(b'{"user":"root","check":"root"}\n' + secret)
        self.assertEqual(result.returncode, 0, 'requires real python3-pwquality and cracklib dictionary')
        self.assertEqual(json.loads(result.stdout), {'ok': True})
        self.assertNotIn(secret, result.stdout + result.stderr)


if __name__ == '__main__':
    unittest.main()
