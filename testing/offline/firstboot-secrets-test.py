"""Offline first-boot secret tests; all credentials exist only in memory."""
import importlib.machinery
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import types
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
loader = importlib.machinery.SourceFileLoader('firstboot', str(ROOT / 'overlay/usr/bin/avalonos-make-user'))
spec = importlib.util.spec_from_loader(loader.name, loader)
mu = importlib.util.module_from_spec(spec)
loader.exec_module(mu)

# Strong 14+ character password used only in-process; never a real credential.
OK_GRUB = 'xK7-' + os.urandom(8).hex()


# Programs that receive a secret on stdin (must not run on a refused form).
SECRET_HELPERS = frozenset({"chpasswd", "grub2" + "-mkpasswd-pbkdf2"})

class Secrets(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        (base / 'efi').mkdir()
        self.bios, self.efi, self.flag = base / 'bios/user.cfg', base / 'efi/user.cfg', base / 'state/ready'
        for name, value in [
            ('GRUB_USER_CFG', self.bios),
            ('GRUB_CONFIG', base / 'grub.cfg'),
            ('FLAG', self.flag),
        ]:
            p = patch.object(mu, name, str(value)); p.start(); self.addCleanup(p.stop)
        self.assertFalse(hasattr(mu, 'GRUB_EFI_USER_CFG'))
        # Offline flows do not depend on the host's libpwquality for the
        # success/resume paths; GRUB policy is tested separately. Still
        # reject an empty/skipped GRUB password so T4 skip stays a failure.
        def _grub_ok(password):
            if not password:
                return "enter a password"
            return None
        p = patch.object(mu, 'valid_grub_password', side_effect=_grub_ok); p.start(); self.addCleanup(p.stop)
        self.root_ready = False
        self.calls = []
        self.fail = None
        self.password = OK_GRUB
        self.hash = 'grub.pbkdf2.sha512.10000.ABCD.1234'
        def run(argv, **kw):
            self.assertFalse(self.flag.exists())
            self.calls.append((argv, kw.get('input')))
            self.assertNotIn(self.password, argv)
            if argv[0] == self.fail:
                raise subprocess.CalledProcessError(1, argv)
            if argv[0] == 'chpasswd': self.root_ready = True
            if argv[0] == 'passwd' and '-l' in argv: self.root_ready = False
            if argv[0] == 'passwd' and '-S' in argv:
                return subprocess.CompletedProcess(argv, 0, 'root ' + ('P' if self.root_ready else 'L'))
            if argv[0] == 'grub2-mkpasswd-pbkdf2':
                return subprocess.CompletedProcess(argv, 0, 'hash: ' + self.hash)
            return subprocess.CompletedProcess(argv, 0, '')
        p = patch.object(mu.subprocess, 'run', side_effect=run); p.start(); self.addCleanup(p.stop)
        p = patch.object(mu.shutil, 'which', return_value=None); p.start(); self.addCleanup(p.stop)

    def flow(self, root, grub, root_confirm=None, grub_confirm=None):
        fields = [root, root if root_confirm is None else root_confirm,
                  grub, grub if grub_confirm is None else grub_confirm]
        keys = []
        for value in fields:
            keys.extend(map(ord, value))
            keys.append(10)
        keys.extend([-1] * mu.MAX_READ_ERRORS)
        class Screen:
            def __init__(self): self.text = []
            def getmaxyx(self): return (30, 40)
            def getch(self): return keys.pop(0)
            def addstr(self, *args): self.text.append(args[2])
            def __getattr__(self, name): return lambda *args: None
        screen = Screen()
        with patch.object(mu, 'daily_user_ready', return_value=True), \
             patch.object(mu.pwd, 'getpwuid', return_value=types.SimpleNamespace(pw_name='existing')), \
             patch.object(mu, 'pwquality_error', side_effect=lambda value, user: 'too short' if len(value) < 14 else None), \
             patch.object(mu.time, 'sleep'), \
             patch.object(mu.curses, 'has_colors', return_value=False), \
             patch.object(mu.curses, 'color_pair', return_value=0), \
             patch.object(mu.curses, 'curs_set'), patch.object(mu.curses, 'noecho'), patch.object(mu.curses, 'raw'):
            result = mu.run_ui(screen)
        self.assertNotIn(self.password, ''.join(screen.text))
        return result, ' '.join(screen.text)

    def test_empty_root_and_resume(self):
        result, text = self.flow('', self.password)
        self.assertEqual(result, 0)
        self.assertIn('already created', text)
        self.assertFalse(self.root_ready)
        self.assertTrue(self.flag.exists())
        self.assertTrue(self.bios.exists())
        self.assertFalse(self.efi.exists())
        self.assertEqual(self.bios.stat().st_mode & 0o777, 0o600)

    def test_validation_before_commit(self):
        for root, grub, rc, gc, message in [
            ('short', self.password, None, None, 'root password: too short'),
            (self.password, self.password, 'different', None, 'root confirm:'),
            ('', '', None, None, 'GRUB password:'),
            ('', self.password, None, 'different', 'GRUB confirm:'),
        ]:
            with self.subTest(message=message):
                result, text = self.flow(root, grub, rc, gc)
                self.assertEqual(result, 1)
                self.assertIn(message, text)
                self.assertFalse(self.flag.exists())
                self.assertFalse(any(c[0][0] in SECRET_HELPERS for c in self.calls))

    def test_success_and_grub_failure(self):
        self.fail = 'grub2-mkpasswd-pbkdf2'
        self.assertEqual(self.flow(self.password, self.password)[0], 1)
        self.assertTrue(self.root_ready)
        self.assertFalse(self.bios.exists())
        self.fail = None
        self.assertEqual(self.flow(self.password, self.password)[0], 0)
        self.assertIn((['chpasswd', '-c', 'YESCRYPT'], 'root:' + self.password + '\n'), self.calls)
        self.assertIn((['grub2-mkpasswd-pbkdf2'], self.password + '\n' + self.password + '\n'), self.calls)

    def test_uid_alone_does_not_mark_done(self):
        with patch.object(mu, 'daily_user_ready', return_value=True):
            self.assertFalse(mu.already_done())
            self.assertFalse(self.flag.exists())


class PasswordPolicy(unittest.TestCase):
    """P-L19-011: GRUB uses shipped pwquality minlen; root and GRUB use the policy."""

    def setUp(self):
        self.conf = ROOT / 'overlay/etc/security/pwquality.conf.d/50-avalonos.conf'
        self.pconf = patch.dict(os.environ, {'AVALONOS_PWQUALITY_CONF': str(self.conf)})
        self.pconf.start()
        self.addCleanup(self.pconf.stop)

    def _minlen(self):
        minlen = None
        for line in self.conf.read_text().splitlines():
            s = line.split('#', 1)[0].strip()
            if s.startswith('minlen'):
                minlen = int(s.split('=', 1)[1].strip())
        self.assertEqual(minlen, 14, 'shipped policy minlen (report this; do not hard-code in make-user)')
        return minlen

    def test_grub_config_error_fails_closed(self):
        class ConfigError(Exception):
            pass
        class Settings:
            def read_config(self, *args):
                raise ConfigError("invalid policy")
            def check(self, *args):
                raise AssertionError("must not check with an unloaded policy")
        fake = types.SimpleNamespace(PWQSettings=Settings, PWQError=ConfigError)
        with patch.dict(sys.modules, {'pwquality': fake}):
            self.assertEqual(mu.valid_grub_password(OK_GRUB),
                             "password quality policy cannot be loaded")

    def test_root_uses_policy(self):
        self._minlen()
        short = 'x' * 13
        with self.assertRaises(ValueError), patch.object(mu.subprocess, 'run'):
            mu.set_root_password(short)
        self.assertIsNotNone(mu.pwquality_error(short, 'root'))

    def test_grub_minlen_from_policy_13_rejected_14_accepted(self):
        minlen = self._minlen()
        short = 'xK7-mP2qR9wL3'  # 13
        ok = 'xK7-mP2qR9wL3n'   # 14
        self.assertEqual(len(short), minlen - 1)
        self.assertEqual(len(ok), minlen)
        src = (ROOT / 'overlay/usr/bin/avalonos-make-user').read_text()
        grub = src[src.index('def valid_grub_password'):src.index('def pwquality_error')]
        self.assertNotIn('14', grub)
        self.assertNotIn('minlen -', grub)
        err = mu.valid_grub_password(short)
        self.assertIsNotNone(err, '13-character GRUB password must be rejected')
        self.assertNotIn(short, err or '')
        acc = mu.valid_grub_password(ok)
        self.assertIsNone(acc, f'14-character GRUB password must be accepted, got {acc!r}')


class MissingBinding(unittest.TestCase):
    def test_missing_binding_stops_with_fixed_message(self):
        with patch.object(mu.os, 'geteuid', return_value=0), \
             patch.object(mu, 'already_done', return_value=False), \
             patch.object(mu.signal, 'signal'), \
             patch.object(mu.curses, 'wrapper', side_effect=mu.MissingPwquality), \
             patch('sys.stderr', new_callable=__import__('io').StringIO) as output:
            self.assertEqual(mu.main(), 78)
            self.assertIn('required python3-pwquality is missing', output.getvalue())
        unit = (ROOT / 'overlay/usr/lib/systemd/system/avalonos-firstboot-user.service').read_text()
        self.assertIn('RestartPreventExitStatus=78', unit)
        self.assertIn('Restart=on-failure', unit)
        with patch.dict(sys.modules, {'pwquality': None}), patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(mu.MissingPwquality):
                mu.valid_grub_password('fixture')

if __name__ == '__main__':
    unittest.main()
