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
OK_GRUB = 'xK7-mP2qR9wL3n'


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

    def flow(self, answers):
        with patch.object(mu.curses, 'noecho'), patch.object(mu.curses, 'raw'), patch.object(mu, 'daily_user_ready', return_value=True), patch.object(mu, 'secret_ui', side_effect=answers):
            class Screen:
                def keypad(self, value): pass
            return mu.run_ui(Screen())

    def test_success_and_resume(self):
        self.assertEqual(self.flow([self.password, None]), 1)
        self.assertTrue(mu.has_usable_password('root'))
        self.assertFalse(self.flag.exists())
        self.assertFalse(self.bios.exists())
        self.assertEqual(self.flow([self.password]), 0)
        self.assertTrue(self.flag.exists())
        self.assertTrue(self.bios.exists())
        self.assertFalse(self.efi.exists(), 'P-H2: must not write ESP user.cfg')
        self.assertEqual(self.bios.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.bios.read_text(), 'GRUB2_PASSWORD=' + self.hash + '\n')
        self.assertNotIn(self.password, self.bios.read_text())
        self.assertIn((['chpasswd', '-c', 'YESCRYPT'], 'root:' + self.password + '\n'), self.calls)
        self.assertIn((['grub2-mkpasswd-pbkdf2'], self.password + '\n' + self.password + '\n'), self.calls)

    def test_uefi_efi_dir_present_does_not_loop(self):
        """P-H2-011: an EFI directory must not become a required 0600 user.cfg."""
        self.assertTrue(self.efi.parent.is_dir())
        self.root_ready = True
        self.bios.parent.mkdir()
        self.assertEqual(self.flow([self.password]), 0)
        self.assertTrue(self.flag.exists())
        self.assertTrue(self.bios.exists())
        self.assertFalse(self.efi.exists())
        self.assertTrue(mu.grub_ready())

    def test_root_skip_and_failure_lock(self):
        for fail, answer in [(None, None), ('chpasswd', self.password)]:
            self.fail = fail
            self.assertEqual(self.flow([answer]), 1)
            self.assertFalse(mu.has_usable_password('root'))
            self.assertFalse(self.flag.exists())
            self.assertFalse(self.bios.exists())

    def test_grub_failure_cleans_grub2_only_and_keeps_root(self):
        """P-I37-011: T4 failure after T1 keeps the new root password (no re-lock)."""
        self.root_ready = True
        self.bios.parent.mkdir()
        self.bios.write_text('incomplete')
        self.efi.write_text('incomplete')
        self.fail = 'grub2-mkpasswd-pbkdf2'
        self.assertFalse(mu.RELOCK_ROOT_ON_GRUB_FAILURE)
        self.assertEqual(self.flow([self.password]), 1)
        self.assertFalse(self.flag.exists())
        self.assertFalse(self.bios.exists())
        # EFI copy is no longer managed; an unrelated file there is left alone.
        self.assertTrue(self.efi.exists())
        self.assertTrue(mu.has_usable_password('root'), 'T4 failure must keep the root password')
        self.assertNotIn(['passwd', '-l', 'root'], [c[0] for c in self.calls])

    def test_relock_flag_is_the_one_line_change(self):
        self.root_ready = True
        self.fail = 'grub2-mkpasswd-pbkdf2'
        with patch.object(mu, 'RELOCK_ROOT_ON_GRUB_FAILURE', True):
            self.assertEqual(self.flow([self.password]), 1)
        self.assertFalse(mu.has_usable_password('root'))
        self.assertIn(['passwd', '-l', 'root'], [c[0] for c in self.calls])

    def test_uid_alone_does_not_mark_done(self):
        with patch.object(mu, 'daily_user_ready', return_value=True):
            self.assertFalse(mu.already_done())
            self.assertFalse(self.flag.exists())


class PasswordPolicy(unittest.TestCase):
    """P-L19-011: GRUB uses shipped pwquality minlen; root stays at 8 characters."""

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

    def test_root_unaffected_eight_character_rule(self):
        self.assertIsNone(mu.valid_password('root', 'secret12'))
        self.assertEqual(mu.valid_password('root', 'short'), 'password must be at least 8 characters')
        self.assertEqual(mu.valid_password('rootroot', 'rootroot'), 'password must not be the username')
        # 13 characters is still valid for root (no pwquality).
        self.assertIsNone(mu.valid_password('root', 'thirteen-chrs'))
        src = (ROOT / 'overlay/usr/bin/avalonos-make-user').read_text()
        # valid_password must not call pwquality; GRUB has its own helper.
        start = src.index('def valid_password')
        end = src.index('def pwquality_conf_path')
        body = src[start:end]
        self.assertIn('password must be at least 8 characters', body)
        self.assertNotIn('pwquality_error', body)
        self.assertNotIn('pwscore', body)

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
