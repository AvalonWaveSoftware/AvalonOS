"""Offline transaction and interruption tests; no root or system writes."""
import sys
sys.dont_write_bytecode = True
import importlib.machinery
import importlib.util
from pathlib import Path
import subprocess
import signal
import stat
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]

def load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, str(ROOT / path))
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod

mu = load('mu', 'overlay/usr/bin/avalonos-make-user')
ts = load('ts', 'testing/testseed/testseed-user')

class Tests(unittest.TestCase):
    def test_transactions(self):
        for stage in ('useradd', 'finish', 'marker', 'marker_interrupt', 'success'):
            with self.subTest(stage=stage), tempfile.TemporaryDirectory() as tmp:
                flag = str(Path(tmp) / 'user-ready')
                users, calls = set(), []
                def run(cmd, **kwargs):
                    calls.append(cmd)
                    if cmd[0] == 'useradd':
                        users.add(cmd[-1])
                        if stage == 'useradd':
                            raise KeyboardInterrupt
                    if cmd[0] == 'userdel':
                        users.discard(cmd[-1])
                    return subprocess.CompletedProcess(cmd, 0)
                def finish(*args):
                    self.assertFalse(Path(flag).exists())
                    if stage == 'finish':
                        raise KeyboardInterrupt
                real_open = open
                def marker_open(*args, **kwargs):
                    fh = real_open(*args, **kwargs)
                    if stage == 'marker_interrupt':
                        fh.close()
                        raise KeyboardInterrupt
                    return fh
                with patch.object(mu, 'open', side_effect=marker_open, create=True), patch.object(mu, 'FLAG', flag), patch.object(mu, 'valid_name', return_value=None), patch.object(mu.subprocess, 'run', side_effect=run), patch.object(mu, '_finish_user', side_effect=finish), patch.object(mu.os, 'makedirs', side_effect=OSError if stage == 'marker' else None):
                    if stage == 'success':
                        mu.create_user('alice', 'secret12')
                        self.assertEqual(users, {'alice'})
                        self.assertTrue(Path(flag).exists())
                    else:
                        with self.assertRaises(OSError if stage == 'marker' else KeyboardInterrupt):
                            mu.create_user('alice', 'secret12')
                        self.assertFalse(users)
                        self.assertFalse(Path(flag).exists())
                        self.assertEqual(calls[-1], ['userdel', '-r', '--', 'alice'])

    def test_name_taken_is_not_removed(self):
        # useradd exit 9 (name appeared after validation): never userdel it.
        calls = []
        def run(cmd, **kwargs):
            calls.append(cmd)
            return subprocess.CompletedProcess(cmd, 9 if cmd[0] == 'useradd' else 0)
        with tempfile.TemporaryDirectory() as tmp, patch.object(mu, 'FLAG', str(Path(tmp) / 'ready')), patch.object(mu, 'valid_name', return_value=None), patch.object(mu.subprocess, 'run', side_effect=run):
            with self.assertRaises(ValueError):
                mu.create_user('alice', 'secret12')
            self.assertFalse(any(c[0] == 'userdel' for c in calls))
            self.assertFalse((Path(tmp) / 'ready').exists())

    def test_bad_names_and_seed(self):
        for name in ('-rf', 'root', 'a b', 'x;id', 'Upper', '$(id)'):
            with self.assertRaises(ValueError):
                mu.create_user(name, 'pw')
        self.assertFalse(any(hasattr(mu, a) for a in ('read_seed', 'seed_requested', 'SEED_LABEL')))
        h = '$6$salt$hash'
        self.assertEqual(ts.parse_seed(f'user=qa\nhash={h}\nupgrade=0', lambda n: None), dict(user='qa', hash=h, upgrade=False))
        self.assertIsNone(ts.parse_seed('user=qa\nhash=plaintext', lambda n: None))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'cmdline'
            path.write_text('quiet avalonos.testseed=1\n')
            self.assertTrue(ts.seed_requested(str(path)))
            path.write_text('quiet\n')
            self.assertFalse(ts.seed_requested(str(path)))

    def test_password_policy(self):
        with self.assertRaises(ValueError):
            mu.create_user('alice', 'short')
        with self.assertRaises(ValueError):
            mu.create_user('aliceabc', 'aliceabc')
        with self.assertRaises(ValueError):
            mu.create_user('alice', '')
        self.assertIsNone(mu.valid_password('alice', 'secret12'))
        self.assertEqual(mu.valid_password('alice', 'short'), 'password must be at least 8 characters')
        self.assertEqual(mu.valid_password('aliceabc', 'aliceabc'), 'password must not be the username')

    def test_signals_ignored_in_children(self):

        saved = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGQUIT, signal.SIGTSTP)}
        def child():
            # exec inherits SIG_IGN, including during useradd/chpasswd/dnf.
            subprocess.run([sys.executable, '-c',
                            'import os, signal; os.kill(os.getpid(), signal.SIGINT)'], check=True)
        try:
            with patch.object(mu.os, 'geteuid', return_value=0), patch.object(mu, 'already_done', return_value=False), patch.object(mu.curses, 'wrapper', side_effect=lambda fn: (child() or 0)), patch.object(mu, 'upgrade_and_reboot', side_effect=child):
                self.assertEqual(mu.main(), 0)
        finally:
            for sig, handler in saved.items():
                signal.signal(sig, handler)

    def test_committed_wrapper_and_upgrade_interruptions(self):
        with tempfile.TemporaryDirectory() as tmp:
            flag = Path(tmp) / 'ready'
            def wrapper(fn):
                flag.touch()
                raise KeyboardInterrupt
            with patch.object(mu, 'FLAG', str(flag)), patch.object(mu.os, 'geteuid', return_value=0), patch.object(mu, 'already_done', return_value=False), patch.object(mu.signal, 'signal'), patch.object(mu.curses, 'wrapper', side_effect=wrapper) as ui, patch.object(mu, 'upgrade_and_reboot', side_effect=[KeyboardInterrupt, EOFError, None]) as upgrade:
                self.assertEqual(mu.main(), 0)
                self.assertEqual(ui.call_count, 1)
                self.assertEqual(upgrade.call_count, 3)

class DocsVaultTests(unittest.TestCase):
    """First-boot copy of /usr/share/avalonos/docs → ~/AvalonOS-Docs."""

    def _src(self, tmp):
        src = Path(tmp) / "usr/share/avalonos/docs"
        (src / ".obsidian").mkdir(parents=True)
        (src / ".obsidian" / "app.json").write_text("{}\n")
        (src / "Welcome.md").write_text("# welcome\n")
        return src

    def test_copy_creates_user_owned_vault(self):
        import os
        with tempfile.TemporaryDirectory() as tmp:
            src = self._src(tmp)
            home = Path(tmp) / "home/user"
            home.mkdir(parents=True)
            uid, gid = os.getuid(), os.getgid()
            dest = mu.install_docs_vault(str(home), uid, gid, src=str(src))
            self.assertEqual(dest, str(home / "AvalonOS-Docs"))
            self.assertTrue((home / "AvalonOS-Docs" / "Welcome.md").is_file())
            self.assertTrue((home / "AvalonOS-Docs" / ".obsidian" / "app.json").is_file())
            st = os.lstat(home / "AvalonOS-Docs" / "Welcome.md")
            self.assertEqual(st.st_uid, uid)
            self.assertEqual(st.st_gid, gid)

    def test_no_overwrite_existing_folder(self):
        import os
        with tempfile.TemporaryDirectory() as tmp:
            src = self._src(tmp)
            home = Path(tmp) / "home/user"
            dest = home / "AvalonOS-Docs"
            dest.mkdir(parents=True)
            marker = dest / "keep-me.md"
            marker.write_text("mine\n")
            uid, gid = os.getuid(), os.getgid()
            self.assertIsNone(mu.install_docs_vault(str(home), uid, gid, src=str(src)))
            self.assertEqual(marker.read_text(), "mine\n")
            self.assertFalse((dest / "Welcome.md").exists())

    def test_no_overwrite_symlink_dest(self):
        import os
        with tempfile.TemporaryDirectory() as tmp:
            src = self._src(tmp)
            home = Path(tmp) / "home/user"
            home.mkdir(parents=True)
            other = Path(tmp) / "other"
            other.mkdir()
            (other / "secret.md").write_text("nope\n")
            dest = home / "AvalonOS-Docs"
            dest.symlink_to(other)
            uid, gid = os.getuid(), os.getgid()
            self.assertIsNone(mu.install_docs_vault(str(home), uid, gid, src=str(src)))
            self.assertTrue(dest.is_symlink())
            self.assertFalse((other / "Welcome.md").exists())
            self.assertEqual((other / "secret.md").read_text(), "nope\n")

    def test_does_not_follow_source_symlink(self):
        import os
        with tempfile.TemporaryDirectory() as tmp:
            real = self._src(tmp)
            link = Path(tmp) / "link-src"
            link.symlink_to(real)
            home = Path(tmp) / "home/user"
            home.mkdir(parents=True)
            uid, gid = os.getuid(), os.getgid()
            self.assertIsNone(mu.install_docs_vault(str(home), uid, gid, src=str(link)))
            self.assertFalse((home / "AvalonOS-Docs").exists())

    def test_copies_inner_symlinks_as_symlinks(self):
        import os
        with tempfile.TemporaryDirectory() as tmp:
            src = self._src(tmp)
            outside = Path(tmp) / "outside.txt"
            outside.write_text("outside\n")
            (src / "link.md").symlink_to(outside)
            home = Path(tmp) / "home/user"
            home.mkdir(parents=True)
            uid, gid = os.getuid(), os.getgid()
            dest = Path(mu.install_docs_vault(str(home), uid, gid, src=str(src)))
            self.assertTrue((dest / "link.md").is_symlink())


class KanshiDirTests(unittest.TestCase):
    """P-L6-011: first-boot creates ~/.config/kanshi without following symlinks."""

    def test_creates_0700_user_owned(self):
        import os
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home/user"
            home.mkdir(parents=True)
            uid, gid = os.getuid(), os.getgid()
            dest = mu.ensure_kanshi_config_dir(str(home), uid, gid)
            self.assertEqual(dest, str(home / ".config" / "kanshi"))
            st = os.lstat(dest)
            self.assertTrue(stat.S_ISDIR(st.st_mode))
            self.assertFalse(stat.S_ISLNK(st.st_mode))
            self.assertEqual(st.st_mode & 0o777, 0o700)
            self.assertEqual(st.st_uid, uid)
            self.assertEqual(st.st_gid, gid)

    def test_refuses_symlink_dest(self):
        import os
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home/user"
            cfg = home / ".config"
            cfg.mkdir(parents=True)
            other = Path(tmp) / "other"
            other.mkdir()
            (cfg / "kanshi").symlink_to(other)
            uid, gid = os.getuid(), os.getgid()
            self.assertIsNone(mu.ensure_kanshi_config_dir(str(home), uid, gid))
            self.assertTrue((cfg / "kanshi").is_symlink())
            self.assertEqual(os.listdir(other), [])

    def test_refuses_symlink_config_parent(self):
        import os
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home/user"
            home.mkdir(parents=True)
            real = Path(tmp) / "realconfig"
            real.mkdir()
            (home / ".config").symlink_to(real)
            uid, gid = os.getuid(), os.getgid()
            self.assertIsNone(mu.ensure_kanshi_config_dir(str(home), uid, gid))
            self.assertTrue((home / ".config").is_symlink())
            self.assertFalse((real / "kanshi").exists())

    def test_existing_real_dir_is_chmod_0700(self):
        import os
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home/user"
            dest = home / ".config" / "kanshi"
            dest.mkdir(parents=True)
            os.chmod(dest, 0o755)
            uid, gid = os.getuid(), os.getgid()
            self.assertEqual(mu.ensure_kanshi_config_dir(str(home), uid, gid), str(dest))
            st = os.lstat(dest)
            self.assertEqual(st.st_mode & 0o777, 0o700)


if __name__ == '__main__':
    unittest.main()
