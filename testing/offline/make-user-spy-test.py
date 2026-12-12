#!/usr/bin/env python3
"""Check the parity gate's exact-stdin spy without launching account commands."""
import ast
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


DRIVER = Path(__file__).with_name('rust-parity-make-user.py')


def fake_command_source():
    tree = ast.parse(DRIVER.read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == 'spy' for target in node.targets
        ):
            return ast.literal_eval(node.value)
    raise AssertionError('fake-command source missing')


class SpyTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.state = self.base / 'state'
        self.state.mkdir()
        (self.state / 'root').write_text('L')
        self.secret = b'Synthetic!' + os.urandom(8).hex().encode()

    def invoke(self, name, prefix, argv=(), session=False):
        executable = self.base / name
        executable.write_text(fake_command_source())
        executable.chmod(0o755)
        read_fd, write_fd = os.pipe()
        os.write(write_fd, self.secret)
        os.close(write_fd)
        self.addCleanup(lambda: os.close(read_fd))
        env = os.environ.copy()
        env.update({'TEST_STATE': str(self.state), 'TEST_FAIL': '', 'TEST_POISON_COMMAND': '',
                    'TEST_DAILY_FD': str(read_fd), 'TEST_ROOT_FD': str(read_fd),
                    'TEST_GRUB_FD': str(read_fd)})
        result = subprocess.run([str(executable), *argv], input=prefix, env=env,
                                pass_fds=(read_fd,), stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, start_new_session=session, timeout=5)
        self.assertEqual(result.returncode, 0)
        calls = (self.state / 'calls').read_bytes()
        self.assertNotIn(self.secret, calls + result.stdout + result.stderr)
        return calls

    def test_daily_stdin_matches_exact_value(self):
        calls = self.invoke('chpasswd', b'avalonqa:' + self.secret + b'\n')
        self.assertIn(b'stdin-user-ok', calls)
        self.assertNotIn(b'stdin-invalid', calls)

    def test_root_stdin_matches_exact_value(self):
        calls = self.invoke('chpasswd', b'root:' + self.secret + b'\n', ('-c', 'YESCRYPT'))
        self.assertIn(b'stdin-root-ok', calls)
        self.assertEqual((self.state / 'root').read_text(), 'P')

    def test_grub_stdin_matches_and_has_new_session(self):
        calls = self.invoke('grub2-mkpasswd-pbkdf2', self.secret + b'\n' + self.secret + b'\n',
                            session=True)
        self.assertIn(b'grub-stdin-session-ok', calls)

    def test_wrong_password_is_detected(self):
        calls = self.invoke('chpasswd', b'avalonqa:wrong-fixture\n')
        self.assertIn(b'stdin-invalid', calls)

    def test_nontty_passwd_fixture_locks_and_reports_np(self):
        tree = ast.parse(DRIVER.read_text())
        script = next(
            ast.literal_eval(node.args[0]) for node in ast.walk(tree)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr == 'write_text' and isinstance(node.func.value, ast.Name)
            and node.func.value.id == 'passwd'
        )
        executable = self.base / 'passwd'
        executable.write_text(script)
        executable.chmod(0o755)
        (self.state / 'root').write_text('NP')
        env = {**os.environ, 'TEST_STATE': str(self.state)}
        before = subprocess.run([str(executable), '-S', '--', 'root'], env=env,
                                capture_output=True, check=True, timeout=5)
        subprocess.run([str(executable), '-l', 'root'], env=env,
                       capture_output=True, check=True, timeout=5)
        after = subprocess.run([str(executable), '-S', '--', 'root'], env=env,
                               capture_output=True, check=True, timeout=5)
        self.assertEqual(before.stdout, b'root NP\n')
        self.assertEqual(after.stdout, b'root L\n')


if __name__ == '__main__':
    unittest.main()
