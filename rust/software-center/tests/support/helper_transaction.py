#!/usr/bin/env python3
"""Terminate the real UI during a simulated RPM transaction on a private bus."""
import fcntl
import json
import os
import pty
import select
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time
from pathlib import Path


def wait_for(predicate, proc, master, message, seconds=10):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if predicate():
            return
        if proc.poll() is not None:
            raise AssertionError(f'{message}: UI exited {proc.returncode}')
        if select.select([master], [], [], 0.05)[0]:
            try:
                os.read(master, 65536)
            except OSError:
                pass
    raise AssertionError(message)


def run(binary):
    support = Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory(prefix='uc-transaction-exit-') as tmp:
        bus = subprocess.Popen(['dbus-daemon', '--session', '--nofork', '--print-address=1'], stdout=subprocess.PIPE, text=True)
        systemd = dnf = proc = None
        master = None
        try:
            address = bus.stdout.readline().strip()
            assert address, 'private bus failed'
            log = os.path.join(tmp, 'events')
            systemd = subprocess.Popen([sys.executable, str(support / 'helper_exit.py'), '--server', address, log], stdout=subprocess.PIPE, text=True)
            assert systemd.stdout.readline().strip() == 'READY'
            dnf = subprocess.Popen([sys.executable, str(support / 'dnf_service.py'), address, log, 'slow_transaction'], stdout=subprocess.PIPE, text=True)
            assert dnf.stdout.readline().strip() == 'READY'
            env = dict(os.environ, DBUS_SYSTEM_BUS_ADDRESS=address, TERM='xterm-256color',
                       AVALONOS_TEST_HOOKS='1', AVALONOS_FLATPAK='/usr/bin/true', AVALONOS_DNF5='/usr/bin/true')
            master, slave = pty.openpty()
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 35, 110, 0, 0))
            # The binary checks absolute /usr/bin/dnf5 before do_transaction.
            # A private mount answers that check with one disabled repository.
            dump = (
                '======== "disabled-example" repository configuration: ========\n'
                'enabled = 0\n'
                'gpgkey = https://example.invalid/not-used\n'
            )
            fixture = os.path.join(tmp, 'dnf5-dump')
            Path(fixture).write_text('#!/usr/bin/python3\nimport sys\nsys.stdout.write(' + repr(dump) + ')\nraise SystemExit(0)\n', encoding='utf-8')
            os.chmod(fixture, 0o755)
            launch = (
                'import os, subprocess, sys\n'
                'subprocess.check_call(["/bin/mount", "--bind", sys.argv[1], "/usr/bin/dnf5"])\n'
                'os.execv(sys.argv[2], [sys.argv[2]])\n'
            )
            proc = subprocess.Popen(
                ['/usr/bin/unshare', '--propagation', 'private', '--user', '--map-root-user', '--mount', '--',
                 sys.executable, '-c', launch, fixture, binary],
                stdin=slave, stdout=slave, stderr=slave, env=env)
            os.close(slave)
            def lines():
                try:
                    return Path(log).read_text().splitlines()
                except FileNotFoundError:
                    return []
            def methods():
                out = []
                for line in lines():
                    if line.startswith('{'):
                        try:
                            out.append(json.loads(line)['method'])
                        except (ValueError, KeyError):
                            pass
                return out
            wait_for(lambda: methods().count('list') >= 3, proc, master, 'updates did not load')
            # Allow the worker reply to reach the terminal event loop before selecting.
            time.sleep(0.3)
            os.write(master, b'a')
            time.sleep(0.2)
            os.write(master, b'u')
            wait_for(lambda: 'resolve' in methods(), proc, master, 'preview did not resolve')
            time.sleep(0.3)
            # The preview defaults to Cancel; select Continue before accepting.
            os.write(master, b'\t\r')
            wait_for(lambda: 'do_transaction' in methods(), proc, master, 'transaction did not start')
            os.kill(proc.pid, signal.SIGTERM)
            end = time.monotonic() + 10
            while proc.poll() is None and time.monotonic() < end:
                if select.select([master], [], [], 0.1)[0]:
                    try:
                        os.read(master, 65536)
                    except OSError:
                        break
            proc.wait(timeout=max(0.1, end - time.monotonic()))
            assert proc.returncode == 0, proc.returncode
            events = lines()
            def index_method(name):
                return next(i for i, line in enumerate(events) if line.startswith('{') and json.loads(line).get('method') == name)
            started = index_method('do_transaction')
            finished = index_method('transaction_finished')
            closed = next(i for i, line in enumerate(events) if i > finished and line.startswith('{') and json.loads(line).get('method') == 'close_session')
            stopped = [i for i, line in enumerate(events) if line.startswith('StopUnit ')]
            assert len(stopped) == 2, events
            assert started < finished < closed < stopped[0] < stopped[1], events
            assert [events[i] for i in stopped] == ['StopUnit dnf5daemon-server.service replace', 'StopUnit flatpak-system-helper.service replace']
        finally:
            if master is not None:
                os.close(master)
            for child in (proc, dnf, systemd, bus):
                if child is not None and child.poll() is None:
                    child.terminate()
                    try:
                        child.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait()


if __name__ == '__main__':
    run(sys.argv[1])
