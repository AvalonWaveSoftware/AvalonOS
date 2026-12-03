#!/usr/bin/env python3
"""Exercise real evdev; set AVALONOS_GATE_ALLOW_UINPUT=1 to opt in on a live seat.

Set AVALONOS_GATE_DEVDIR to a dev-mounted directory for the private device node.
"""
import argparse
import fcntl
import os
import pathlib
import socket
import struct
import subprocess
import sys
import tempfile
import time
from collections import Counter

ap = argparse.ArgumentParser()
ap.add_argument('--bin', required=True)
args = ap.parse_args()
if sys.platform != 'linux' or os.geteuid() != 0 or not os.access('/dev/uinput', os.R_OK | os.W_OK):
    print('SKIP: evdev gate needs Linux root and readable/writable /dev/uinput')
    sys.exit(77)

def no_graphical_session():
    if os.environ.get('WAYLAND_DISPLAY') or os.environ.get('DISPLAY'):
        return False
    try:
        listing = subprocess.run(['loginctl', 'list-sessions', '--no-legend', '--no-pager'],
                                 capture_output=True, text=True, check=True, timeout=10)
        for line in listing.stdout.splitlines():
            fields = line.split()
            if not fields:
                continue
            session = subprocess.run(['loginctl', 'show-session', fields[0],
                                      '--property=Active', '--property=Seat', '--property=Type'],
                                     capture_output=True, text=True, check=True, timeout=10)
            props = dict(line.split('=', 1) for line in session.stdout.splitlines() if '=' in line)
            if not all(key in props for key in ('Active', 'Seat', 'Type')):
                return False
            if props['Active'] == 'yes' and props['Seat'] == 'seat0' and props['Type'] in ('x11', 'wayland'):
                return False
        return True
    except (OSError, subprocess.SubprocessError, ValueError):
        return False

if os.environ.get('AVALONOS_GATE_ALLOW_UINPUT') != '1' and not no_graphical_session():
    print('SKIP: cannot prove there is no active graphical session; set AVALONOS_GATE_ALLOW_UINPUT=1 to opt in')
    sys.exit(77)

# QA-L2: the device node needs a filesystem without nodev. AvalonOS mounts
# /tmp and /var/tmp nodev, so (as root) re-run once in a private mount
# namespace with a private dev-capable tmpfs; it disappears with the namespace.
# An explicit AVALONOS_GATE_DEVDIR is authoritative.
PRIVATE = '_AVALONOS_EVDEV_GATE_PRIVATE_TMPFS'
def dev_ok(path):
    try: return not (os.statvfs(path).f_flag & os.ST_NODEV)
    except OSError: return False
if 'AVALONOS_GATE_DEVDIR' in os.environ:
    candidates = [os.environ['AVALONOS_GATE_DEVDIR']]
elif os.environ.get(PRIVATE):
    candidates = [os.environ[PRIVATE]]
else:
    candidates = ['/tmp', '/var/tmp']
workdir = None
for candidate in candidates:
    if not dev_ok(candidate): continue
    try:
        workdir = tempfile.TemporaryDirectory(prefix='aeg-', dir=candidate); break
    except OSError:
        continue
if workdir is None and 'AVALONOS_GATE_DEVDIR' not in os.environ and not os.environ.get(PRIVATE):
    # unshare -m: new mount namespace; mount the tmpfs there, then exec this gate again.
    mnt = tempfile.mkdtemp(prefix='aeg-mnt-', dir='/tmp')
    script = 'mount -t tmpfs -o mode=0700,dev,nosuid,noexec,size=1m aeg "$1" 2>/dev/null || exit 77; shift; exec "$@"'
    env = dict(os.environ, **{PRIVATE: mnt})
    try:
        rc = subprocess.run(['unshare', '--mount', '--propagation', 'private', '--', 'sh', '-c', script, 'sh', mnt,
                             sys.executable, '-B', os.path.abspath(__file__), *sys.argv[1:]], env=env).returncode
    except OSError:
        rc = 77
    finally:
        try: os.rmdir(mnt)
        except OSError: pass
    if rc == 77:
        print('SKIP: no dev-mounted directory and no private tmpfs (unshare -m); set AVALONOS_GATE_DEVDIR to a dev-mounted dir')
    sys.exit(rc)
if workdir is None:
    print('SKIP: no usable dev-mounted directory; set AVALONOS_GATE_DEVDIR to a dev-mounted dir')
    sys.exit(77)

# Linux uinput ioctls and native struct uinput_setup/input_event.
UI_SET_EVBIT, UI_SET_KEYBIT, UI_SET_LEDBIT = 0x40045564, 0x40045565, 0x40045569
UI_DEV_SETUP, UI_DEV_CREATE, UI_DEV_DESTROY = 0x405c5503, 0x5501, 0x5502
EV_SYN, EV_KEY, EV_LED, LED_CAPSL = 0, 1, 17, 1
letters = [30,48,46,32,18,33,34,35,23,36,37,38,50,49,24,25,16,19,31,20,22,47,17,45,21,44]
mods = [29,97,42,54,56,100,125,126]
results = []
def check(name, ok):
    results.append(bool(ok)); print(('PASS: ' if ok else 'FAIL: ') + name, flush=True)
def event(fd, typ, code, value):
    os.write(fd, struct.pack('@llHHi', 0, 0, typ, code, value))
    os.write(fd, struct.pack('@llHHi', 0, 0, EV_SYN, 0, 0))

fd = None
proc = None
try:
    fd = os.open('/dev/uinput', os.O_WRONLY | os.O_NONBLOCK)
    fcntl.ioctl(fd, UI_SET_EVBIT, EV_KEY)
    fcntl.ioctl(fd, UI_SET_EVBIT, EV_LED)
    for key in letters + mods: fcntl.ioctl(fd, UI_SET_KEYBIT, key)
    fcntl.ioctl(fd, UI_SET_LEDBIT, LED_CAPSL)
    setup = struct.pack('HHHH80sI', 3, 0x1234, 0x5678, 1, b'avalonos-test-kbd', 0)
    fcntl.ioctl(fd, UI_DEV_SETUP, setup)
    fcntl.ioctl(fd, UI_DEV_CREATE)
    deadline = time.monotonic() + 5
    node = None
    while time.monotonic() < deadline and node is None:
        for name in pathlib.Path('/sys/devices/virtual/input').glob('input*/name'):
            if name.read_text().strip() == 'avalonos-test-kbd':
                events = list(name.parent.glob('event*/dev'))
                if events: node = events[0]; break
        if node is None: time.sleep(.05)
    if node is None: raise RuntimeError('fake keyboard event node did not appear in sysfs')
    with workdir as d:
        root = pathlib.Path(d); devices = root / 'devices'; devices.mkdir()
        major, minor = map(int, node.read_text().strip().split(':'))
        os.mknod(devices / node.parent.name, 0o600 | 0o20000, os.makedev(major, minor))
        sock, session, sink, vt = (root / n for n in ('sock', 'session', 'sink', 'vt'))
        uid = 12345
        session.write_text('active=1\nlocked=0\nclass=user\ntype=wayland\nseat=seat0\nuid=12345\nid=gate\nvt=1\n')
        vt.write_text('tty1\n')
        env = {k: v for k, v in os.environ.items() if not k.startswith('AVALONOS_AUTOTYPER_')}
        env.update(AVALONOS_AUTOTYPER_TEST_HOOKS='1', AVALONOS_AUTOTYPER_TEST_PEER_UID=str(uid),
                   AVALONOS_AUTOTYPER_TEST_SESSION=str(session), AVALONOS_AUTOTYPER_TEST_ACTIVE_VT=str(vt),
                   AVALONOS_AUTOTYPER_TEST_SINK=str(sink), AVALONOS_AUTOTYPER_INJECT_SOCKET=str(sock),
                   AVALONOS_AUTOTYPER_TEST_EVDEV_DIR=str(devices), AVALONOS_AUTOTYPER_TEST_MOD_WAIT_MS='600')
        proc = subprocess.Popen([args.bin, 'inject'], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.monotonic() + 5
        while not sock.exists() and proc.poll() is None and time.monotonic() < deadline: time.sleep(.02)
        if not sock.exists(): raise RuntimeError('typist did not start')
        def data(): return sink.read_bytes() if sink.exists() else b''
        def start(payload):
            sink.unlink(missing_ok=True)
            c = socket.socket(socket.AF_UNIX); c.settimeout(120); c.connect(str(sock))
            c.sendall(b'TYPE\n' + payload); c.shutdown(socket.SHUT_WR)
            return c
        def finish(c):
            with c:
                out = b''
                while not out.endswith(b'\n'):
                    chunk = c.recv(128)
                    if not chunk: break
                    out += chunk
                return out
        event(fd, EV_KEY, 29, 1)
        c = start(b'abc'); time.sleep(.3); before = data(); event(fd, EV_KEY, 29, 0)
        check('real Ctrl release permits exact text', finish(c) == b'OK\n' and not before and data() == b'press 30\nrelease 30\npress 48\nrelease 48\npress 46\nrelease 46\n')
        event(fd, EV_KEY, 29, 1); c = start(b'abc'); reply = finish(c); event(fd, EV_KEY, 29, 0)
        check('real Ctrl held past wait', reply == b'HELD\n' and not data())
        c = start(b'a' * 3000); deadline = time.monotonic() + 3
        while data().count(b'press ') < 20 and time.monotonic() < deadline: time.sleep(.001)
        started = data().count(b'press ') >= 20; event(fd, EV_KEY, 126, 1); t0 = len(data().splitlines())
        time.sleep(.05); t50 = len(data().splitlines()); reply = finish(c); event(fd, EV_KEY, 126, 0)
        lines = data().splitlines()
        check('real Super aborts and releases keys', started and reply == b'ABORTED\n' and sum(x.startswith(b'press ') for x in lines[t0:]) <= 1 and not any(x.startswith(b'press ') for x in lines[t50:]) and Counter(x[6:] for x in lines if x.startswith(b'press ')) == Counter(x[8:] for x in lines if x.startswith(b'release ')))
        event(fd, EV_LED, LED_CAPSL, 1); c = start(b'aA'); reply = finish(c)
        check('real Caps Lock inverts letter shift', reply == b'OK\n' and data() == b'press 42\npress 30\nrelease 30\nrelease 42\npress 30\nrelease 30\n')
        event(fd, EV_LED, LED_CAPSL, 0)
        os.mknod(devices / 'event99', 0o600 | 0o20000, os.makedev(240, 0))
        c = start(b'abc'); reply = finish(c)
        check('unopenable event node fails closed', reply == b'REFUSED\n' and not data())
except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
    print('FAIL: evdev gate execution:', exc, file=sys.stderr); results.append(False)
finally:
    if proc and proc.poll() is None:
        proc.terminate()
        try: proc.wait(timeout=5)
        except subprocess.TimeoutExpired: proc.kill(); proc.wait()
    workdir.cleanup()
    if fd is not None:
        try: fcntl.ioctl(fd, UI_DEV_DESTROY)
        except OSError: pass
        os.close(fd)
sys.exit(0 if results and all(results) else 1)
