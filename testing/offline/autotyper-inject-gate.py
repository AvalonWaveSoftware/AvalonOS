#!/usr/bin/env python3
"""Exercise the inject socket with isolated session and sink test hooks."""
import argparse
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import time

parser = argparse.ArgumentParser()
parser.add_argument('--bin', required=True)
parser.add_argument('--negative-control', action='store_true')
args = parser.parse_args()
results = {}
def check(name, ok):
    results[name] = bool(ok)
    print(('PASS' if ok else 'FAIL') + ': ' + name, flush=True)

with tempfile.TemporaryDirectory(prefix='aig-', dir='/tmp') as d:
    root = pathlib.Path(d)
    sock, session, sink = (root / n for n in ('socket', 'session', 'sink'))
    uid = os.getuid()
    # The service normally runs unprivileged for this gate; use a non-root peer
    # override even if the gate itself happens to be started as root.
    peer = uid or 12345
    defaults = dict(active='1', locked='0', **{'class': 'user', 'type': 'wayland',
                    'seat': 'seat0', 'uid': str(peer), 'id': 'gate', 'vt': '1'})
    state = defaults.copy()
    def write_state(**changes):
        state.update(changes)
        # Atomic replacement prevents readers from observing a partial state.
        tmp = session.with_suffix('.tmp')
        tmp.write_text(''.join(f'{k}={v}\n' for k, v in state.items()))
        tmp.replace(session)
    write_state()
    vt = root / 'tty0-active'
    def write_vt(value):
        tmp = vt.with_suffix('.tmp')
        tmp.write_text(value + '\n'); tmp.replace(vt)
    write_vt('tty1')
    env = dict(os.environ, AVALONOS_AUTOTYPER_TEST_HOOKS='1',
               AVALONOS_AUTOTYPER_TEST_SINK=str(sink),
               AVALONOS_AUTOTYPER_TEST_SESSION=str(session),
               AVALONOS_AUTOTYPER_TEST_ACTIVE_VT=str(vt),
               AVALONOS_AUTOTYPER_INJECT_SOCKET=str(sock),
               AVALONOS_AUTOTYPER_TEST_PEER_UID=str(peer))
    log = root / 'log'
    bad = root / 'bad.py'
    bad.write_text('''import os, socket, threading
s = socket.socket(socket.AF_UNIX); s.bind(os.environ["AVALONOS_AUTOTYPER_INJECT_SOCKET"]); s.listen()
def handle(c):
 try:
  while c.recv(8192): pass
  c.sendall(b"OK\\n")
 except OSError: pass
 finally: c.close()
while True:
 c, _ = s.accept(); threading.Thread(target=handle, args=(c,), daemon=True).start()
''')
    command = [sys.executable, str(bad)] if args.negative_control else [args.bin, 'inject']
    proc = None
    canary = b'GATE-CANARY-83b2e16f'
    try:
        with log.open('wb') as output:
            def start(peer_uid):
                global proc
                sock.unlink(missing_ok=True)
                env['AVALONOS_AUTOTYPER_TEST_PEER_UID'] = str(peer_uid)
                proc = subprocess.Popen(command, env=env, stdout=output, stderr=output)
                deadline = time.monotonic() + 5
                while not sock.exists() and proc.poll() is None and time.monotonic() < deadline:
                    time.sleep(.02)
                if not sock.exists():
                    raise RuntimeError('inject subcommand or test hooks unavailable (socket not created); check service startup')
            def stop():
                proc.terminate()
                try: proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill(); proc.wait()
            def connect():
                client = socket.socket(socket.AF_UNIX)
                client.settimeout(4)
                client.connect(str(sock))
                return client
            def receive(client, timeout=4):
                client.settimeout(timeout)
                reply = b''
                try:
                    while not reply.endswith(b'\n'):
                        chunk = client.recv(128)
                        if not chunk: break
                        reply += chunk
                except (socket.timeout, ConnectionResetError, BrokenPipeError):
                    pass
                return reply
            def data():
                return sink.read_bytes() if sink.exists() else b''
            def request(payload, flip=None):
                sink.unlink(missing_ok=True)
                with connect() as client:
                    client.sendall(b'TYPE\n' + payload); client.shutdown(socket.SHUT_WR)
                    if flip:
                        deadline = time.monotonic() + 1
                        while not data() and time.monotonic() < deadline:
                            time.sleep(.001)
                        write_state(**flip)
                    reply = receive(client, 12)
                return reply, data()
            def refused(name, **changes):
                write_state(**changes)
                reply, contents = request(canary)
                check(name, reply == b'REFUSED\n' and not contents)
                write_state(**defaults)
            start(peer)
            refused('inactive refused', active='0')
            refused('locked refused', locked='1')
            refused('uid mismatch refused', uid=str(peer + 1))
            refused('greeter refused', **{'class':'greeter'})
            refused('tty refused', type='tty')
            refused('unspecified type refused', type='unspecified')
            refused('other seat refused', seat='seat1')
            refused('empty seat refused', seat='')
            stop()
            write_state(uid='0')
            start(0)
            reply, contents = request(canary)
            check('root peer refused', reply == b'REFUSED\n' and not contents)
            stop()
            write_state(**defaults)
            start(peer)
            reply, contents = request(b'a' * 4097)
            check('oversize refused', reply == b'REFUSED\n' and not contents)
            reply, contents = request(b'a' * 4096)
            check('4096 accepted', reply == b'OK\n' and bool(contents))
            reply, contents = request(b'a' * 200, flip={'locked':'1'})
            aborted_size = len(contents)
            write_state(locked='0')
            full_reply, full = request(b'a' * 200)
            check('lock aborts in progress', reply == b'ABORTED\n' and 0 < aborted_size < len(full) and full_reply == b'OK\n')
            reply, contents = request(b'a' * 200, flip={'id':'changed'})
            check('session change aborts in progress', reply == b'ABORTED\n' and 0 < len(contents) < len(full) and full_reply == b'OK\n')
            write_state(**defaults)
            sink.unlink(missing_ok=True)
            with connect() as idle:
                start_time = time.monotonic()
                reply, contents = request(b'abc')
                idle_reply = receive(idle, max(.01, 4 - (time.monotonic() - start_time)))
                elapsed = time.monotonic() - start_time
                idle.settimeout(.2)
                try: closed = idle.recv(1) == b''
                except (socket.timeout, ConnectionResetError): closed = False
                check('idle client deadline and concurrent typing', idle_reply == b'REFUSED\n' and closed and elapsed < 4 and reply == b'OK\n' and bool(contents))
            with connect() as slow:
                start_time = time.monotonic()
                slow.sendall(b'TYPE\n')
                slow_reply = b''
                while time.monotonic() - start_time < 4:
                    try: slow.sendall(b'a')
                    except (BrokenPipeError, ConnectionResetError): break
                    slow_reply = receive(slow, .5)
                    if slow_reply: break
                check('slow client total deadline', slow_reply == b'REFUSED\n' and 1.5 <= time.monotonic() - start_time < 4)
            sink.unlink(missing_ok=True)
            with connect() as oversized:
                start_time = time.monotonic()
                oversized.sendall(b'TYPE\n' + b'a' * 5000)
                reply = receive(oversized, 1)
                check('oversize immediate without EOF', reply == b'REFUSED\n' and time.monotonic() - start_time < 1 and not data())
            sink.unlink(missing_ok=True)
            with connect() as client:
                client.sendall(b'TYPE\n' + b'a' * 3000); client.shutdown(socket.SHUT_WR)
                deadline = time.monotonic() + 3
                while data().count(b'press ') < 20 and time.monotonic() < deadline: time.sleep(.001)
                started = data().count(b'press ') >= 20
                write_vt('tty2')
                t0 = len(data().splitlines())
                time.sleep(.05)
                t50 = len(data().splitlines())
                time.sleep(.35)
                reply = receive(client, 12)
            lines = data().splitlines()
            from collections import Counter
            presses = Counter(x[6:] for x in lines if x.startswith(b'press '))
            releases = Counter(x[8:] for x in lines if x.startswith(b'release '))
            check('vt switch before logind aborts with no press after the switch',
                  started and reply == b'ABORTED\n' and
                  sum(x.startswith(b'press ') for x in lines[t0:]) <= 1 and
                  not any(x.startswith(b'press ') for x in lines[t50:]) and presses == releases)
            write_vt('tty1')
            clients = []
            try:
                for _ in range(2): clients.append(connect())
                time.sleep(.1)
                with connect() as third:
                    start_time = time.monotonic()
                    reply = receive(third, .3)
                    cap_ok = reply == b'REFUSED\n' and time.monotonic() - start_time < .3
            finally:
                for client in clients: client.close()
            time.sleep(.1)
            reply, contents = request(b'abc')
            check('concurrency cap and recovery', cap_ok and reply == b'OK\n' and bool(contents))
            sink.unlink(missing_ok=True)
            with connect() as first:
                first.sendall(b'TYPE\n' + b'a' * 300); first.shutdown(socket.SHUT_WR)
                deadline = time.monotonic() + 1
                while not data() and time.monotonic() < deadline: time.sleep(.001)
                started = bool(data())
                with connect() as second:
                    second.sendall(b'TYPE\n' + b'b' * 20); second.shutdown(socket.SHUT_WR)
                    second_reply = receive(second)
                first_reply = receive(first)
            busy_data = data()
            full_reply, full = request(b'a' * 300)
            check('busy refused without interleaving', started and second_reply == b'REFUSED\n' and first_reply == b'OK\n' and full_reply == b'OK\n' and busy_data == full)
            request(canary)
            output.flush()
            check('payload absent from logs', canary not in log.read_bytes())
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        print('FAIL: inject gate execution:', type(exc).__name__, str(exc), file=sys.stderr)
        results['execution'] = False
    finally:
        if proc and proc.poll() is None:
            stop()
if args.negative_control:
    required = {'inactive refused', 'locked refused', 'uid mismatch refused', 'greeter refused',
                'tty refused', 'unspecified type refused', 'other seat refused', 'empty seat refused',
                'root peer refused', 'oversize refused', '4096 accepted', 'lock aborts in progress',
                'session change aborts in progress', 'idle client deadline and concurrent typing',
                'slow client total deadline', 'oversize immediate without EOF',
                'concurrency cap and recovery', 'busy refused without interleaving',
                'vt switch before logind aborts with no press after the switch'}
    ok = required <= results.keys() and all(not results[x] for x in required) and results.get('payload absent from logs', False)
    print(('PASS' if ok else 'FAIL') + ': inject negative control detected regressions')
else:
    ok = len(results) == 20 and all(results.values())
sys.exit(0 if ok else 1)
