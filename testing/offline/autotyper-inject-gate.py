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
from collections import Counter

LETTERS = dict(zip([30,48,46,32,18,33,34,35,23,36,37,38,50,49,24,25,16,19,31,20,22,47,17,45,21,44], "abcdefghijklmnopqrstuvwxyz"))
PAIRS = dict(zip([2,3,4,5,6,7,8,9,10,11,12,13,26,27,39,40,41,43,51,52,53], zip("1234567890-=[];'`\\,./", '!@#$%^&*()_+{}:' + chr(34) + '~|<>?')))
def decode(data, caps=False):
    shift = False
    out = []
    for line in data.splitlines():
        action, key = line.decode().split()
        key = int(key)
        if key == 42:
            shift = action == "press"
        elif action == "press":
            if key in LETTERS:
                c = LETTERS[key]
                out.append(c.upper() if shift != caps else c)
            elif key in PAIRS:
                out.append(PAIRS[key][int(shift)])
            else:
                out.append({28: "\n", 15: "\t", 57: " "}[key])
    return "".join(out)

def normalize(text):
    text = text.replace("\r\n", "\n").replace("\r", "\n").rstrip("\n")
    table = dict.fromkeys(map(ord, "\u00a0\u2007\u202f"), " ")
    table.update(dict.fromkeys(map(ord, "\u2018\u2019\u201a\u2032"), "'"))
    table.update(dict.fromkeys(map(ord, "\u201c\u201d\u201e\u2033"), '"'))
    table.update(dict.fromkeys(map(ord, "\u2013\u2014\u2212"), "-"))
    table[0x2026] = "..."
    text = text.translate(table)
    return "".join(c for c in text if c in "\n\t" or " " <= c <= "~")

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
    mods, caps = root / 'mods', root / 'caps'
    mods.write_text(''); caps.write_text('0')
    env.update(AVALONOS_AUTOTYPER_TEST_MODS=str(mods), AVALONOS_AUTOTYPER_TEST_CAPS=str(caps), AVALONOS_AUTOTYPER_TEST_MOD_WAIT_MS='600')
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
            def receive(client, timeout=180):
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
                    # A refusing daemon may reply and close before the payload is
                    # written (stress flake, also present in the 0.3.0 gate): the
                    # reply is what is checked, so tolerate a peer that closed early.
                    try:
                        client.sendall(b'TYPE\n' + payload); client.shutdown(socket.SHUT_WR)
                    except (BrokenPipeError, ConnectionResetError):
                        pass
                    if flip:
                        deadline = time.monotonic() + 1
                        while not data() and time.monotonic() < deadline:
                            time.sleep(.001)
                        write_state(**flip)
                    reply = receive(client, 180)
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
                reply = receive(client, 180)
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
            if not args.negative_control:
                def held_release(payload, delay):
                    mods.write_text('29')
                    sink.unlink(missing_ok=True)
                    with connect() as client:
                        client.sendall(b'TYPE\n' + payload.encode()); client.shutdown(socket.SHUT_WR)
                        time.sleep(delay)
                        before = len(data().splitlines())
                        mods.write_text('')
                        reply = receive(client, 180)
                    return reply, data(), before
                reply, contents, before = held_release('Hello, world!', .3)
                check('held Ctrl released within wait types exactly', reply == b'OK\n' and decode(contents) == 'Hello, world!' and before == 0)
                for code in (29, 97, 42, 54, 56, 100, 125, 126):
                    mods.write_text(str(code))
                    reply, contents = request(b'abc')
                    check('held modifier %d past wait' % code, reply == b'HELD\n' and not contents)
                mods.write_text('')
                sink.unlink(missing_ok=True)
                with connect() as client:
                    client.sendall(b'TYPE\n' + b'a' * 3000); client.shutdown(socket.SHUT_WR)
                    deadline = time.monotonic() + 3
                    while data().count(b'press ') < 20 and time.monotonic() < deadline: time.sleep(.001)
                    started = data().count(b'press ') >= 20
                    mods.write_text('97')
                    t0 = len(data().splitlines())
                    time.sleep(.05)
                    t50 = len(data().splitlines())
                    reply = receive(client, 12)
                lines = data().splitlines()
                presses = Counter(x[6:] for x in lines if x.startswith(b'press '))
                releases = Counter(x[8:] for x in lines if x.startswith(b'release '))
                check('modifier pressed mid run aborts', started and reply == b'ABORTED\n' and sum(x.startswith(b'press ') for x in lines[t0:]) <= 1 and not any(x.startswith(b'press ') for x in lines[t50:]) and presses == releases)
                mods.write_text('')
                mixed = (''.join(map(chr, range(32, 127))) + '\t\n\r\n‘’‚′“”„″\u00a0\u2007\u202f…–—−') * 27 + '\n\n'
                for enabled in (False, True):
                    caps.write_text('1' if enabled else '0')
                    reply, contents = request(mixed.encode())
                    check('long mixed text exact caps=%s' % enabled, reply == b'OK\n' and decode(contents, enabled) == normalize(mixed))
                caps.write_text('0')
                reply, contents = request(b'abc\n')
                check('trailing newline never presses Enter', reply == b'OK\n' and decode(contents) == 'abc' and b'press 28\n' not in contents)
                browser = 'Browser “quote”\u00a0text\r\nsecond line\n'
                reply, contents, before = held_release(browser, .25)
                check('browser punctuation waits for modifier release', reply == b'OK\n' and before == 0 and decode(contents) == normalize(browser))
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
    ok = len(results) == 34 and all(results.values())
sys.exit(0 if ok else 1)
