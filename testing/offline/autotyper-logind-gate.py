#!/usr/bin/env python3
"""REAL-libsystemd gate for the root typist (P-M6).

What runs for real: the typist binary's production code path (SO_PEERCRED /
SO_PEERPIDFD, Checker::Real, libsystemd.so.0 dlopen, sd_uid_get_display,
sd_session_is_active/get_uid/get_class/get_type/get_seat, sd_pid_get_session,
sd_bus_open_system, sd_bus_path_encode, sd_bus_get_property_trivial) and the
production type_text loop with its per-key re-check. Clients connect as
different non-root uids (setpriv), so the peer credentials are the kernel's.

What is NOT real: systemd-logind itself. A container cannot run systemd as
PID 1 (rootless podman), so
  * /run/systemd/users and /run/systemd/sessions are written by this gate in
    logind's own file format (libsystemd reads them exactly as it would),
  * org.freedesktop.login1 is a Python stand-in (autotyper-mock-login1.py)
    on a real dbus-daemon, serving only Session.LockedHint, and
  * the key sink is a file (no /dev/uinput in the container).
It therefore proves the FFI signatures, the libsystemd calls, the uid-based
authorization, every refusal and the per-key abort, not logind's own state
machine. Needs root in a container; refuses to run on a host with systemd.

--negative-bin BIN: BIN is the same typist built with the old FFI bug; the
allowed case must FAIL against it (the typist refuses everything).
--negative-control: the same cases against a permissive server; every refusal
case must FAIL.
"""
import argparse, os, pathlib, shutil, signal, socket, subprocess, sys, tempfile, time
from collections import Counter

ap = argparse.ArgumentParser()
ap.add_argument('--bin', required=True)
ap.add_argument('--negative-bin')
ap.add_argument('--prev-bin', help='combined-c hooks binary for VT and flood negative controls')
ap.add_argument('--negative-control', action='store_true')
args = ap.parse_args()
here = pathlib.Path(__file__).resolve().parent

if os.geteuid() != 0:
    sys.exit('autotyper-logind-gate: needs root in a container')
if os.path.exists('/run/systemd/system') or any(pathlib.Path(d).exists() and any(pathlib.Path(d).iterdir()) for d in ('/run/systemd/sessions', '/run/systemd/users', '/run/systemd/seats')) or os.path.exists('/run/dbus/system_bus_socket'):
    sys.exit('autotyper-logind-gate: refusing to run on a host with systemd/dbus state; use a container')

U1, U2, U3, U4, U5 = 1101, 1102, 1103, 1104, 1105
results = {}
def check(name, ok, detail=''):
    results[name] = bool(ok)
    print(('PASS' if ok else 'FAIL') + ': ' + name + (' (' + detail + ')' if detail and not ok else ''), flush=True)

work = pathlib.Path(tempfile.mkdtemp(prefix='alg-', dir='/tmp'))
os.chmod(work, 0o755)
state = work / 'mock'; state.mkdir()
shared = work / 'shared'; shared.mkdir(); os.chmod(shared, 0o777)
sink, sock = work / 'sink', work / 'inject.sock'
SESS, USERS, SEATS = (pathlib.Path('/run/systemd') / n for n in ('sessions', 'users', 'seats'))
vt_file = work / 'tty0-active'
procs, made_users, mounts = [], [], []
pre_existing = {d: os.path.exists(d) for d in ('/run/systemd/sessions', '/run/systemd/users', '/run/systemd/seats', '/run/dbus')}

def cleanup():
    for m in mounts:
        subprocess.run(['umount', m], stderr=subprocess.DEVNULL)
    for p in procs:
        if p.poll() is None:
            p.terminate()
            try: p.wait(3)
            except subprocess.TimeoutExpired: p.kill()
    for u in made_users:
        subprocess.run(['userdel', u], stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    for d, existed in pre_existing.items():   # remove only what this gate created
        if existed:
            for f in pathlib.Path(d).glob('*'):
                if f.name in ('system_bus_socket',) or d != '/run/dbus':
                    shutil.rmtree(f, ignore_errors=True) if f.is_dir() else f.unlink(missing_ok=True)
        else:
            shutil.rmtree(d, ignore_errors=True)
    shutil.rmtree(work, ignore_errors=True)

def write(path, text):
    tmp = path.with_name('.' + path.name + '.tmp')
    tmp.write_text(text); tmp.replace(path)

def session(sid, uid, active=1, cls='user', typ='wayland', seat='seat0', locked=0, remote=0, display=True, vt=1):
    lines = ['# This is private data. Do not parse.', 'UID=%d' % uid, 'USER=u%d' % uid,
             'ACTIVE=%d' % active, 'STATE=%s' % ('active' if active else 'online'),
             'REMOTE=%d' % remote, 'TYPE=%s' % typ, 'CLASS=%s' % cls,
             'SCOPE=session-%s.scope' % sid]
    if seat:
        lines += ['SEAT=' + seat]
        if seat == 'seat0' and vt is not None: lines.append('VTNR=%d' % vt)
    write(SESS / sid, '\n'.join(lines) + '\n')
    if seat == 'seat0':
        old = {}
        if (SEATS / 'seat0').exists():
            old = dict(line.split('=', 1) for line in (SEATS / 'seat0').read_text().splitlines() if '=' in line)
        sessions = set(old.get('SESSIONS', '').split()); sessions.add(sid)
        uids = set(old.get('UIDS', '').split()); uids.add(str(uid))
        active_sid = sid if active and display else old.get('ACTIVE', '')
        active_uid = str(uid) if active and display else old.get('ACTIVE_UID', '')
        write(SEATS / 'seat0', '# This is private data. Do not parse.\nIS_SEAT0=1\nCAN_MULTI_SESSION=1\nCAN_TTY=1\nCAN_GRAPHICAL=1\nACTIVE=%s\nACTIVE_UID=%s\nSESSIONS=%s\nUIDS=%s\n' % (active_sid, active_uid, ' '.join(sorted(sessions)), ' '.join(sorted(uids))))
    if locked is not None:
        write(state / (sid + '.locked'), '%d\n' % locked)
    else:
        (state / (sid + '.locked')).unlink(missing_ok=True)
    if display:
        write(USERS / str(uid), 'NAME=u%d\nSTATE=active\nDISPLAY=%s\nSESSIONS=%s\n' % (uid, sid, sid))

def reset():
    shutil.rmtree(SESS, ignore_errors=True); shutil.rmtree(USERS, ignore_errors=True); shutil.rmtree(SEATS, ignore_errors=True)
    for f in state.glob('*'): f.unlink()
    SESS.mkdir(parents=True, exist_ok=True); USERS.mkdir(parents=True, exist_ok=True); SEATS.mkdir(parents=True, exist_ok=True)
    write(vt_file, 'tty1\n')
    os.chmod(SESS, 0o755); os.chmod(USERS, 0o755)
    session('c1', U1)

CLIENT = r'''
import socket, sys, time
sock, payload, ready, go = sys.argv[1], sys.argv[2].encode(), sys.argv[3], sys.argv[4]
if ready != '-':
    open(ready, 'w').close()
    while not __import__('os').path.exists(go): time.sleep(0.01)
s = socket.socket(socket.AF_UNIX); s.settimeout(30); s.connect(sock)
try:
    s.sendall(b'TYPE\n' + payload); s.shutdown(socket.SHUT_WR)
except OSError: pass
r = b''
try:
    while True:
        c = s.recv(128)
        if not c: break
        r += c
except OSError: pass
sys.stdout.write(r.decode())
'''
def ask(uid, payload, wait=None):
    """Connect as uid (setpriv); returns the reply. wait(): called once typing starts."""
    sink.unlink(missing_ok=True)
    cmd = ['setpriv', '--reuid=%d' % uid, '--regid=%d' % uid, '--clear-groups',
           sys.executable, '-c', CLIENT, str(sock), payload, '-', '-']
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True)
    if wait:
        deadline = time.monotonic() + 3
        while not (sink.exists() and sink.stat().st_size) and time.monotonic() < deadline:
            time.sleep(0.001)
        wait()
    out, _ = p.communicate(timeout=60)
    return out, (sink.read_bytes() if sink.exists() else b'')

def typed_ok(uid, text='abc'):
    r, s = ask(uid, text)
    return r == 'OK\n' and s.count(b'\n') == 2 * len(text)

def refused(uid, text='abc'):
    r, s = ask(uid, text)
    return r == 'REFUSED\n' and not s

try:
    # ---- infrastructure: real dbus-daemon, mock login1, the typist under test
    for n, u in (('alg1', U1), ('alg2', U2), ('alg3', U3), ('alg4', U4), ('alg5', U5)):
        if subprocess.run(['useradd', '-M', '-N', '-u', str(u), '-s', '/sbin/nologin', n], capture_output=True).returncode == 0:
            made_users.append(n)
    pathlib.Path('/run/dbus').mkdir(parents=True, exist_ok=True)
    (work / 'bus.conf').write_text('<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd"><busconfig><type>system</type><listen>unix:path=/run/dbus/system_bus_socket</listen><auth>EXTERNAL</auth><policy context="default"><allow send_destination="*"/><allow receive_sender="*"/><allow own="*"/><allow user="*"/></policy></busconfig>')
    bus = subprocess.Popen(['dbus-daemon', '--config-file=' + str(work / 'bus.conf'), '--nofork', '--nopidfile'], stderr=subprocess.PIPE)
    procs.append(bus)
    for _ in range(100):
        if os.path.exists('/run/dbus/system_bus_socket'): break
        time.sleep(0.05)
    mock = subprocess.Popen([sys.executable, "-W", "ignore", str(here / 'autotyper-mock-login1.py'), str(state)], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    procs.append(mock)
    if mock.stdout.readline().strip() != 'mock-login1 ready':
        raise RuntimeError('mock login1 did not start')
    reset()

    env = {k: v for k, v in os.environ.items() if not k.startswith('AVALONOS_AUTOTYPER_')}
    env.update(AVALONOS_AUTOTYPER_TEST_SINK=str(sink), AVALONOS_AUTOTYPER_INJECT_SOCKET=str(sock), AVALONOS_AUTOTYPER_TEST_ACTIVE_VT=str(vt_file))
    mods = work / 'mods'
    write(mods, '')
    env.update(AVALONOS_AUTOTYPER_TEST_MODS=str(mods), AVALONOS_AUTOTYPER_TEST_MOD_WAIT_MS='600')
    log = work / 'typist.log'
    def start(binary):
        sock.unlink(missing_ok=True)
        p = subprocess.Popen([binary, 'inject'], env=env, stdout=log.open('ab'), stderr=subprocess.STDOUT)
        procs.append(p)
        for _ in range(200):
            if sock.exists(): break
            time.sleep(0.02)
        if not sock.exists(): raise RuntimeError('typist did not start')
        return p

    if args.negative_control:
        # Permissive stand-in: answers OK to anybody and records the payload.
        srv = work / 'permissive.py'
        srv.write_text('import os,socket,threading\ns=socket.socket(socket.AF_UNIX);s.bind(os.environ["AVALONOS_AUTOTYPER_INJECT_SOCKET"]);os.chmod(os.environ["AVALONOS_AUTOTYPER_INJECT_SOCKET"],0o666);s.listen()\n'
                       'def h(c):\n b=b""\n while True:\n  d=c.recv(4096)\n  if not d:break\n  b+=d\n open(os.environ["AVALONOS_AUTOTYPER_TEST_SINK"],"ab").write(b"press 1\\nrelease 1\\n"*max(1,len(b)-5))\n c.sendall(b"OK\\n");c.close()\n'
                       'while True:\n c,_=s.accept();threading.Thread(target=h,args=(c,),daemon=True).start()\n')
        sock.unlink(missing_ok=True)
        p = subprocess.Popen([sys.executable, str(srv)], env=env); procs.append(p)
        for _ in range(100):
            if sock.exists(): break
            time.sleep(0.02)
    else:
        typist = start(args.bin)

    # ---- allowed
    check('allowed: display session of the peer uid is active, unlocked, user, wayland, seat0', typed_ok(U1))
    session('c1', U1, typ='x11'); check('allowed: x11 session', typed_ok(U1)); session('c1', U1)
    # ---- refusals, each bracketed by a control (the allowed case before and after)
    def refusal(name, setup, uid=U1):
        reset(); pre = typed_ok(U1)
        setup(); got = refused(uid)
        reset(); post = typed_ok(U1)
        check('refused: ' + name + ' (control allowed before and after)', pre and got and post)
    refusal('inactive session', lambda: session('c1', U1, active=0))
    refusal('locked session (LockedHint=true through real sd-bus)', lambda: session('c1', U1, locked=1))
    refusal('LockedHint unreadable (fail closed)', lambda: session('c1', U1, locked=None))
    refusal('greeter class (tuigreet/greetd greeter)', lambda: session('c1', U1, cls='greeter'))
    refusal('getty / text console (type tty)', lambda: session('c1', U1, typ='tty'))
    refusal('ssh login (tty, remote, no seat)', lambda: session('c1', U1, typ='tty', seat='', remote=1))
    refusal('type unspecified', lambda: session('c1', U1, typ='unspecified'))
    refusal('background class', lambda: session('c1', U1, cls='background'))
    refusal('other seat (seat1)', lambda: session('c1', U1, seat='seat1'))
    refusal('no seat', lambda: session('c1', U1, seat=''))
    refusal('other user: peer uid has no session', lambda: None, uid=U2)
    def other_owner():
        session('c1', U1); session('c2', U2); write(USERS / str(U1), 'DISPLAY=c2\n')   # display session owned by another uid
    refusal('display session owned by a different uid than the peer', other_owner)
    def other_user_session_active():
        session('c2', U2)   # U2 has its own perfectly good session; U3 has none
    refusal('other user: a third user cannot use somebody else\'s session', other_user_session_active, uid=U3)
    def root_peer():
        session('c9', 0)
    refusal('root peer (root has an otherwise valid session)', root_peer, uid=0)

    # ---- peer inside another session's scope (ssh shell of the same user): fake /proc/PID/cgroup
    def scope_case():
        reset(); session('c1', U1); session('c3', U1, typ='tty', seat='', remote=1, display=False)
        fake = work / 'cgroup'
        ready, go = shared / 'ready', shared / 'go'
        for f in (ready, go): f.unlink(missing_ok=True)
        results_local = {}
        for label, scope, want in (('other session scope', 'session-c3.scope', 'REFUSED\n'), ('same session scope', 'session-c1.scope', 'OK\n')):
            for f in (ready, go): f.unlink(missing_ok=True)
            sink.unlink(missing_ok=True)
            cmd = ['setpriv', '--reuid=%d' % U1, '--regid=%d' % U1, '--clear-groups', sys.executable, '-c', CLIENT, str(sock), 'abc', str(ready), str(go)]
            p = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True)
            for _ in range(300):
                if ready.exists(): break
                time.sleep(0.01)
            fake.write_text('0::/user.slice/user-%d.slice/%s\n' % (U1, scope))
            m = subprocess.run(['mount', '--bind', str(fake), '/proc/%d/cgroup' % p.pid], capture_output=True, text=True)
            if m.returncode != 0:
                go.write_text(''); p.communicate(timeout=60)
                return None, 'cannot bind-mount over /proc/PID/cgroup: ' + m.stderr.strip()
            mounts.append('/proc/%d/cgroup' % p.pid)
            go.write_text('')
            out, _ = p.communicate(timeout=60)
            subprocess.run(['umount', '/proc/%d/cgroup' % p.pid], stderr=subprocess.DEVNULL)
            results_local[label] = (out == want)
        return results_local, ''
    if not args.negative_control:
        rl, why = scope_case()
        if rl is None:
            print('SKIP: peer in another session scope (' + why + ')', flush=True)
            results['scope-skipped'] = True
        else:
            check('refused: peer process inside a different session scope (sd_pid_get_session)', rl['other session scope'])
            check('allowed: peer process inside the display session scope', rl['same session scope'])
    else:
        results['scope-skipped'] = True

    # ---- mid-run: lock, display switch, session disappears, owner exits
    reset(); full_r, full = ask(U1, 'a' * 300)
    reset(); r, s = ask(U1, 'a' * 300, wait=lambda: write(state / 'c1.locked', '1\n'))
    check('aborted: screen locked while typing', r == 'ABORTED\n' and 0 < len(s) < len(full) and full_r == 'OK\n')
    reset(); session('c2', U1, display=False)
    r, s = ask(U1, 'a' * 300, wait=lambda: write(USERS / str(U1), 'DISPLAY=c2\n'))
    check('aborted: display session id changed while typing (re-checked on every key)', r == 'ABORTED\n' and 0 < len(s) < len(full))
    reset(); r, s = ask(U1, 'a' * 300, wait=lambda: write(SESS / 'c1', (SESS / 'c1').read_text().replace('ACTIVE=1', 'ACTIVE=0')))
    check('aborted: session went inactive while typing', r == 'ABORTED\n' and 0 < len(s) < len(full))
    reset(); r, s = ask(U1, 'a' * 300, wait=lambda: (SESS / 'c1').unlink())
    check('aborted: session ended while typing', r == 'ABORTED\n' and 0 < len(s) < len(full))
    reset()
    check('typist log never holds the typed text', b'aaa' not in log.read_bytes() if log.exists() else True)

    # Each snapshot is taken immediately after the atomic flip and again 50 ms
    # later. One press may have passed its check just before the flip.
    def vt_switch():
        reset(); sink.unlink(missing_ok=True)
        cmd = ['setpriv', '--reuid=%d' % U1, '--regid=%d' % U1, '--clear-groups',
               sys.executable, '-c', CLIENT, str(sock), 'a' * 3000, '-', '-']
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True)
        deadline = time.monotonic() + 3
        while (not sink.exists() or sink.read_bytes().count(b'press ') < 20) and time.monotonic() < deadline: time.sleep(.001)
        started = sink.exists() and sink.read_bytes().count(b'press ') >= 20
        write(vt_file, 'tty2\n')
        t0 = len(sink.read_bytes().splitlines()) if sink.exists() else 0
        time.sleep(.05)
        t50 = len(sink.read_bytes().splitlines()) if sink.exists() else 0
        time.sleep(.35)
        reply, _ = p.communicate(timeout=60)
        lines = sink.read_bytes().splitlines() if sink.exists() else []
        presses = Counter(x[6:] for x in lines if x.startswith(b'press '))
        releases = Counter(x[8:] for x in lines if x.startswith(b'release '))
        return (started and reply == 'ABORTED\n' and
                sum(x.startswith(b'press ') for x in lines[t0:]) <= 1 and
                not any(x.startswith(b'press ') for x in lines[t50:]) and presses == releases)

    def held_modifier():
        reset(); write(mods, '29')
        try:
            reply, contents = ask(U1, 'abc')
            return reply == 'HELD\n' and not contents
        finally:
            write(mods, '')

    def modifier_switch():
        reset(); sink.unlink(missing_ok=True)
        cmd = ['setpriv', '--reuid=%d' % U1, '--regid=%d' % U1, '--clear-groups',
               sys.executable, '-c', CLIENT, str(sock), 'a' * 3000, '-', '-']
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True)
        deadline = time.monotonic() + 3
        while (not sink.exists() or sink.read_bytes().count(b'press ') < 20) and time.monotonic() < deadline: time.sleep(.001)
        started = sink.exists() and sink.read_bytes().count(b'press ') >= 20
        write(mods, '97')
        t0 = len(sink.read_bytes().splitlines()) if sink.exists() else 0
        time.sleep(.05)
        t50 = len(sink.read_bytes().splitlines()) if sink.exists() else 0
        reply, _ = p.communicate(timeout=120)
        lines = sink.read_bytes().splitlines() if sink.exists() else []
        write(mods, '')
        presses = Counter(x[6:] for x in lines if x.startswith(b'press '))
        releases = Counter(x[8:] for x in lines if x.startswith(b'release '))
        return started and reply == 'ABORTED\n' and sum(x.startswith(b'press ') for x in lines[t0:]) <= 1 and not any(x.startswith(b'press ') for x in lines[t50:]) and presses == releases

    IDLE = r'''import socket,sys,time
s=socket.socket(socket.AF_UNIX); s.settimeout(3); s.connect(sys.argv[1]); print('ready',flush=True)
try:
 r=s.recv(128); print(r.decode().strip(),flush=True)
except OSError: pass
'''
    FLOOD = r'''import socket,sys,time,threading
end=time.monotonic()+6
def run():
 while time.monotonic()<end:
  try:
   with socket.socket(socket.AF_UNIX) as s:
    s.settimeout(3); s.connect(sys.argv[1]); s.recv(128)
  except OSError: pass
threads=[threading.Thread(target=run) for _ in range(16)]
for t in threads: t.start()
for t in threads: t.join()
'''
    def as_user(uid, code):
        return subprocess.Popen(['setpriv', '--reuid=%d' % uid, '--regid=%d' % uid,
                                 '--clear-groups', sys.executable, '-c', code, str(sock)],
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    def idle(uid):
        p = as_user(uid, IDLE)
        if p.stdout.readline().strip() != 'ready': raise RuntimeError('idle client did not connect')
        return p
    def close_clients(clients):
        for p in clients:
            if p.poll() is None: p.terminate()
        for p in clients: p.communicate(timeout=5)
        time.sleep(.1)
    def quick_refusal(uid):
        start_time = time.monotonic(); p = idle(uid)
        out, _ = p.communicate(timeout=1)
        return out == 'REFUSED\n' and time.monotonic() - start_time < .3
    def flood():
        reset(); session('c2', U2, active=0)
        p = as_user(U2, FLOOD)
        time.sleep(.3)
        successes = sum(typed_ok(U1, 'ab') for _ in range(20))
        p.communicate(timeout=12)
        return successes >= 19

    if not args.negative_control:
        check('held modifier past wait', held_modifier())
        check('modifier pressed mid run aborts', modifier_switch())
        check('vt switch before logind aborts with no press after the switch', vt_switch())
        reset(); write(vt_file, 'tty2\n'); r, contents = ask(U1, 'abc')
        check('vt mismatch refused before typing', r in ('REFUSED\n', 'ABORTED\n') and not contents)
        reset(); session('c1', U1, vt=None); r, contents = ask(U1, 'abc')
        check('session without VTNr refused', r in ('REFUSED\n', 'ABORTED\n') and not contents)
        reset(); session('c2', U2, active=0)
        clients = [idle(U2), idle(U2)]
        time.sleep(.1)
        try: check('third connection from same uid refused within 300 ms', quick_refusal(U2))
        finally: close_clients(clients)
        check('flood by a user with an inactive session does not starve the active user', flood())
        # let the typist drain the flood's in-flight workers (its read deadline
        # is 2 s) so they cannot hold slots in the next case
        time.sleep(2.5)
        reset()
        for sid, uid in (('c2', U2), ('c3', U3), ('c4', U4), ('c5', U5)):
            session(sid, uid, active=0)
        clients = []
        try:
            for uid in (U2, U2, U3, U3, U4, U4): clients.append(idle(uid))
            time.sleep(.1)
            check('reserved slots', quick_refusal(U5) and typed_ok(U1, 'ab'))
        finally: close_clients(clients)
        if args.prev_bin:
            typist.terminate(); typist.wait(3)
            typist = start(args.prev_bin)
            for name, outcome in (('VT switch', vt_switch()), ('inactive user flood', flood()), ('held modifier', held_modifier()), ('modifier mid run', modifier_switch())):
                ok = not outcome
                results['NEGATIVE CONTROL ' + name] = ok
                print(('ok' if ok else 'FAIL') + ': NEGATIVE CONTROL ' + name, flush=True)
            typist.terminate(); typist.wait(3)
            typist = start(args.bin)

    # ---- old FFI negative control
    if args.negative_bin and not args.negative_control:
        for p in list(procs):
            if p is typist: p.terminate(); p.wait(3)
        start(args.negative_bin)
        reset()
        old_allowed = typed_ok(U1)
        check('old FFI (sd_bus_path_encode treated as returning a pointer) is detected: allowed case FAILS against it', not old_allowed)
except Exception as exc:
    print('FAIL: gate execution:', type(exc).__name__, exc, file=sys.stderr)
    results['execution'] = False
finally:
    cleanup()

if args.negative_control:
    refusals = [k for k in results if k.startswith('refused') or k.startswith('aborted')]
    ok = bool(refusals) and all(not results[k] for k in refusals)
    print(('PASS' if ok else 'FAIL') + ': negative control (permissive typist) fails every refusal and abort case (%d)' % len(refusals))
    sys.exit(0 if ok else 1)
sys.exit(0 if results and all(results.values()) else 1)
