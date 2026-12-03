#!/usr/bin/env python3
"""Disposable, PTY-driven first-boot checks. All test credentials are synthetic."""
import os
from pathlib import Path
import pty
import re
import select
import shlex
import signal
import subprocess
import sys
import tempfile
import termios
import time

from terminal_screen import screen_text

root = Path(__file__).resolve().parents[2]
binary = os.environ.get('AVALONOS_MAKE_USER_BIN') or str(Path(os.environ.get('AVALONOS_RS_BIN_DIR', str(root / 'rust/target/release'))) / 'avalonos-make-user')
negative = '--negative-control' in sys.argv
policy = (root / 'overlay/etc/security/pwquality.conf.d/50-avalonos.conf').read_text()
match = re.search(r'^\s*minlen\s*=\s*(\d+)\s*$', policy, re.MULTILINE)
if not match:
    print('FAIL shipped policy minlen missing'); print('0 pass / 1 fail'); sys.exit(1)
policy_minlen = int(match.group(1))
wait_scale = max(1.0, float(os.environ.get('AVALONOS_TEST_WAIT_SCALE', '1')))
wait_limit = 60.0 * wait_scale
passed = failed = 0


def report(name, ok):
    global passed, failed
    passed += bool(ok)
    failed += not ok
    print(('PASS ' if ok else 'FAIL ') + name, flush=True)


def run_case(name, fields, resume=False, keys=b'', expected=True, fail_command='', read_error=False, short=False, helper_mode='normal', root_expected='L', initial_root='L', stale_grub=False, transient_errors=0, home_case='', message='', mount_case='', taken='', panic_stage='', poison_on_wait=False, poison_command='', marker_failure=False):
    with tempfile.TemporaryDirectory(prefix='aos-mu-') as tmp:
        base = Path(tmp); commands = base / 'bin'; commands.mkdir(); home = base / 'home'; home.mkdir()
        state = base / 'state'; state.mkdir(); (state / 'root').write_text(initial_root)
        docs = base / 'docs'; docs.mkdir(); (docs / 'Welcome.md').write_text('fixture\n')
        (docs / '.obsidian').mkdir(); (docs / '.obsidian/app.json').write_text('{}\n')
        (docs / 'inner-link').symlink_to('Welcome.md')
        outside = base / 'outside'; outside.mkdir(); (outside / 'marker').write_text('keep')
        if home_case == 'source_symlink':
            link = base / 'docs-link'; link.symlink_to(docs); docs = link
        if home_case == 'dest_existing':
            (home / 'AvalonOS-Docs').mkdir(); (home / 'AvalonOS-Docs/marker').write_text('keep')
        if home_case == 'dest_symlink':
            (home / 'AvalonOS-Docs').symlink_to(outside)
        if home_case in ('kanshi_symlink', 'kanshi_existing'):
            (home / '.config').mkdir()
            if home_case == 'kanshi_symlink': (home / '.config/kanshi').symlink_to(outside)
            else: (home / '.config/kanshi').mkdir(); (home / '.config/kanshi').chmod(0o755)
        if home_case == 'config_symlink': (home / '.config').symlink_to(outside)
        if home_case == 'hardening':
            (home / '.fixture').write_text('fixture'); (home / '.fixture').chmod(0o777)
            (home / '.fixture-dir').mkdir(); (home / '.fixture-dir').chmod(0o755)
            (home / '.fixture-link').symlink_to(outside)
            outside.chmod(0o755)
        if mount_case:
            mounts_template = (Path(__file__).resolve().parents[2] / 'testing/offline/fixtures/rust-parity/make-user/mounts.txt').read_text()
            boot_mount = str(base / 'boot').replace(' ', r'\040')
            (base / 'mounts').write_text(mounts_template.format(boot=boot_mount, filesystem=mount_case))
        if stale_grub:
            (base/'boot').mkdir()
            (base/'boot/user.cfg').write_text('stale')
            (base/'efi').mkdir(); (base/'efi/user.cfg').write_text('unmanaged')
        spy = '''#!/usr/bin/env python3
import os, pathlib, signal, sys
p=pathlib.Path(os.environ['TEST_STATE'])
n=pathlib.Path(sys.argv[0]).name
with (p/'calls').open('a') as f: f.write(n+' '+' '.join(sys.argv[1:])+'\\n')
marker=os.environ.get('AVALONOS_USER_READY')
if marker and n in ('useradd','chpasswd','grub2-'+'mkpasswd-'+'pbkdf2','grub2-mkconfig') and pathlib.Path(marker).exists():
 with (p/'calls').open('a') as f: f.write('early-marker\\n')
if any(signal.getsignal(sig) != signal.SIG_IGN for sig in (signal.SIGINT, signal.SIGQUIT, signal.SIGTSTP)):
 with (p/'calls').open('a') as f: f.write('signal-disposition-invalid\\n')
if os.environ.get('TEST_FAIL') == n:
 if n == 'chpasswd': (p/'root').write_text('NP')
 sys.exit(1)
if os.environ.get('TEST_FAIL') == n+'9': sys.exit(9)
if os.environ.get('TEST_POISON_COMMAND') == n: (p/'root').write_text('NP')
if n=='passwd':
 if os.environ.get('TEST_FAIL') == 'passwd-lock' and '-l' in sys.argv: sys.exit(1)
 if '-S' in sys.argv and os.environ.get('TEST_FAIL') == 'passwd-status': sys.exit(1)
 if '-S' in sys.argv:
  name=sys.argv[-1]; print(name+' '+((p/'root').read_text() if name=='root' else 'P'))
 elif '-l' in sys.argv: (p/'root').write_text('L')
elif n=='chpasswd':
 data=sys.stdin.buffer.read()
 if os.environ.get('TEST_FAIL') == 'daily-chpasswd' and not data.startswith(b'root:'): sys.exit(1)
 root=data.startswith(b'root:')
 expected=os.read(int(os.environ['TEST_ROOT_FD' if root else 'TEST_DAILY_FD']),1024)
 prefix=b'root:' if root else b'avalonqa:'
 valid=data==prefix+expected+b'\\n' and (sys.argv[1:]==['-c','YESCRYPT'] if root else sys.argv[1:]==[])
 with (p/'calls').open('a') as f: f.write(('stdin-root-ok' if root and valid else 'stdin-user-ok' if valid else 'stdin-invalid')+'\\n')
 if root: (p/'root').write_text('NP' if os.environ.get('TEST_FAIL') == 'root-np' else 'P')
elif n=='grub2-mkconfig':
 if os.environ.get('TEST_CHMOD_GRUB'):
  pathlib.Path(os.environ['AVALONOS_GRUB_USER_CFG']).chmod(0o700)
elif n=='grub2-mkpasswd-pbkdf2':
 lines=sys.stdin.buffer.read().splitlines()
 expected=os.read(int(os.environ['TEST_GRUB_FD']),1024)
 valid=len(lines)==2 and lines[0] and lines[0]==lines[1]==expected and os.getsid(0)==os.getpid()
 with (p/'calls').open('a') as f: f.write(('grub-stdin-session-ok' if valid else 'stdin-invalid')+'\\n')
 if os.environ.get('TEST_FAIL') == 'bad-hash': print('invalid hash')
 elif os.environ.get('TEST_FAIL') == 'duplicate-hash': print('grub.pbkdf2.sha512.10000.ABCD.1234 grub.pbkdf2.sha512.10000.ABCD.1234')
 else: print('grub.pbkdf2.sha512.10000.ABCD.1234')
'''
        for cmd in ('passwd', 'useradd', 'userdel', 'chpasswd', 'chage', 'su', 'restorecon', 'grub2-mkpasswd-pbkdf2', 'grub2-mkconfig', 'nm-online', 'dnf', 'systemctl'):
            path = commands / cmd; path.write_text(spy); path.chmod(0o755)
        helper = base / 'quality'; helper.write_text('''#!/usr/bin/env python3
import json,sys
r=json.loads(sys.stdin.buffer.readline()); p=sys.stdin.buffer.read()
if len(p)<MINIMUM: print(json.dumps({'ok':False,'error':'password must be at least MINIMUM characters'})); sys.exit(1)
print(json.dumps({'ok':True}))
'''.replace('MINIMUM', str(8 if negative and short else policy_minlen))); helper.chmod(0o755)
        if helper_mode == 'missing': helper.unlink()
        elif helper_mode == 'malformed': helper.write_text('#!/bin/sh\nprintf bad\n'); helper.chmod(0o755)
        elif helper_mode == 'oversize': helper.write_text('#!/usr/bin/env python3\nimport sys\nsys.stdin.buffer.read()\nsys.stdout.buffer.write(b"x" * 5000)\n'); helper.chmod(0o755)
        elif helper_mode == 'timeout':
            helper.write_text('#!/bin/sh\necho $$ > ' + shlex.quote(str(base/'helper.pid')) + '\nexec sleep 20\n'); helper.chmod(0o755)
        elif helper_mode == 'fatal-module':
            helper.write_text('#!/bin/sh\nprintf \'{"ok":false,"fatal":"missing-module"}\\n\'\nexit 2\n'); helper.chmod(0o755)
        elif helper_mode == 'poison-fatal':
            helper.write_text(
                "#!/usr/bin/env python3\nimport pathlib,sys,json\nsys.stdin.buffer.read()\n"
                + "pathlib.Path(" + repr(str(state / 'root')) + ").write_text('NP')\n"
                + "print(json.dumps({'ok':False,'fatal':'bad-request'})); sys.exit(2)\n"
            )
            helper.chmod(0o755)
        elif helper_mode == 'echo-secret':
            helper.write_text('#!/usr/bin/env python3\nimport json,sys\nsys.stdin.buffer.readline()\np=sys.stdin.buffer.read().decode()\nprint(json.dumps({"ok":False,"error":p})); sys.exit(1)\n'); helper.chmod(0o755)
        elif helper_mode == 'env':
            helper.write_text('#!/usr/bin/env python3\nimport os,sys\nsys.stdin.buffer.read()\nsys.exit(2) if "TEST_STATE" in os.environ else print("{\\"ok\\":true}")\n'); helper.chmod(0o755)
        env = os.environ.copy(); env.update({'TERM':'xterm', 'PATH':str(commands)+os.pathsep+os.defpath,
            'AVALONOS_TEST_HOOKS':'1', 'AVALONOS_TEST_NONROOT':'1', 'AVALONOS_TEST_PATH':str(commands),
            'AVALONOS_TEST_HOME':str(home), 'AVALONOS_DOCS_SRC':str(docs), 'AVALONOS_LINGER_DIR':str(base/'linger'),
            'AVALONOS_TEST_READ_ERRORS':str(transient_errors),
            'AVALONOS_USER_READY':str(base/'ready'), 'AVALONOS_GRUB_USER_CFG':str(base/'boot/user.cfg'),
            'AVALONOS_GRUB_CONFIG':str(base/'boot/grub.cfg'), 'AVALONOS_PWQUALITY_HELPER':str(helper),
            'TEST_STATE':str(state), 'TEST_FAIL':fail_command, 'TEST_POISON_COMMAND':poison_command})
        if mount_case:
            env['AVALONOS_TEST_MOUNTS'] = str(base / 'mounts')
            env['TEST_CHMOD_GRUB'] = '1'
        env.pop('AVALONOS_SIGNALS_IGNORED', None)
        if marker_failure:
            (base / 'marker-parent').write_text('fixture')
            env['AVALONOS_USER_READY'] = str(base / 'marker-parent/ready')
        if taken: env['AVALONOS_TEST_TAKEN'] = taken
        if panic_stage: env['AVALONOS_TEST_PANIC_STAGE'] = panic_stage
        if resume: env['AVALONOS_TEST_DAILY_READY']='1'
        if read_error: env['AVALONOS_TEST_READ_ERROR']='1'
        # Expected synthetic inputs travel in anonymous pipes, never argv,
        # environment values, or temporary files. The fake commands compare
        # exact stdin bytes and record only a success/failure label.
        supplied = fields or []
        indices = (None, 0, 2) if resume else (1, 3, 5)
        fds = []
        for label, index in zip(('TEST_DAILY_FD', 'TEST_ROOT_FD', 'TEST_GRUB_FD'), indices):
            reader, writer = os.pipe()
            value = supplied[index] if index is not None and index < len(supplied) else b''
            os.write(writer, value)
            os.close(writer)
            env[label] = str(reader)
            fds.append(reader)
        master, slave = pty.openpty()
        import fcntl, struct
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 30, 100, 0, 0))
        try:
            proc = subprocess.Popen([binary], stdin=slave, stdout=slave, stderr=slave,
                                    env=env, start_new_session=True, pass_fds=tuple(fds))
        finally:
            for fd in fds:
                os.close(fd)
            os.close(slave)
        screen = bytearray()
        def drain_available():
            # Read every already-queued PTY byte. An empty read or EIO means
            # the slave is gone; that is not the same as the child being
            # waitable, so the caller keeps polling waitpid.
            while True:
                readable, _, _ = select.select([master], [], [], 0)
                if not readable:
                    return
                try:
                    data = os.read(master, 65536)
                except OSError:
                    return
                if not data:
                    return
                screen.extend(data)

        def write_all(data):
            view = memoryview(data)
            while view:
                view = view[os.write(master, view):]

        def wait_until(predicate):
            # Closing the PTY slave (crossterm/ratatui leaving raw mode, or
            # process exit) raises EIO on the master. A prior wait_until
            # treated that as "check poll() once and return". Under load
            # poll() was still None, so the harness set finished=False and
            # failed, then proc.wait() reaped the already-successful child
            # (rc 0/1/78, marker and cfg already written). Never treat EIO
            # as completion; wait for waitpid or the deadline.
            deadline = time.monotonic() + wait_limit
            closed = False
            while True:
                drain_available()
                if predicate():
                    return True
                if proc.poll() is not None:
                    drain_available()
                    return predicate()
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    drain_available()
                    return predicate()
                if closed:
                    try:
                        proc.wait(timeout=min(0.1, remaining))
                    except subprocess.TimeoutExpired:
                        pass
                    continue
                readable, _, _ = select.select([master], [], [], min(0.1, remaining))
                if not readable:
                    continue
                try:
                    data = os.read(master, 65536)
                except OSError:
                    closed = True
                    continue
                if not data:
                    closed = True
                    continue
                screen.extend(data)

        # The form is drawn only after the re-exec has ignored signals and
        # entered raw terminal mode. Never send controls to the startup shell.
        prompted = wait_until(lambda: 'create your user' in screen_text(screen)
                              and 'GRUB confirm' in screen_text(screen))
        # Poison only while the child is still in the form; a late write
        # after exit cannot be the "changed NP root" the case is testing.
        if prompted and proc.poll() is None:
            if poison_on_wait: (state / 'root').write_text('NP')
            if keys == b'SIGINT':
                for _ in range(3): os.killpg(proc.pid, signal.SIGINT)
            elif keys == b'CTRL_ONLY':
                write_all(b'\x03\x04')
                os.killpg(proc.pid, signal.SIGINT)
            elif keys:
                write_all(keys)
            if fields is not None:
                write_all(b'\t'.join(fields)+b'\r')

        # Validation failures intentionally leave the form open. Wait for the
        # specific error instead of treating an arbitrary delay as completion.
        if prompted and (message or short):
            wait_until(lambda: (message or 'at least') in screen_text(screen))
        elif prompted and fields is None and not read_error:
            if keys == b'CTRL_ONLY':
                wait_until(lambda: 'ignored: create your user' in screen_text(screen))
        else:
            wait_until(lambda: proc.poll() is not None)
        finished = proc.poll() is not None
        if not finished:
            proc.kill()
        proc.wait()
        drain_available()
        restored=bool(termios.tcgetattr(master)[3] & termios.ICANON); os.close(master)
        calls=(state/'calls').read_text() if (state/'calls').exists() else ''
        ready=(base/'ready').exists(); cfg=base/'boot/user.cfg'; root=(state/'root').read_text()
        secrets=[f for f in ((fields or []) if resume else (fields or [])[1:])
                 if len(f)>=8 and (resume or not fields or f != fields[0])]
        leaked=any(secret in bytes(screen) or secret.decode() in calls for secret in secrets)
        ok=((prompted or (fields is None and finished)) and ready == expected and not leaked and 'early-marker' not in calls and (restored if finished else True) and root == root_expected)
        if helper_mode not in ('normal', 'env'): ok &= finished and proc.returncode == 78
        if helper_mode == 'timeout' and (base/'helper.pid').exists():
            try: os.kill(int((base/'helper.pid').read_text()), 0); ok = False
            except ProcessLookupError: pass
        if expected: ok &= finished and proc.returncode == 0 and cfg.is_file() and cfg.stat().st_mode & 0o777 == (0o700 if mount_case == 'vfat' else 0o600) and root == root_expected
        if message:
            ok &= message in screen_text(screen) and 'useradd ' not in calls
        if mount_case == 'xfs': ok &= finished and not cfg.exists()
        if short:
            visible = screen_text(screen)
            ok &= 'root password:' in visible and 'at least' in visible and 'useradd ' not in calls
        if read_error: ok &= finished and proc.returncode == 1
        if marker_failure: ok &= finished and proc.returncode == 1 and cfg.is_file()
        if poison_on_wait or poison_command or helper_mode == 'poison-fatal':
            locked = calls.rfind('passwd -l root')
            verified = calls.rfind('passwd -S -- root')
            ok &= finished and locked >= 0 and verified > locked and root == 'L'
        if panic_stage:
            ok &= finished and proc.returncode != 0 and b'unexpected error' in screen
            if panic_stage == 'user': ok &= 'userdel -r -- avalonqa' in calls
            if panic_stage == 'root': ok &= 'passwd -l root' in calls and root == 'L'
            if panic_stage == 'grub': ok &= not cfg.exists()
        if fail_command in ('grub2-mkpasswd-pbkdf2', 'grub2-mkconfig', 'bad-hash', 'duplicate-hash'): ok &= not cfg.exists() and finished
        if stale_grub: ok &= (base/'efi/user.cfg').read_text() == 'unmanaged' and not list((base/'boot').glob('.user.cfg-*'))
        if fail_command in ('useradd', 'chage', 'daily-chpasswd'): ok &= 'userdel -r -- avalonqa' in calls
        if fail_command == 'passwd-lock': ok &= finished and 'grub2-mkpasswd-pbkdf2' not in calls and 'passwd -S -- root' in calls
        if fail_command == 'passwd-status': ok &= finished and proc.returncode == 1 and 'passwd -l root' in calls
        if fail_command == 'useradd9': ok &= 'userdel ' not in calls
        if fail_command in ('chpasswd', 'root-np'):
            locked = calls.rfind('passwd -l root')
            verified = calls.rfind('passwd -S -- root')
            ok &= locked >= 0 and verified > locked and root == 'L'
        if expected:
            ordered=['useradd ', 'chpasswd ', 'passwd -l root', 'grub2-' + 'mkpasswd-' + 'pbkdf2'] if not resume and root_expected == 'L' else []
            positions=[calls.find(item) for item in ordered]
            ok &= not ordered or (all(pos >= 0 for pos in positions) and positions == sorted(positions))
            ok &= cfg.is_file() and cfg.read_text() == 'GRUB2_' + 'PASSWORD=' + 'grub.pbkdf2.sha512.10000.ABCD.1234\n'
            ok &= 'stdin-invalid' not in calls and 'signal-disposition-invalid' not in calls and 'grub-stdin-session-ok' in calls
            ok &= 'nm-online -t 90' in calls and 'dnf -y --setopt=install_weak_deps=False upgrade' in calls and 'systemctl reboot' in calls
            if not resume and home_case not in ('kanshi_symlink', 'config_symlink'):
                ok &= (home / '.config/kanshi').is_dir() and (home / '.config/kanshi').stat().st_mode & 0o777 == 0o700
            if resume: ok &= 'useradd ' not in calls and b'already created' in screen
            if not resume:
                ok &= 'stdin-user-ok' in calls
                ok &= 'useradd -m -s /bin/bash -G wheel,video,input,render -- avalonqa' in calls
                ok &= 'chage -m 1 -- avalonqa' in calls
            if root_expected == 'P':
                lock_at = calls.find('passwd -l root')
                change_at = calls.find('chpasswd -c YESCRYPT')
                ok &= 'stdin-root-ok' in calls and 0 <= lock_at < change_at
        if home_case == 'copy':
            dest = home / 'AvalonOS-Docs'
            ok &= (dest / 'Welcome.md').is_file() and (dest / 'Welcome.md').read_text() == 'fixture\n' and (dest / '.obsidian/app.json').is_file()
            ok &= (dest / 'inner-link').is_symlink() and (dest / 'Welcome.md').is_file() and (dest / 'Welcome.md').stat().st_uid == os.geteuid() and (dest / 'Welcome.md').stat().st_gid == os.getegid()
        if home_case == 'source_symlink': ok &= not (home / 'AvalonOS-Docs').exists()
        if home_case == 'dest_existing': ok &= (home / 'AvalonOS-Docs/marker').read_text() == 'keep'
        if home_case == 'dest_symlink': ok &= (home / 'AvalonOS-Docs').is_symlink() and not (outside / 'Welcome.md').exists()
        if home_case == 'kanshi_symlink': ok &= (home / '.config/kanshi').is_symlink() and not (outside / 'kanshi').exists()
        if home_case == 'config_symlink': ok &= (home / '.config').is_symlink() and not (outside / 'kanshi').exists()
        if home_case == 'kanshi_existing': ok &= (home / '.config/kanshi').stat().st_mode & 0o777 == 0o700
        if home_case == 'hardening':
            ok &= (home / '.fixture').stat().st_mode & 0o777 == 0o740
            ok &= (home / '.fixture-dir').stat().st_mode & 0o777 == 0o700
            ok &= (home / '.fixture-link').is_symlink() and outside.stat().st_mode & 0o777 == 0o755
        report(name, ok)
        return {'ok': ok, 'ready': ready, 'calls': calls, 'root': root}


if not Path(binary).is_file():
    print('FAIL Rust binary missing: '+binary); print('0 pass / 1 fail'); sys.exit(1)
# Name validation is unchanged by 0.3.0. Both implementations consume the
# same fixture expectations; the Rust half runs with cargo test.
fixture_test = root / 'testing/offline/make-user-reference-fixtures.py'
fixture_result = subprocess.run([sys.executable, str(fixture_test)], stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, timeout=100 * wait_scale,
                                env={**os.environ, 'PYTHONDONTWRITEBYTECODE': '1'})
report('shared daily-name fixtures against Python', fixture_result.returncode == 0)
if Path(binary).open('rb').read(4) != b'\x7fELF':
    reference = root / 'overlay/usr/bin/avalonos-make-user'
    if not Path(binary).samefile(reference):
        print('FAIL selected non-ELF program is not the known Python reference'); print('0 pass / 1 fail'); sys.exit(1)
    # These reference tests stub privileged operations and must never print their
    # captured terminal streams or synthetic credential values to gate logs.
    for script in ('firstboot-secrets-test.py', 'mu-test.py', 'ctrlc-test.py'):
        try:
            result = subprocess.run([sys.executable, str(root / 'testing/offline' / script)],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    env={**os.environ, 'PYTHONDONTWRITEBYTECODE': '1'}, timeout=120 * wait_scale)
            report('Python reference ' + script, result.returncode == 0)
        except subprocess.TimeoutExpired:
            report('Python reference ' + script, False)
    if negative:
        # Deliberately expect the successful last reference run to have failed.
        detected = failed == 0 and result.returncode != 1
        report('reference negative control detected', detected)
        print(f'{passed} pass / {failed} fail')
        sys.exit(0 if detected and failed == 0 else 1)
    print(f'{passed} pass / {failed} fail')
    sys.exit(1 if failed else 0)
if not negative:
    with tempfile.TemporaryDirectory(prefix='aos-mu-nontty-') as tmp:
        base = Path(tmp)
        marker = base / 'ready'
        state = base / 'state'
        state.mkdir()
        root_status = state / 'root'
        fake_bin = base / 'bin'
        fake_bin.mkdir()
        passwd = fake_bin / 'passwd'
        passwd.write_text("#!/bin/sh\ncase \"$1\" in\n"
                          "-S) printf 'root %s\\n' \"$(cat \"$TEST_STATE/root\")\";;\n"
                          "-l) printf L > \"$TEST_STATE/root\";;\nesac\n")
        passwd.chmod(0o755)
        env = os.environ.copy()
        env.update({'AVALONOS_TEST_HOOKS': '1', 'AVALONOS_TEST_NONROOT': '1',
                    'AVALONOS_TEST_PATH': str(fake_bin), 'TEST_STATE': str(state),
                    'AVALONOS_USER_READY': str(marker)})
        env.pop('AVALONOS_SIGNALS_IGNORED', None)
        root_status.write_text('NP')
        result = subprocess.run([binary], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, env=env, timeout=wait_limit)
        report('real TTY required and NP root locked', result.returncode == 1 and
               b'need a real TTY' in result.stderr and root_status.read_text() == 'L')
        marker.touch()
        root_status.write_text('NP')
        result = subprocess.run([binary], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, env=env, timeout=wait_limit)
        report('completion marker suppresses rerun and NP root locked',
               result.returncode == 0 and not result.stdout and root_status.read_text() == 'L')

secret = b'Aa7!' + os.urandom(8).hex().encode()
daily = b'Da7!' + os.urandom(5).hex().encode()
full = [b'avalonqa', daily, daily, b'', b'', secret, secret]
if negative:
    negative = False
    run_case('root policy baseline', [b'avalonqa',daily,daily,b'Ab3!xyZ8',b'Ab3!xyZ8',secret,secret], expected=False, short=True)
    if failed:
        print('FAIL negative control baseline failed')
        sys.exit(1)
    negative = True
    result = run_case('root policy negative control', [b'avalonqa',daily,daily,b'Ab3!xyZ8',b'Ab3!xyZ8',secret,secret], expected=False, short=True)
    print(f'{passed} pass / {failed} fail')
    sys.exit(0 if failed == 1 and result['ready'] and 'useradd ' in result['calls'] else 1)
run_case('C0 baseline, empty root locked', full)
run_case('C1 Ctrl-C ignored', full, keys=b'\x03\x03')
run_case('C2 Ctrl-D mid-username', [b'alonqa',daily,daily,b'',b'',secret,secret], keys=b'av\x04')
run_case('C3 Ctrl-\\ and Ctrl-Z ignored', full, keys=b'\x1c\x1a')
run_case('C4 SIGINT ignored', full, keys=b'SIGINT')
run_case('C5 transient input interruptions recover', full, keys=b'\x03', transient_errors=2)
run_case('C6 controls alone wait', None, keys=b'CTRL_ONLY', expected=False, initial_root='NP')
run_case('C7 read errors bounded', None, expected=False, read_error=True)
run_case('read failure repairs changed NP root', None, expected=False, read_error=True, poison_on_wait=True)
run_case('resume with empty root', [b'',b'',secret,secret], resume=True)
run_case('resume locks initial NP root', [b'',b'',secret,secret], resume=True, initial_root='NP')
run_case('resume empty root locks existing password', [b'',b'',secret,secret], resume=True, initial_root='P')
run_case('short root rejected', [b'avalonqa',daily,daily,b'Ab3!xyZ8',b'Ab3!xyZ8',secret,secret], expected=False, short=True)
run_case('daily confirm mismatch', [b'avalonqa',daily,daily+b'x',b'',b'',secret,secret], expected=False, message='confirm: passwords do not match')
run_case('root confirm mismatch', [b'avalonqa',daily,daily,secret,secret+b'x',secret,secret], expected=False, message='root confirm: passwords do not match')
run_case('GRUB confirm mismatch', [b'avalonqa',daily,daily,b'',b'',secret,secret+b'x'], expected=False, message='GRUB confirm: passwords do not match')
run_case('empty root with nonempty confirm rejected', [b'avalonqa',daily,daily,b'',secret,secret,secret], expected=False, message='root confirm: passwords do not match')
run_case('daily password minimum', [b'avalonqa',b'1234567',b'1234567',b'',b'',secret,secret], expected=False, message='password: password must be at least 8 characters')
run_case('reserved username', [b'root',daily,daily,b'',b'',secret,secret], expected=False, message='username: that name is reserved')
run_case('daily password equals username', [b'avalonqa',b'avalonqa',b'avalonqa',b'',b'',secret,secret], expected=False, message='password: password must not be the username')
run_case('username already exists', full, expected=False, message='username: that user already exists', taken='avalonqa')
run_case('invalid username', [b'-bad',daily,daily,b'',b'',secret,secret], expected=False, message='username: use a-z')
daily_eight = b'Qa7!' + os.urandom(2).hex().encode()
run_case('daily eight-character password accepted', [b'avalonqa',daily_eight,daily_eight,b'',b'',secret,secret])
run_case('short GRUB rejected by policy', [b'avalonqa',daily,daily,b'',b'',b'Ab3!xyZ8',b'Ab3!xyZ8'], expected=False, message='GRUB password: password must be at least')
run_case('empty GRUB rejected', [b'avalonqa',daily,daily,b'',b'',b'',b''], expected=False, message='GRUB password: enter a password')
run_case('GRUB policy minlen accepted', [b'avalonqa',daily,daily,b'',b'',b'X'*policy_minlen,b'X'*policy_minlen])
run_case('GRUB policy one below minlen rejected', [b'avalonqa',daily,daily,b'',b'',b'X'*(policy_minlen-1),b'X'*(policy_minlen-1)], expected=False, message='GRUB password: password must be at least')
run_case('GRUB failure cleanup', full, expected=False, fail_command='grub2-mkpasswd-pbkdf2', stale_grub=True)
for failure in ('grub2-mkconfig', 'bad-hash', 'duplicate-hash'):
    run_case('GRUB failure cleanup '+failure, full, expected=False, fail_command=failure, stale_grub=True)
run_case('GRUB failure keeps root password', [secret,secret,secret,secret], resume=True, expected=False, fail_command='grub2-mkpasswd-pbkdf2', root_expected='P')
run_case('panic rolls back user', full, expected=False, panic_stage='user')
run_case('panic repairs changed NP root', full, expected=False, panic_stage='user', poison_command='useradd')
run_case('root NP after GRUB blocks marker for password request', [secret,secret,secret,secret], resume=True, expected=False, poison_command='grub2-mkpasswd-pbkdf2')
run_case('root NP after GRUB relocked for empty root', full, poison_command='grub2-mkpasswd-pbkdf2')
run_case('panic relocks root', [secret,secret,secret,secret], resume=True, expected=False, panic_stage='root')
run_case('panic clears GRUB', full, expected=False, panic_stage='grub')
run_case('daily chpasswd failure rolls back', full, expected=False, fail_command='daily-chpasswd')
run_case('marker failure leaves root safe', full, expected=False, marker_failure=True)
run_case('failed root lock does not continue', full, expected=False, fail_command='passwd-lock')
run_case('upgrade failure still reboots', full, fail_command='dnf')
run_case('upgrade NP repaired for locked root', full, poison_command='dnf')
run_case('upgrade NP blocks completion for root password', [b'avalonqa',daily,daily,secret,secret,secret,secret], expected=False, poison_command='dnf')
run_case('chage failure rolls back', full, expected=False, fail_command='chage')
run_case('useradd failure rolls back', full, expected=False, fail_command='useradd')
run_case('name taken is not removed', full, expected=False, fail_command='useradd9')
run_case('NP root locked at startup', None, expected=False, initial_root='NP')
run_case('unknown root status is locked', None, expected=False, initial_root='?')
run_case('unreadable root status triggers lock and abort', None, expected=False, initial_root='NP', fail_command='passwd-status')
run_case('vfat ignores 0700 mode', full, mount_case='vfat')
run_case('xfs rejects 0700 mode', full, expected=False, mount_case='xfs')
run_case('root password set', [b'avalonqa',daily,daily,secret,secret,secret,secret], root_expected='P')
run_case('root NP status relocks', [secret,secret,secret,secret], resume=True, expected=False, fail_command='root-np')
run_case('root failure relocks', [secret,secret,secret,secret], resume=True, expected=False, fail_command='chpasswd')
for home_case in ('copy', 'source_symlink', 'dest_existing', 'dest_symlink', 'kanshi_symlink', 'config_symlink', 'kanshi_existing', 'hardening'):
    run_case('home '+home_case, full, home_case=home_case)
run_case('helper failure repairs NP root on resume', [secret,secret,secret,secret], resume=True, expected=False, helper_mode='poison-fatal')
run_case('helper failure retains usable root on resume', [secret,secret,secret,secret], resume=True, expected=False, helper_mode='missing', initial_root='P', root_expected='P')
run_case('helper environment cleared', full, helper_mode='env')
for mode in ('missing', 'malformed', 'oversize', 'timeout', 'fatal-module', 'echo-secret'):
    run_case('helper '+mode+' fails closed', full, expected=False, helper_mode=mode)
print(f'{passed} pass / {failed} fail')
sys.exit(1 if failed else 0)
