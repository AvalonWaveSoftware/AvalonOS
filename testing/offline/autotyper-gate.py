#!/usr/bin/env python3
"""Exercise the daemon in isolation; requires Linux root with SYS_PTRACE.

Exits 77 (SKIP) when /proc/<pid>/mem is unreadable (QA-L4: unprivileged
containers typically lack CAP_SYS_PTRACE). Set nothing to force a fail.
"""
import argparse
import os
import pathlib
import pwd
import secrets
import signal
import subprocess
import sys
import tempfile
import time

parser = argparse.ArgumentParser()
parser.add_argument('--bin', required=True)
parser.add_argument('--negative-control', action='store_true')
args = parser.parse_args()
binary = pathlib.Path(args.bin).resolve()
if args.negative_control:
    binary = pathlib.Path(__file__).resolve().parent / 'fixtures/autotyper-bad/avalonos-autotyper'
if os.geteuid() != 0 or not binary.is_file():
    parser.error('requires root and an existing binary')

letters = dict(zip('qwertyuiopasdfghjklzxcvbnm', [16,17,18,19,20,21,22,23,24,25,30,31,32,33,34,35,36,37,38,44,45,46,47,48,49,50]))
digits = dict(zip('1234567890', range(2, 12)))
def expected(text):
    result = []
    for ch in text:
        code = letters[ch.lower()] if ch.isalpha() else digits[ch] if ch.isdigit() else 12
        if ch.isupper(): result.append('press 42')
        result += [f'press {code}', f'release {code}']
        if ch.isupper(): result.append('release 42')
    return result

def memory_contains(pid, needle):
    # Read each accessible mapping in chunks, retaining overlap at boundaries.
    read_any = False
    with open(f'/proc/{pid}/maps', encoding='ascii') as maps, open(f'/proc/{pid}/mem', 'rb', buffering=0) as mem:
        for line in maps:
            fields = line.split()
            if 'r' not in fields[1] or '[vvar' in line or '[vsyscall]' in line:
                continue
            start, end = (int(x, 16) for x in fields[0].split('-'))
            overlap = b''
            while start < end:
                size = min(end - start, 1024 * 1024)
                try:
                    mem.seek(start); chunk = mem.read(size)
                except OSError:
                    break
                if not chunk: break
                read_any = True
                if needle in overlap + chunk: return True
                overlap = (overlap + chunk)[-(len(needle)-1):]
                start += len(chunk)
    if not read_any: raise RuntimeError('no readable daemon memory')
    return False

def memory_readable(pid):
    """True when at least one mapping in /proc/<pid>/mem can be read (needs SYS_PTRACE)."""
    try:
        with open(f'/proc/{pid}/maps', encoding='ascii') as maps, open(f'/proc/{pid}/mem', 'rb', buffering=0) as mem:
            for line in maps:
                fields = line.split()
                if 'r' not in fields[1] or '[vvar' in line or '[vsyscall]' in line:
                    continue
                start, end = (int(x, 16) for x in fields[0].split('-'))
                if end <= start:
                    continue
                try:
                    mem.seek(start)
                    if mem.read(min(end - start, 64)):
                        return True
                except OSError:
                    continue
    except OSError:
        return False
    return False

results = {}
def check(name, condition):
    results[name] = bool(condition)
    print(('PASS' if condition else 'FAIL') + ': ' + name, flush=True)

user = pwd.getpwnam('nobody')
canary = 'AVTCANARY-' + secrets.token_hex(12)
with tempfile.TemporaryDirectory(prefix='autotyper-gate-') as directory:
    root = pathlib.Path(directory)
    os.chown(root, user.pw_uid, user.pw_gid); root.chmod(0o700)
    (root/'canary').write_text(canary)
    os.chown(root/'canary', user.pw_uid, user.pw_gid)
    watcher = root/'wl-paste'
    watcher.write_text('''#!/usr/bin/env python3
import os, pathlib, subprocess, sys, time
args = sys.argv[1:]
if '--watch' not in args: sys.exit(2)
cmd = args[args.index('--watch')+1:]
with open(os.environ['CANARY_FILE'], 'rb') as source:
    subprocess.run(cmd, stdin=source, check=True)
while True: time.sleep(60)
''')
    watcher.chmod(0o755)
    copy = root/'wl-copy'
    copy.write_text('#!/bin/sh\ntouch "$COPY_CALLED"\n'); copy.chmod(0o755)
    env = dict(os.environ, XDG_RUNTIME_DIR=str(root), WAYLAND_DISPLAY='test',
               AVALONOS_AUTOTYPER_TEST_HOOKS='1', AVALONOS_AUTOTYPER_TEST_SINK=str(root/'sink'),
               AVALONOS_AUTOTYPER_WL_PASTE=str(watcher), CANARY_FILE=str(root/'canary'),
               COPY_CALLED=str(root/'copy-called'), PATH=str(root)+':'+os.environ['PATH'])
    def demote():
        os.setgroups([]); os.setgid(user.pw_gid); os.setuid(user.pw_uid)
    def call(command):
        return subprocess.run([str(binary), command], env=env, preexec_fn=demote,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
    def events():
        p = root/'sink'
        return p.read_text().splitlines() if p.exists() else []
    def wait_until(target):
        time.sleep(max(0, target-time.monotonic()))
    daemon = None
    try:
        with open(root/'stderr', 'wb') as err, open(root/'helper-output', 'wb') as output:
            daemon = subprocess.Popen([str(binary), 'daemon'], env=env, preexec_fn=demote,
                                      stdout=output, stderr=err, start_new_session=True)
            start = time.monotonic()
            wait_until(start+2)
            first = call('type')
            time.sleep(2)
            wanted = expected(canary)
            check('initial typing', first.returncode == 0 and events() == wanted)
            # QA-L4: without SYS_PTRACE the positive control cannot run; skip
            # rather than FAIL so an unprivileged container is not a false fail.
            if not memory_readable(daemon.pid):
                print('SKIP: autotyper-gate needs SYS_PTRACE (readable /proc/<pid>/mem)')
                raise SystemExit(77)
            try: present = memory_contains(daemon.pid, canary.encode())
            except (OSError, RuntimeError): present = False
            check('memory scan positive control', present)
            wait_until(start+27)
            second = call('type'); time.sleep(2)
            check('not cleared early', second.returncode == 0 and events() == wanted*2)
            wait_until(start+32)
            before = events(); third = call('type'); time.sleep(1)
            check('expired typing', third.returncode == 0 and events() == before)
            try: absent = not memory_contains(daemon.pid, canary.encode())
            except (OSError, RuntimeError): absent = False
            check('expired memory clear', present and absent)
            status = call('status')
            check('still running', status.returncode == 0 and status.stdout.strip() == b'running')
            logs = (root/'stderr').read_bytes() + (root/'helper-output').read_bytes()
            journal = subprocess.run(['journalctl', '--user', '--no-pager', '--since', '-2 minutes', '-u', 'avalonos-autotyper.service'], env=env, preexec_fn=demote, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5) if pathlib.Path('/usr/bin/journalctl').exists() else None
            if journal and journal.returncode == 0: logs += journal.stdout
            check('no capture in logs', not any(canary[i:i+8].encode() in logs for i in range(len(canary)-7)))
            check('clipboard never written', not (root/'copy-called').exists())
    except (OSError, subprocess.SubprocessError) as exc:
        print('FAIL: gate execution:', type(exc).__name__, file=sys.stderr)
        results['execution'] = False
    finally:
        if daemon:
            try: os.killpg(daemon.pid, signal.SIGTERM)
            except ProcessLookupError: pass
            try: daemon.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(daemon.pid, signal.SIGKILL); daemon.wait()
if args.negative_control:
    required = {'expired typing', 'expired memory clear', 'no capture in logs'}
    ok = required <= results.keys() and all(not results[k] for k in required) and all(v for k, v in results.items() if k not in required)
    print(('PASS' if ok else 'FAIL') + ': negative control detected expected failures')
else:
    ok = len(results) == 8 and all(results.values())
sys.exit(0 if ok else 1)
