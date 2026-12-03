#!/usr/bin/env python3
"""Regression tests for DNF section creation and pidfd signal failure."""
import io
import os
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[2]
cis = (root / 'overlay/usr/libexec/avalonos/cis-apply').read_text()
function = cis[cis.index('ensure_dnf_conf() {'):cis.index('\n# --- login.defs ---')]
with tempfile.TemporaryDirectory() as temp:
    directory = Path(temp) / 'dnf'
    directory.mkdir()
    conf = directory / 'dnf.conf'
    script = function.replace('/etc/dnf', str(directory))
    for original in ('', '[other]\ngpgcheck=1\ninstall_weak_deps=0\n',
                     '[main]\ngpgcheck=0\n[other]\ninstall_weak_deps=0\n'):
        conf.write_text(original)
        subprocess.run(['bash', '-c', 'set -e\nlog() { :; }\n' + script + '\nensure_dnf_conf'], check=True)
        result = conf.read_text()
        section = result.split('[main]\n', 1)[1].split('\n[', 1)[0]
        assert 'gpgcheck=1' in section.splitlines(), result
        assert 'install_weak_deps=0' in section.splitlines(), result
        before = result
        subprocess.run(['bash', '-c', 'set -e\nlog() { :; }\n' + script + '\nensure_dnf_conf'], check=True)
        assert conf.read_text() == before
print('ok DNF main section and idempotence')

shell = (root / 'overlay/usr/bin/avalonos-toggle').read_text()
python = shell.split("python3 - \"$pid\" \"$key\" <<'PY' || return 1\n", 1)[1].split('\nPY\n', 1)[0]
prefix = '''import builtins, io, os, signal, sys
sys.argv = ['test', '123', 'l:456']
os.pidfd_open = lambda pid: 42
builtins.open = lambda *args: io.StringIO('123 (x) S ' + '0 ' * 18 + '456')
def fail(*args): raise OSError('pidfd signal failed')
signal.pidfd_send_signal = fail
def forbidden(*args): raise AssertionError('unsafe PID signal')
os.kill = forbidden
'''
result = subprocess.run(['python3', '-c', prefix + python])
assert result.returncode == 1, result.returncode
print('ok pidfd failure does not signal numeric PID')
assert 'kill "$child"' not in shell
assert 'term_ours "$child" "$started"' in shell
print('ok child cleanup uses checked signaling')
