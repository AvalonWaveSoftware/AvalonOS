#!/usr/bin/env python3
"""Exercise generated rules with unsafe filenames and escaped mount paths."""
import os
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[2]
script = (root / 'overlay/usr/libexec/avalonos/avalonos-audit-refresh').read_text()
with tempfile.TemporaryDirectory() as temp:
    base = Path(temp)
    mount = base / 'mount space'
    mount.mkdir()
    for name in ('normal', 'space name', 'newline\nname'):
        path = mount / name
        path.touch()
    mounts = base / 'mounts'
    mounts.write_text('dev ' + str(mount).replace(' ', r'\040') + ' ext4 rw 0 0\n')
    output = base / 'rules'
    fixed = base / 'fixed'
    script = script.replace('/proc/mounts', str(mounts)).replace('/etc/audit/rules.d/30-privileged-generated.rules', str(output)).replace('/etc/audit/rules.d/30-privileged-fixed.rules', str(fixed)).replace('install -d -m 0750 /etc/audit/rules.d', ':')
    # A mount path containing a space is itself unsafe for audit rules. Use a
    # symlinked root to separately verify decoding and safe rule generation.
    bindir = base / 'bin'
    bindir.mkdir()
    (bindir / 'find').write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$FIND_ARGS"\nbase=$1\nprintf "%s\\0" "$base/normal" "$base/space name" "$base/newline\nname"\n')
    (bindir / 'find').chmod(0o755)
    env = dict(os.environ, PATH=str(bindir) + ':' + os.environ['PATH'], FIND_ARGS=str(base / 'args'))
    decoded = subprocess.run(['bash', '-c', script], env=env, capture_output=True, text=True, check=True)
    assert 'skipping unsafe path' in decoded.stderr
    assert '-F path=' not in output.read_text()
    safe = base / 'safe'
    mount.rename(safe)
    mounts.write_text('dev ' + str(safe) + ' ext4 rw 0 0\n')
    result = subprocess.run(['bash', '-c', script], env=env, capture_output=True, text=True, check=True)
    rules = output.read_text()
    assert '-F path=' + str(safe / 'normal') + ' ' in rules
    assert 'space name' not in rules and 'newline' not in rules
    assert result.stderr.count('skipping unsafe path') == 2
    assert '-print0' in (base / 'args').read_text().splitlines()
print('ok audit paths and mount decoding')
