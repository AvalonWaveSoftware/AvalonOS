#!/usr/bin/env python3
"""Compare pure backend functions with the Python implementation."""
import json
import os
import pathlib
import subprocess
import sys
from dataclasses import asdict
from unittest.mock import patch

root = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(root / 'overlay/usr/share/avalonos-update-center'))
from avalonos_update_center import palette, restart, sanitize  # noqa: E402

def resolve_binary():
    name = 'uc-parity'
    bin_dir = os.environ.get('AVALONOS_RS_BIN_DIR')
    if bin_dir:
        return pathlib.Path(bin_dir) / name
    return root / 'rust/target/release' / name


binary = resolve_binary()
cases = json.loads((root / 'testing/offline/fixtures/rust-parity/update-center/cases.json').read_text())
negative = sys.argv[1:] == ['--negative-control']
passed = failed = 0
for i, case in enumerate(cases):
    op = case['op']
    if op == 'strip_controls':
        expected = sanitize.strip_controls(case['value'])
    elif op == 'sanitize_text':
        expected = sanitize.sanitize_text(case['value'], case['keep_newlines'])
    elif op == 'summary':
        expected = sanitize.rpm_summary_text(case['updates'], case['security'], case['selected'], case['advisory_error'])
    elif op == 'palette':
        case['path'] = str(root / 'overlay/usr/share/AvalonOS/palette.env')
        expected = {'ok': palette.load_palette(case['path'])}
    elif op == 'restart':
        result = subprocess.CompletedProcess([], case['rc'], case['stdout'], '')
        with patch.object(restart.subprocess, 'run', return_value=result):
            expected = asdict(restart.check_restart())
        expected['reasons'] = list(expected['reasons'])
    else:
        raise ValueError('Unknown fixture operation: ' + op)
    if negative and i == 0:
        expected = '__deliberately_incorrect__'
    try:
        cp = subprocess.run([str(binary)], input=json.dumps(case), text=True,
                            capture_output=True, check=True, timeout=30)
        actual = json.loads(cp.stdout)
        ok = actual == expected
    except (OSError, ValueError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        print(f'ERROR {i}: {exc}')
        ok = False
    print(f'{"PASS" if ok else "FAIL"} {i}: {op}')
    passed += int(ok)
    failed += int(not ok)
print(f'{passed} pass / {failed} fail')
sys.exit(bool(failed))
