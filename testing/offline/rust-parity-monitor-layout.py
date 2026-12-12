#!/usr/bin/env python3
"""Compare the Python reference and the Rust parity executable offline."""
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
FIX = Path(__file__).parent / 'fixtures/rust-parity/monitor-layout'
loader = importlib.machinery.SourceFileLoader('layout_reference', str(ROOT / 'overlay/usr/share/AvalonOS/monitor-layout'))
spec = importlib.util.spec_from_loader(loader.name, loader)
layout = importlib.util.module_from_spec(spec)
loader.exec_module(layout)
BIN = Path(os.environ.get('AVALONOS_RS_BIN_DIR', ROOT / 'rust/target/release')) / 'monitor-layout-parity'
negative = '--negative-control' in sys.argv[1:]

sample = json.loads((FIX / 'sample.json').read_text())
disabled = json.loads((FIX / 'disabled.json').read_text())
outs = layout.parse_outputs(sample)
cases = []
def add(fn, *args, **kwargs):
    cases.append({'fn': fn, 'args': args, 'kwargs': kwargs})
for name in ('niri_bin', 'kanshictl_bin', 'kanshi_config_path'):
    add(name)
for f in sorted(FIX.glob('niri-json-*.json')):
    add('parse_outputs', json.loads(f.read_text()))
for f in sorted(FIX.glob('niri-text-*.txt')):
    add('parse_outputs_text', f.read_text())
for f in sorted(FIX.glob('kanshi-*.txt')):
    add('merge_kanshi_config', f.read_text(), 'docked', 'profile docked {\n output replacement enable\n}\n')
    add('validate_kanshi_config', f.read_text())
for blob in (sample, {'DP-1': disabled}, {}, '[]', '{', {'x': 'nope'}, {'x': {'logical': 'bad'}}, {'x': {'logical': {}}}, {'x': {'modes': 'bad'}}, {'x': {'modes': ['bad'], 'current_mode': 0}}, {'x': {'modes': ['unused', {'width': 5}], 'current_mode': True}}, {'x': {'modes': [{'extra': 42}]}}, {str(i): {} for i in range(65)}, ' ' * 1000001):
    add('parse_outputs', blob)
for file in sorted(FIX.glob('embedded-*.txt')):
    text = file.read_text()
    if 'Output "' in text:
        add('parse_outputs_text', text)
    if 'profile ' in text:
        add('merge_kanshi_config', text, 'test', 'profile test {\n}\n')
        add('validate_kanshi_config', text)
add('parse_outputs_text', 'Output "Dell - Panel - 1" (DP-1)\n  Logical poſition: ١, ２\n  Logical size: ١٩٢٠x١٠٨٠\n  Scale: 1\n  Available modes:\n    ١٩٢٠x١٠٨٠@60.000 (current)\n')
for byte_blob in (list(b'{}'), [255], [120] * 1000001):
    add('parse_outputs_bytes', byte_blob)
for text in ('', 'Output bad', 'x' * 1000001, None, 42):
    add('parse_outputs_text', text)
for t in list(layout._NIRI_TO_KANSHI_TRANSFORM) + ['Normal', 'Flipped90', 'sideways', '', '   ', '\u001cnormal\u001f', 'ﬂipped', '90° counter-clockwiſe', 'x\u200by', 'x\u00a0y', 'x\ue000y', 'x\U000e0001y', None, 42, True]:
    add('kanshi_transform', t)
for n in (0, 59994, 60000, -1):
    add('hz_from_millihertz', n)
for kanshi in (False, True):
    add('format_mode', {'width': 1920, 'height': 1080, 'refresh_rate': 59994}, kanshi=kanshi)
for mode in ({'width': 1920}, {'width': 'bad', 'height': 1080, 'refresh_rate': 60000}, {'width': None, 'height': 1080, 'refresh_rate': 60000}):
    add('format_mode', mode)
for name, action, args in [('eDP-1','off',()), ('eDP-1','on',()), ('HDMI-A-1','mode',('1920x1080@59.994',)), ('eDP-1','scale',('auto',)), ('eDP-1','transform',('Flipped90',)), ('eDP-1','position',('-1920','-100')), ('eDP-1','position',('auto',)), ('-evil','on',()), ('eDP-1','zoom',()), ('eDP-1','position',('1.5','0'))]:
    add('apply_argv', name, action, *args)
# Python accepts arbitrary-size, Unicode decimal and underscore-formatted positions.
for position in [('9' * 100, '-1_000'), ('１２３', '٤٢'), ('1__2', '0')]:
    add('apply_argv', 'eDP-1', 'position', *position)
for coordinate in ('١٢٣', '1_000', '1__0'):
    dynamic = json.loads(json.dumps(sample))
    dynamic['eDP-1']['logical']['x'] = coordinate
    add('parse_outputs', dynamic)
for scale in ('١.٢٥', '1_0.5', '1__0'):
    dynamic = json.loads(json.dumps(sample))
    dynamic['eDP-1']['logical']['scale'] = scale
    add('parse_outputs', dynamic)
add('enabled_names', outs)
add('can_turn_off', 'eDP-1', outs)
add('default_profile_name', outs)
add('default_profile_name', [{'name': ' / '}])
add('default_profile_name', [{'name': 'a' * 100}])
add('output_criteria', outs[0])
for value in (42, True, ['Maker', 42], {'vendor': 'Acme'}):
    add('output_criteria', {'name': 'DP-1', 'make': value, 'model': 'Panel', 'serial': 1})
for c in ('\n', '\t', '\r', '\x85', '\0'):
    o = dict(outs[0], make='bad'+c)
    add('output_criteria', o)
    raw = {'DP-1': dict(disabled, make='bad'+c)}
    add('parse_outputs', raw)
for value in (42, True, ['Maker', 42], {'vendor': 'Acme'}):
    raw = {'DP-1': dict(disabled, make=value, model='Panel', serial='1')}
    add('parse_outputs', raw)
add('kanshi_profile_body', 'test', outs)
add('kanshi_profile_body', 'test', [dict(outs[0], current_mode={})])
for scale in (1.23456, 0.0000123456, 99999.0, 1.999999999, -0.0, 9.9995, 9.9994, 0.000099995, 9999.5, 999.95, 1.2345, 10000.0):
    scaled = [dict(outs[0], scale=scale)]
    add('kanshi_profile_body', 'test', scaled)
add('kanshi_profile_body', 'test', [dict(outs[0], transform='FlippedNinety')])
bad_transform = json.loads((FIX / 'niri-json-Normal.json').read_text())
bad_transform['DP-1']['logical']['transform'] = 'Rotate90'
add('parse_outputs', bad_transform)
add('parse_outputs_text', (FIX / 'niri-text-00.txt').read_text().replace('Transform: normal', 'Transform: clockwise 90'))
add('kanshi_profile_body', 'bad name', outs)
add('kanshi_profile_body', 'test', [])
# Paths are supplied separately below so both implementations start with the same file.
add('write_kanshi_profile', 'test', outs, path='PLACEHOLDER')
for scenario in ('symlink', 'dangling'):
    cases.append({'fn': 'write_kanshi_profile', 'args': ('test', outs), 'kwargs': {'path': 'PLACEHOLDER'}, 'scenario': scenario})
for text in ('', 'profile x {\n', '}', 'include "bad\n', '\0', '# comment\ninclude "other"\nprofile other {\n}\n'):
    add('validate_kanshi_config', text)
    add('merge_kanshi_config', text, 'test', 'profile test {\n}\n')

def python_result(case):
    try:
        kwargs = dict(case['kwargs'])
        if case['fn'] == 'write_kanshi_profile':
            kwargs['path'] = Path(kwargs['path'])
        if case['fn'] == 'parse_outputs_bytes':
            result = layout.parse_outputs(bytes(case['args'][0]))
        else:
            result = getattr(layout, case['fn'])(*case['args'], **kwargs)
        if case['fn'] == 'kanshi_config_path':
            result = str(result)
        if case['fn'] == 'write_kanshi_profile':
            result = {'text': result.read_text(), 'mode': format(result.stat().st_mode & 0o777, 'o')}
        return {'ok': result}
    except (layout.LayoutError, KeyError, TypeError, ValueError, OverflowError) as exc:
        return {'err': str(exc)}

passed = failed = 0
mutation_detected = False
for i, case in enumerate(cases):
    temp = tempfile.TemporaryDirectory() if case['fn'] == 'write_kanshi_profile' else None
    if temp:
        path = Path(temp.name) / 'config'
        case['kwargs']['path'] = str(path)
        scenario = case.get('scenario')
        if scenario:
            target = Path(temp.name) / 'target'
            if scenario == 'symlink':
                target.write_text('# keep\nprofile other {\n}\n')
            path.symlink_to(target)
        else:
            path.write_text('# keep\nprofile other {\n}\n')
    expected = python_result(case)
    if temp:
        if case.get('scenario') == 'symlink':
            target.write_text('# keep\nprofile other {\n}\n')
        elif not case.get('scenario'):
            path.write_text('# keep\nprofile other {\n}\n')
    if negative and i == 0:
        expected = {'ok': 'deliberately mutated'}
    try:
        proc = subprocess.run([str(BIN)], input=json.dumps(case), text=True, capture_output=True, timeout=20, check=True)
        actual = json.loads(proc.stdout)
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        actual = {'driver_error': str(exc)}
    if actual == expected:
        passed += 1
        print(f'PASS {i} {case["fn"]}')
    else:
        failed += 1
        if negative and i == 0 and "driver_error" not in actual:
            mutation_detected = True
        print(f'FAIL {i} {case["fn"]}: expected {expected!r}, got {actual!r}')
print(f'{passed} pass / {failed} fail')
# A negative control succeeds only when the deliberate mutation is detected.
sys.exit(0 if negative and mutation_detected and failed == 1 else (1 if failed or negative else 0))
