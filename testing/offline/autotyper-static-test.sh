#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
python3 - "$root" "$tmp" <<'PY'
import json, pathlib, re, subprocess, sys
root, tmp = map(pathlib.Path, sys.argv[1:])
data = root / 'autotyper/data'
unit = (data / 'avalonos-autotyper.service').read_text()
toggle = data / 'autotyper-toggle'
def unit_ok(s):
    return not re.search(r'^\s*\[Install\]', s, re.M | re.I) and all(re.search(r'^'+x+r'\s*$', s, re.M) for x in ('LimitCORE=0', 'NoNewPrivileges=yes', 'BindsTo=niri.service'))
def check(name, ok):
    print(('PASS' if ok else 'FAIL') + ': ' + name)
    if not ok: failures.append(name)
failures = []
modifiers = (root / 'autotyper/src/modifiers.rs').read_text()
def no_event_reads(source):
    # Modifier monitoring may query state with ioctl, but must never consume events.
    code = re.sub(r'//[^\n]*', '', source)
    code = re.sub(r'\.read\s*\(\s*(?:true|false)\s*\)', '', code)
    return not re.search(r'\.\s*(?:read(?:_exact|_to_end|_to_string)?|recv(?:_from)?)\s*\(', code) and not re.search(r'\b(?:read|recv|recvfrom)\s*\(', code)
check('modifier code never reads input events', no_event_reads(modifiers))
check('modifier read gate negative control', not no_event_reads(modifiers + '\nfd.read(&mut buf);'))
check('evdev capability documented', 'DeviceAllow=char-input r' in (data / 'avalonos-autotyper-inject.service').read_text())
check('unit hardening', unit_ok(unit))
check('unit binding negative control', not unit_ok(unit.replace('BindsTo=niri.service', '')))
check('unit negative control', not unit_ok(unit + '\n[Install]\nWantedBy=default.target\n'))
rules = list(data.glob('*-avalonos-autotyper.rules'))
def safe_rules(text):
    return not any(re.search(r'KERNEL\s*==\s*[\"\']uinput[\"\']', line) and re.search(r'TAG\s*\+=\s*[\"\']uaccess[\"\']', line) for line in text.splitlines() if not line.lstrip().startswith('#'))
all_rules = list(root.rglob('*.rules'))
check('no uinput uaccess rule', all(safe_rules(p.read_text()) for p in all_rules))
check('uaccess negative control', not safe_rules('KERNEL=="uinput", TAG+="uaccess"'))
system_path = data / 'avalonos-autotyper-inject.service'
system_unit = system_path.read_text() if system_path.exists() else ''
def start_limits_ok(s):
    sections = re.split(r'^\s*\[([^]]+)\]\s*$', s, flags=re.M)
    groups = {}
    for name, body in zip(sections[1::2], sections[2::2]):
        groups.setdefault(name.lower(), []).append(body)
    unit_section = '\n'.join(groups.get('unit', []))
    service_section = '\n'.join(groups.get('service', []))
    return all(re.search(r'^' + key + r'=' + value + r'\s*$', unit_section, re.M)
               and not re.search(r'^\s*' + key + r'\s*=', service_section, re.M)
               for key, value in (('StartLimitIntervalSec', '60'), ('StartLimitBurst', '5')))
check('inject start limits in Unit', start_limits_ok(system_unit))
bad_limits = tmp / 'bad-inject.service'
bad_limits.write_text(system_unit.replace('StartLimitIntervalSec=60\nStartLimitBurst=5\n', '').replace('[Service]\n', '[Service]\nStartLimitIntervalSec=60\nStartLimitBurst=5\n'))
check('inject start limits negative control', not start_limits_ok(bad_limits.read_text()))
check('inject unit hardening', all(re.search(r'^'+re.escape(x)+r'(?:\s+rwm?)?\s*$', system_unit, re.M) for x in ('DeviceAllow=/dev/uinput', 'ProtectSystem=strict', 'NoNewPrivileges=yes', 'DevicePolicy=closed')))
def inject_unit_ok(s):
    required = ('CapabilityBoundingSet=', 'SystemCallFilter=@system-service',
                'SystemCallArchitectures=native', 'PrivateNetwork=yes',
                'ProtectKernelLogs=yes', 'ProtectClock=yes', 'ProtectHostname=yes',
                'RestrictNamespaces=yes', 'RestrictSUIDSGID=yes', 'PrivateIPC=yes')
    return all(re.search(r'^' + re.escape(x) + r'[ \t]*$', s, re.M) for x in required) and not re.search(r'^\s*ProtectProc\s*=', s, re.M)
check('inject unit additional hardening', inject_unit_ok(system_unit))
check('inject missing PrivateNetwork negative control', not inject_unit_ok(system_unit.replace('PrivateNetwork=yes', '')))
check('inject missing SystemCallFilter negative control', not inject_unit_ok(system_unit.replace('SystemCallFilter=@system-service', '')))
check('inject ProtectProc negative control', not inject_unit_ok(system_unit + '\nProtectProc=invisible\n'))
check('inject capabilities negative control', not inject_unit_ok(system_unit.replace('CapabilityBoundingSet=', 'CapabilityBoundingSet=CAP_SYS_ADMIN')))
check('user unit has no uinput access', not re.search(r'^\s*DeviceAllow\s*=.*(?:/dev/uinput|char-misc)', unit, re.M))
config = json.loads((root / 'overlay/etc/xdg/avalonos/waybar/config.jsonc').read_text())
module = config.get('custom/autotyper', {})
check('waybar module', config['modules-right'].count('custom/autotyper') == 1 and module.get('return-type') == 'json' and module.get('exec') == '/usr/libexec/avalonos/autotyper-toggle status' and module.get('on-click') == '/usr/libexec/avalonos/autotyper-toggle toggle' and module.get('interval') == 5 and module.get('signal') == 10)
niri = (root / 'overlay/etc/niri/config.kdl').read_text()
binds = re.findall(r'^\s*Ctrl\+1\b[^\n]*', niri, re.M)
check('niri bind', len(binds) == 1 and 'allow-inhibiting=false' in binds[0] and 'avalonos-autotyper' in binds[0])
(tmp / 'systemctl').write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$CALLS"\ncase "$*" in *is-active*) exit "${ACTIVE:-1}";; esac\n')
(tmp / 'pkill').write_text('#!/bin/sh\nexit 0\n')
for f in ('systemctl', 'pkill'): (tmp / f).chmod(0o755)
import os
env = dict(os.environ, PATH=str(tmp)+':'+os.environ['PATH'], CALLS=str(tmp/'calls'))
def toggle_ok(path):
    (tmp/'calls').write_text('')
    for active in ('0','1'):
        env['ACTIVE'] = active
        subprocess.run([str(path), 'toggle'], env=env, check=True)
    calls = (tmp/'calls').read_text().splitlines()
    return any(' stop ' in ' '+x+' ' for x in calls) and any(' start ' in ' '+x+' ' for x in calls) and all(x.startswith('--user ') for x in calls) and not any('enable' in x for x in calls)
check('toggle start and stop', toggle_ok(toggle))
bad = tmp/'bad-toggle'; bad.write_text(toggle.read_text().replace('systemctl --user start', 'systemctl --user enable')); bad.chmod(0o755)
check('toggle negative control', not toggle_ok(bad))
sys.exit(bool(failures))
PY
