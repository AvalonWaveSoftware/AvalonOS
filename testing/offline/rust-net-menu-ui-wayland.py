#!/usr/bin/env python3
"""Check that a single Wayland toplevel has the expected identity and configure."""
import argparse
from pathlib import Path
import re
import sys

parser = argparse.ArgumentParser()
parser.add_argument('trace', type=Path)
parser.add_argument('--quiet', action='store_true')
args = parser.parse_args()
try:
    text = args.trace.read_text(errors='replace')
except OSError as error:
    if not args.quiet:
        print(f'FAIL: cannot read Wayland trace: {error}', file=sys.stderr)
    sys.exit(1)

# libwayland versions print both "interface#id" and "interface@id".
# Match the parent-child relation, so another window's configure cannot pass.
created = re.findall(
    r'xdg_surface([#@]\d+)\.get_toplevel\(new id xdg_toplevel([#@]\d+)\)', text
)
app_ids = dict(re.findall(
    r'xdg_toplevel([#@]\d+)\.set_app_id\("([^"\n]*)"\)', text
))
configured = set(re.findall(r'xdg_toplevel([#@]\d+)\.configure\(', text))
acknowledged = set(re.findall(r'xdg_surface([#@]\d+)\.ack_configure\(', text))
success = any(app_ids.get(top) == 'AvalonOS-net' and top in configured and surface in acknowledged
              for surface, top in created)
if not args.quiet:
    if success:
        print('PASS: AvalonOS-net toplevel configured and acknowledged')
    else:
        print('FAIL: no AvalonOS-net toplevel with configure and acknowledged surface', file=sys.stderr)
        print(f'  toplevel relations: {created}; app IDs: {app_ids}; '
              f'configured: {sorted(configured)}; acknowledged: {sorted(acknowledged)}', file=sys.stderr)
sys.exit(0 if success else 1)
