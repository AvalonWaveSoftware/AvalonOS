#!/usr/bin/env python3
"""Run the UI-only decision tests against the local offline Rust workspace."""
import os
from pathlib import Path
import shutil
import subprocess
import sys

root = Path(__file__).resolve().parents[2] / 'rust'
cargo = os.environ.get('CARGO', 'cargo')
if shutil.which(cargo) is None:
    print('SKIP: cargo unavailable')
    sys.exit(77)
result = subprocess.run([cargo, 'test', '--offline', '-p', 'net-menu', '--test', 'ui_decisions'], cwd=root, check=False)
print('PASS: UI decision tests' if result.returncode == 0 else 'FAIL: UI decision tests')
sys.exit(result.returncode)
