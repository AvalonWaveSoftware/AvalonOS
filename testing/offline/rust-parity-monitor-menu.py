#!/usr/bin/env python3
"""Compare Python menu controls and errors with Rust on niri JSON fixtures."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures/rust-parity/monitor-menu"
LAYOUT_FIXTURES = HERE / "fixtures/rust-parity/monitor-layout"
BINARY = Path(os.environ.get("AVALONOS_RS_BIN_DIR", ROOT / "rust/target/release")) / "avalonos-monitor-menu"
negative = sys.argv[1:] == ["--negative-control"]
if sys.argv[1:] and not negative:
    raise SystemExit("usage: rust-parity-monitor-menu.sh [--negative-control]")
passed = failed = 0


def run(command, env):
    try:
        p = subprocess.run(command, env=env, text=True, capture_output=True, timeout=15, check=False)
        return p.returncode, p.stdout, p.stderr
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, "", str(exc)


def report(label, ok, detail=""):
    global passed, failed
    if ok:
        passed += 1
    else:
        failed += 1
    print(f"{'PASS' if ok else 'FAIL'}: {label}" + (f" ({detail})" if not ok and detail else ""))


with tempfile.TemporaryDirectory(prefix="avalonos-monitor-parity-") as temporary:
    temp = Path(temporary)
    fake = temp / "niri"
    fake.write_text('#!/bin/sh\nif [ "$*" = "msg --json outputs" ]; then cat "$MONITOR_FIXTURE"; exit 0; fi\nexit 1\n', encoding="utf-8")
    fake.chmod(0o755)
    env = os.environ.copy()
    env.update(AVALONOS_TEST="1", AVALONOS_TEST_HOOKS="1", AVALONOS_NIRI=str(fake), XDG_RUNTIME_DIR=str(temp))
    # The UI queries `niri msg --json outputs`. The layout directory also
    # contains kanshi files, human-readable niri output, and a single-output
    # object, none of which is a complete JSON query response.
    cases = sorted(FIXTURES.glob("*.json"))
    cases += sorted(LAYOUT_FIXTURES.glob("niri-json-*.json"))
    cases.append(LAYOUT_FIXTURES / "sample.json")
    if not cases:
        report("fixtures exist", False)
    perturbations = 0
    detected = 0
    for fixture in cases:
        env["MONITOR_FIXTURE"] = str(fixture)
        old = run([sys.executable, str(HERE / "monitor-menu-python-snapshot.py"), str(fixture)], env)
        new = run([str(BINARY), "--snapshot"], env)
        label = f"{fixture.parent.name}/{fixture.name}"
        try:
            if old[0] != 0 or new[0] != 0:
                raise ValueError(f"old={old[2].strip()} new={new[2].strip()}")
            expected, actual = json.loads(old[1]), json.loads(new[1])
        except ValueError as exc:
            report(label, False, str(exc))
            continue
        # First require the unmodified comparison to agree; otherwise an
        # unrelated parity failure must never count as a detected perturbation.
        if negative and perturbations == 0:
            perturbations += 1
            baseline_matches = expected == actual
            expected["profile"] += "-deliberately-altered"
            detected += int(baseline_matches and expected != actual)
            report(f"negative control {label}", baseline_matches and expected != actual,
                   f"unmodified match={baseline_matches}; altered={expected!r}; actual={actual!r}")
        else:
            report(label, expected == actual, f"old={expected!r}; new={actual!r}")

    no_runtime = env.copy()
    no_runtime.pop("XDG_RUNTIME_DIR", None)
    old = run([sys.executable, str(ROOT / "overlay/usr/share/AvalonOS/monitor-menu")], no_runtime)
    new = run([str(BINARY)], no_runtime)
    want = (1, "avalonos-monitor-menu: XDG_RUNTIME_DIR is not set")
    ok = (old[0], old[2].strip()) == (new[0], new[2].strip()) == want
    report("missing runtime", ok, f"old={old[2].strip()!r}; new={new[2].strip()!r}")

    if negative and (perturbations != 1 or detected != 1):
        report("exactly one perturbation detected", False,
               f"perturbations={perturbations}, detected={detected}")

print(f"{passed} pass / {failed} fail")
raise SystemExit(0 if failed == 0 else 1)
