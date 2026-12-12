#!/usr/bin/env python3
"""Compare Python and Rust core behavior with isolated scripted commands."""
import __future__
import contextlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import signal
import time
import threading
import tempfile
import types
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]
TARGET = ROOT / "overlay/usr/share/AvalonOS/net-menu"
FIXTURES = Path(__file__).parent / "fixtures/rust-parity/net-menu"
BINARY = Path(os.environ.get("AVALONOS_RS_BIN_DIR", ROOT / "rust/target/release")) / "net-menu-parity"
REAL_RUN = subprocess.run


def load_reference():
    gi = types.ModuleType("gi")
    gi.require_version = Mock()
    repository = types.ModuleType("gi.repository")
    repository.Gtk = types.SimpleNamespace(Window=object, Label=object, Button=object)
    repository.Gdk = types.SimpleNamespace()
    repository.GLib = types.SimpleNamespace()
    repository.Pango = types.SimpleNamespace()
    gi.repository = repository
    namespace = {"__name__": "net_menu_under_test", "__file__": str(TARGET)}
    with patch.dict(sys.modules, {"gi": gi, "gi.repository": repository}):
        exec(compile(TARGET.read_bytes(), str(TARGET), "exec", flags=__future__.annotations.compiler_flag, dont_inherit=True), namespace)
    return namespace


def jsonable(value):
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, set):
        return sorted(value)
    return json.loads(json.dumps(value))


def python_result(reference, case, runtime, state):
    script = iter(case.get("fake_runner", []))
    log = []
    def fake(argv, **kwargs):
        argv = list(argv)
        normalized = argv[:]
        if "passwd-file" in argv:
            pos = argv.index("passwd-file") + 1
            path = Path(argv[pos])
            assert path.parent == Path(runtime) and path.name.startswith("avalonos-nm-")
            assert path.stat().st_mode & 0o777 == 0o600
            normalized[pos] = "<PASSWD_FILE>"
        log.append(normalized)
        entry = next(script)
        assert argv[:len(entry["argv_prefix"])] == entry["argv_prefix"]
        if entry.get("error"):
            raise OSError("scripted error")
        return subprocess.CompletedProcess(argv, entry.get("rc", 0), entry.get("stdout", ""), entry.get("stderr", ""))
    show = reference["known_network_show_present"]
    original_defaults = show.__kwdefaults__
    show.__kwdefaults__ = {"runner": fake}
    try:
        with patch.dict(os.environ, {"XDG_RUNTIME_DIR": runtime, "XDG_STATE_HOME": state, "HOME": state}), patch("subprocess.run", side_effect=fake), contextlib.redirect_stderr(io.StringIO()):
            try:
                args = list(case["args"])
                if case["fn"] in ("_read_registry_lines", "_write_registry"):
                    args[0] = Path(args[0])
                if case["fn"] == "thread_completion_probe":
                    received = []
                    event = threading.Event()
                    reference["GLib"].idle_add = lambda callback: callback()
                    def work():
                        if args[0] == "success":
                            return "value"
                        raise RuntimeError("synthetic failure")
                    def done(value, error):
                        received.append([value, str(error) if error is not None else None])
                        event.set()
                    reference["in_thread"](work, done)
                    if not event.wait(3):
                        raise RuntimeError("thread timeout")
                    result = received[0]
                elif case["fn"] == "spawn_session_probe":
                    path = Path(runtime) / "session-probe.pid"
                    path.unlink(missing_ok=True)
                    reference["spawn"]("/bin/sh", "-c", 'echo $$ > "$1"; exec sleep 5', "session-test", str(path))
                    deadline = time.monotonic() + 3
                    while True:
                        try:
                            pid = int(path.read_text().strip())
                            break
                        except (OSError, ValueError):
                            if time.monotonic() >= deadline:
                                raise RuntimeError("spawn timeout")
                            time.sleep(0.01)
                    try:
                        result = os.getsid(pid) == pid
                    finally:
                        os.kill(pid, signal.SIGTERM)
                        path.unlink(missing_ok=True)
                elif case["fn"] == "system_runner_invalid_utf8":
                    try:
                        REAL_RUN(["/bin/sh", "-c", "printf '\\377'"], capture_output=True, text=True, check=False)
                        result = False
                    except UnicodeDecodeError:
                        result = True
                else:
                    result = reference[case["fn"]](*args, **case.get("kwargs", {}))
                error = None
            except OSError as exc:
                result, error = None, str(exc)
    finally:
        show.__kwdefaults__ = original_defaults
    assert next(script, None) is None, "unused fake runner response"
    assert not list(Path(runtime).glob("avalonos-nm-*")), "Python leaked passwd file"
    if error is not None:
        return {"err": error}
    return {"ok": jsonable(result), "argv_log": log}


def normalize_generated(result):
    # Each implementation generates its own UUID and Wi-Fi profile name.
    if not isinstance(result, dict):
        return result
    log = result.get("argv_log", [])
    created = None
    for argv in log:
        if "connection.uuid" in argv:
            created = argv[argv.index("connection.uuid") + 1]
            break
    if created:
        def replace(value):
            if isinstance(value, str):
                if value == created:
                    return "<GENERATED_UUID>"
                if re.fullmatch(r"avalonos-\d+-[0-9a-f]{8}", value):
                    return "<GENERATED_NAME>"
                return value
            if isinstance(value, list):
                return [replace(v) for v in value]
            if isinstance(value, dict):
                return {k: replace(v) for k, v in value.items()}
            return value
        return replace(result)
    return result


def seed_state(state, case):
    shutil.rmtree(state)
    Path(state).mkdir()
    if "registry_seed" in case:
        directory = Path(state) / "avalonos"
        directory.mkdir()
        (directory / "net-menu.uuids").write_text("".join(line + "\n" for line in case["registry_seed"]))


def registry_snapshot(state):
    path = Path(state) / "avalonos/net-menu.uuids"
    return path.read_text() if path.exists() else ""


def main():
    if sys.argv[1:] not in ([], ["--negative-control"]):
        print("usage: rust-parity-net-menu.py [--negative-control]", file=sys.stderr)
        return 2
    reference = load_reference()
    cases = []
    for path in sorted(FIXTURES.glob("*.json")):
        cases.extend(json.loads(path.read_text()))
    passed = failed = 0
    negative_detected = False
    control_baseline = False
    for index, case in enumerate(cases):
        with tempfile.TemporaryDirectory() as runtime, tempfile.TemporaryDirectory() as state:
            case = json.loads(json.dumps(case).replace("<STATE>", state).replace("<RUNTIME>", runtime))
            try:
                seed_state(state, case)
                expected = python_result(reference, case, runtime, state)
                python_registry = registry_snapshot(state)
                seed_state(state, case)
                env = dict(os.environ, XDG_RUNTIME_DIR=runtime, XDG_STATE_HOME=state, HOME=state)
                proc = REAL_RUN([str(BINARY)], input=json.dumps(case), text=True, capture_output=True, timeout=30, check=True, env=env)
                actual = json.loads(proc.stdout)
                rust_registry = registry_snapshot(state)
                assert not list(Path(runtime).glob("avalonos-nm-*")), "Rust leaked passwd file"
                line_secrets = [line.partition(":")[2] for line in case["args"][1]] if case["fn"] == "_nmcli_up_passwd_file" else []
                for secret in [case.get("kwargs", {}).get("psk"), case.get("kwargs", {}).get("password"), case["args"][1] if case["fn"] == "connect_wifi" and len(case["args"]) > 1 else None, *line_secrets]:
                    if secret:
                        assert secret not in proc.stdout and secret not in proc.stderr, "secret leaked by driver"
                if index == 0 and sys.argv[1:]:
                    control_baseline = (normalize_generated(actual) == normalize_generated(expected) and python_registry == rust_registry)
                    expected["ok"] = "deliberate negative control"
                expected_normal = normalize_generated({**expected, "registry": python_registry})
                actual_normal = normalize_generated({**actual, "registry": rust_registry})
                # Generated UUIDs inside registry content need the same substitution.
                for result, normal in ((expected, expected_normal), (actual, actual_normal)):
                    for argv in result.get("argv_log", []):
                        if "connection.uuid" in argv:
                            value = argv[argv.index("connection.uuid") + 1]
                            normal["registry"] = normal["registry"].replace(value, "<GENERATED_UUID>")
                            break
                good = actual_normal == expected_normal
            except (OSError, subprocess.SubprocessError, ValueError, AssertionError, StopIteration, TypeError) as exc:
                expected, actual, good = "matching results", str(exc), False
            print(f"{'PASS' if good else 'FAIL'} {index + 1}: {case['fn']}")
            if good:
                passed += 1
            else:
                failed += 1
                if index == 0 and sys.argv[1:] and control_baseline and isinstance(actual, dict):
                    negative_detected = True
                print(f"  expected {expected!r}; got {actual!r}")
    print(f"{passed} pass / {failed} fail")
    if sys.argv[1:]:
        return int(not (negative_detected and failed == 1))
    return int(bool(failed))


if __name__ == "__main__":
    sys.exit(main())
