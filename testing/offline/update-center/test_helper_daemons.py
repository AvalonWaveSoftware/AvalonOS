"""Offline checks for helper cleanup and its polkit boundary."""
import json
import signal
import subprocess
import sys
import time
import types
import unittest
from pathlib import Path
from unittest import mock

from avalonos_update_center import daemons, main

ROOT = Path(__file__).resolve().parents[3]
RULE = ROOT / "overlay/usr/share/polkit-1/rules.d/50-avalonos-update-center-stop.rules"


class Bus:
    def __init__(self):
        self.calls = []

    def get_proxy(self, service, path, interface_name):
        return self

    def GetUnit(self, unit, timeout):
        return unit

    def Get(self, interface, prop, timeout):
        return "active"

    def StopUnit(self, unit, mode, timeout):
        self.calls.append((unit, mode))


def check_rule(rule):
    script = '''
const fs = require("fs"); let rule;
const polkit = {Result: {YES: "YES", NOT_HANDLED: "NOT_HANDLED"}, addRule: f => rule = f};
eval(fs.readFileSync(0, "utf8"));
function test(unit, verb, local=true, active=true, wheel=true, id="org.freedesktop.systemd1.manage-units") {
 return rule({id, lookup: k => k === "unit" ? unit : verb}, {local, active, isInGroup: g => wheel && g === "wheel"});
}
const units = ["dnf5daemon-server.service", "flatpak-system-helper.service"];
let results = [];
for (const unit of units) {
 results.push(test(unit,"stop") === "YES");
 for (const verb of ["start", "restart"]) results.push(test(unit,verb) === "NOT_HANDLED");
 for (const flags of [[false,true,true],[true,false,true],[true,true,false]]) results.push(test(unit,"stop",...flags) === "NOT_HANDLED");
}
results.push(test("other.service","stop") === "NOT_HANDLED");
results.push(test(units[0],"stop",true,true,true,"other") === "NOT_HANDLED");
process.stdout.write(JSON.stringify(results));
'''
    return all(json.loads(subprocess.check_output(["node", "-e", script], input=rule, text=True)))


class HelperTests(unittest.TestCase):
    def test_stops_and_skips_inactive(self):
        bus = Bus()
        self.assertEqual(daemons.stop_helper_daemons(bus), list(daemons.UNITS))
        self.assertEqual(bus.calls, [(u, "replace") for u in daemons.UNITS])
        bus.Get = lambda *args, **kw: "inactive"
        bus.calls.clear()
        self.assertEqual(daemons.stop_helper_daemons(bus), [])
        self.assertEqual(bus.calls, [])

    def test_errors_and_deadline(self):
        bus = Bus()
        bus.GetUnit = mock.Mock(side_effect=RuntimeError("AccessDenied"))
        self.assertEqual(daemons.stop_helper_daemons(bus), [])
        bus.GetUnit = lambda *args, **kw: time.sleep(0.3)
        start = time.monotonic()
        self.assertEqual(daemons.stop_helper_daemons(bus, 0.02), [])
        self.assertLess(time.monotonic() - start, 0.2)
        time.sleep(0.35)
        self.assertEqual(bus.calls, [])

    def test_exit_paths_and_transaction(self):
        for outcome in ("normal", "window", "exception", signal.SIGTERM, signal.SIGINT, signal.SIGHUP, "transaction"):
            with self.subTest(outcome=outcome):
                bus = Bus()
                events = []
                rpm = types.SimpleNamespace(close=lambda: events.append("close"))
                services = types.SimpleNamespace(rpm=rpm)
                class App:
                    transaction_running = outcome == "transaction"
                    def __init__(self, services): pass
                    def run(self):
                        if outcome == "exception": raise ValueError("failure")
                        if isinstance(outcome, signal.Signals): signal.raise_signal(outcome)
                ui = types.ModuleType("avalonos_update_center.ui")
                ui.UpdateCenterApp = App
                stop = daemons.stop_helper_daemons
                def cleanup():
                    events.append("stop")
                    return stop(bus)
                with mock.patch.object(main, "build_services", return_value=services), mock.patch.dict(sys.modules, {ui.__name__: ui}), mock.patch.object(daemons, "stop_helper_daemons", cleanup):
                    if outcome == "exception":
                        with self.assertRaises(ValueError): main.main([])
                    elif isinstance(outcome, signal.Signals):
                        with self.assertRaises(SystemExit): main.main([])
                    else: main.main([])
                if outcome == "transaction":
                    self.assertEqual(events, [])
                    self.assertEqual(bus.calls, [])
                else:
                    self.assertEqual(events, ["close", "stop"])
                    self.assertEqual(bus.calls, [(u, "replace") for u in daemons.UNITS])

    def test_polkit_and_negative_control(self):
        rule = RULE.read_text()
        self.assertTrue(check_rule(rule))
        self.assertFalse(check_rule(rule.replace('verb === "stop"', '(verb === "stop" || verb === "restart")')))


if __name__ == "__main__":
    unittest.main()
