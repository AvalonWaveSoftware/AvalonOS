#!/usr/bin/env bash
# Evaluate the actual rule with a minimal polkit stub; no system bus required.
set -euo pipefail
if ! command -v node >/dev/null 2>&1; then
    echo 'SKIP: polkit stop rule test requires node (rc=77)'
    exit 77
fi
rule_path=overlay/usr/share/polkit-1/rules.d/50-avalonos-update-center-stop.rules
root=${1:-}
if [[ -z $root || ! -f "$root/$rule_path" ]]; then
    root=$(cd "$(dirname "$0")/../.." && pwd)
fi
if [[ ! -f "$root/$rule_path" ]]; then
    printf 'FAIL: polkit stop rule not found: %s\n' "$root/$rule_path" >&2
    exit 1
fi
node - "$root/$rule_path" <<'JS'
const fs = require("fs");
const vm = require("vm");
const source = fs.readFileSync(process.argv[2], "utf8");
const units = ["dnf5daemon-server.service", "flatpak-system-helper.service"];
const actionId = "org.freedesktop.systemd1.manage-units";

function check(text) {
    let rule;
    const polkit = {
        Result: {YES: "YES", NOT_HANDLED: "NOT_HANDLED"},
        addRule: fn => { if (rule) throw new Error("multiple rules"); rule = fn; }
    };
    vm.runInNewContext(text, {polkit}, {timeout: 1000});
    if (typeof rule !== "function") throw new Error("rule missing");
    function result(unit, verb, options = {}) {
        const details = {unit, verb};
        return rule({id: options.id ?? actionId, lookup: key => details[key]}, {
            local: options.local ?? true,
            active: options.active ?? true,
            isInGroup: group => (options.wheel ?? true) && group === "wheel"
        });
    }
    function expect(actual, expected, label) {
        if (actual !== expected) throw new Error(`${label}: ${actual}, expected ${expected}`);
    }
    for (const unit of units) {
        expect(result(unit, "stop"), "YES", `${unit} stop`);
        for (const verb of ["start", "restart", "kill", "enable", "disable", "mask", "reload", "STOP", "", undefined])
            expect(result(unit, verb), "NOT_HANDLED", `${unit} ${verb}`);
        for (const options of [{local: false}, {active: false}, {wheel: false}, {id: "other"}, {id: actionId + ".evil"}])
            expect(result(unit, "stop", options), "NOT_HANDLED", `${unit} ${JSON.stringify(options)}`);
    }
    for (const unit of ["other.service", "dnf5daemon-server.service.evil", "flatpak-system-helper.service2", "x-dnf5daemon-server.service", "x-flatpak-system-helper.service", "", undefined])
        expect(result(unit, "stop"), "NOT_HANDLED", `unit ${unit}`);
}
check(source);
// Prove the boundary checks detect representative accidental broadening.
for (const [before, after] of [
    ['verb === "stop"', '(verb === "stop" || verb === "restart")'],
    ['unit === "dnf5daemon-server.service"', 'unit.startsWith("dnf5daemon-server.service")'],
    ['subject.local && ', ''],
    ['subject.active && ', ''],
    ['subject.isInGroup("wheel")', 'true'],
    ['action.id === "org.freedesktop.systemd1.manage-units"', 'true']
]) {
    if (!source.includes(before)) throw new Error(`negative control target missing: ${before}`);
    let detected = false;
    try { check(source.replace(before, after)); } catch (_) { detected = true; }
    if (!detected) throw new Error(`negative control escaped: ${before}`);
}
console.log("PASS: polkit stop rule and negative controls");
JS
