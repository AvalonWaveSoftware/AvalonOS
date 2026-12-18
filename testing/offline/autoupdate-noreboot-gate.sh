#!/usr/bin/env bash
# Static gate: ensure autoupdate configs, units, helpers, presets, and spec
# scriptlets never trigger or allow an automatic reboot, and that shipped
# autoupdate configs are plain RPM-verified files (not %config).
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
TARGET_ROOT=""
STRICT=0

usage() {
    echo "usage: $0 [--root DIR] [--strict]" >&2
    exit 2
}

while (( $# )); do
    case "$1" in
        --root)
            (( $# >= 2 )) || usage
            TARGET_ROOT="$2"
            STRICT=1
            shift 2
            ;;
        --strict)
            STRICT=1
            shift
            ;;
        *)
            usage
            ;;
    esac
done

run_check() {
    local check_root="$1"
    local strict_mode="$2"
    python3 - "$check_root" "$strict_mode" <<'PY'
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1])
strict = sys.argv[2] == "1"

SIBLING_FILES = [
    "rust/sc-helper/data/autoupdate/security.conf",
    "rust/sc-helper/data/autoupdate/all.conf",
    "rust/sc-helper/data/autoupdate/50-avalonos.conf",
    "rust/sc-helper/data/systemd/avalonos-autoupdate.service",
    "rust/sc-helper/data/systemd/avalonos-autoupdate.timer",
    "rust/sc-helper/src/bin/sc-autoupdate.rs",
    "rust/sc-helper/src/bin/autoupdate-run.rs",
]

STOCK_DROPINS = [
    "rust/sc-helper/data/systemd/dnf5-automatic.service.d/50-avalonos.conf",
    "rust/sc-helper/data/systemd/dnf-automatic.service.d/50-avalonos.conf",
]

LOCAL_REQUIRED_FILES = [
    "overlay/usr/lib/systemd/user/avalonos-update-center-notify.path",
    "overlay/usr/lib/systemd/user/avalonos-update-center-notify.service",
    "overlay/usr/libexec/avalonos/update-center-notify",
    "packaging/rpm/80-avalonos.preset",
    "packaging/rpm/avalonos-rs.spec",
    "packaging/rpm/avalonos.spec",
]

OPTIONAL_RUST_MODULES = [
    "rust/sc-helper/src/autorun.rs",
    "rust/sc-helper/src/autoupdate.rs",
    "rust/sc-helper/src/autoupdate_run.rs",
]

OPTIONAL_PRESETS = [
    "packaging/rpm/80-avalonos-autoupdate.preset",
]

failures = []
missing_siblings = []


def fail(msg: str) -> None:
    failures.append(msg)


def extract_spec_scriptlets(text: str) -> str:
    out = []
    in_script = False
    for line in text.splitlines():
        s = line.strip()
        if re.match(r"^%(?:post|pre|preun|postun|posttrans)\b", s):
            in_script = True
            out.append(line)
            continue
        if re.match(r"^%(?:prep|build|install|check|files|description|package|changelog|generate_buildrequires)\b", s):
            in_script = False
            continue
        if in_script:
            out.append(line)
    return "\n".join(out)


def extract_spec_files(text: str) -> str:
    out = []
    in_files = False
    for line in text.splitlines():
        s = line.strip()
        if re.match(r"^%files\b", s):
            in_files = True
            continue
        if re.match(r"^%(?:prep|build|install|check|description|package|changelog|post|pre|preun|postun|posttrans)\b", s):
            in_files = False
            continue
        if in_files:
            out.append(line)
    return "\n".join(out)


def extract_inline_preset(spec_text: str) -> str:
    m = re.search(
        r"cat\s*>\s*%\{buildroot\}%\{_presetdir\}/80-avalonos-autoupdate\.preset\s*<<['\"]?([A-Za-z0-9_]+)['\"]?\s*\n(.*?)\n\1\b",
        spec_text,
        re.S,
    )
    return m.group(2) if m else ""


def scan_forbidden(label: str, text: str, kind: str) -> None:
    lines = text.splitlines()
    for lineno, raw in enumerate(lines, 1):
        if kind == "rust" and re.match(r"^\s*#\[cfg\(test\)\]", raw):
            break
        line = raw
        if kind in ("ini", "unit", "preset"):
            stripped = raw.strip()
            if not stripped or stripped.startswith(("#", ";")):
                pass
            else:
                m_rb = re.match(r"^reboot\s*=\s*(.+?)\s*(?:[#;].*)?$", stripped, re.I)
                if m_rb and m_rb.group(1).strip().lower() != "never":
                    fail(f"{label}:{lineno}: reboot set to {m_rb.group(1)!r} (must be never)")
                m_jt = re.match(r"^(JobTimeoutAction|StartLimitAction)\s*=\s*(.+?)\s*(?:[#;].*)?$", stripped, re.I)
                if m_jt and m_jt.group(2).strip().lower() != "none":
                    fail(f"{label}:{lineno}: {m_jt.group(1)}={m_jt.group(2)!r} (must be none or omitted)")
        else:
            # Rust / Python / spec scriptlet: catch reboot = <non-never> when not a comparison (==)
            for m in re.finditer(r"(?<![A-Za-z0-9_])reboot\s*=\s*([^\s,;\"'\]})]+)", line, re.I):
                val = m.group(1).strip().lower()
                if val != "never" and not line[m.start():].startswith("reboot =="):
                    fail(f"{label}:{lineno}: forbidden reboot assignment ({m.group(0)})")
            for m in re.finditer(r"\b(JobTimeoutAction|StartLimitAction)\s*=\s*([^\s#;\"']+)", line, re.I):
                if m.group(2).strip().lower() != "none":
                    fail(f"{label}:{lineno}: forbidden {m.group(1)}={m.group(2)}")

        if kind == "rust":
            if re.search(r"reboot_command\s*=", line):
                fail(f"{label}:{lineno}: forbidden reboot_command assignment")
        else:
            if re.search(r"\breboot_command\b", line):
                fail(f"{label}:{lineno}: forbidden reboot_command")

        if re.search(r"\bsystemctl\b[^\n#]*(?:\s|--)(?:reboot|kexec|poweroff|halt|soft-reboot)\b", line):
            fail(f"{label}:{lineno}: forbidden systemctl power/reboot action")
        if re.search(r"\bshutdown\b", line):
            fail(f"{label}:{lineno}: forbidden shutdown reference")
        if re.search(r"/(?:usr/)?sbin/reboot\b", line):
            fail(f"{label}:{lineno}: forbidden reboot binary path")
        if re.search(r"\bkexec\b", line):
            fail(f"{label}:{lineno}: forbidden kexec reference")
        for action_key in ("FailureAction=", "SuccessAction=", "OnFailure=", "OnSuccess=", "ExecStartPost="):
            if action_key in line:
                fail(f"{label}:{lineno}: forbidden unit directive {action_key}")


def check_ini_kv(label: str, text: str, expected: dict[str, str]) -> None:
    found: dict[str, list[str]] = {}
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith(("#", ";")) or s.startswith("["):
            continue
        if "=" in s:
            k, _, v = s.partition("=")
            k = k.strip().lower()
            v = re.split(r"\s+[#;]", v.strip(), maxsplit=1)[0].strip().lower()
            found.setdefault(k, []).append(v)
    for k, want in expected.items():
        vals = found.get(k, [])
        if vals != [want]:
            fail(f"{label}: expected {k}={want}, found {vals!r}")


for rel in LOCAL_REQUIRED_FILES + STOCK_DROPINS:
    p = root / rel
    if not p.is_file():
        fail(f"missing required file: {rel}")

for rel in SIBLING_FILES:
    p = root / rel
    if not p.is_file():
        if strict:
            fail(f"missing required file: {rel}")
        else:
            missing_siblings.append(rel)

# The distribution fallback must put each setting in the section dnf reads.
dist = root / "rust/sc-helper/data/autoupdate/50-avalonos.conf"
if dist.is_file():
    lines = [line.strip().lower() for line in dist.read_text(encoding="utf-8").splitlines()
             if line.strip() and not line.strip().startswith(("#", ";"))]
    if lines != ["[base]", "user_agent=avalonos-automatic", "[commands]", "reboot=never", "[emitters]", "emit_via=stdio"]:
        fail("distribution automatic config must contain the exact fallback settings in their sections")

# Scan configs
for rel, exp in (
    ("rust/sc-helper/data/autoupdate/security.conf", {"upgrade_type": "security", "reboot": "never"}),
    ("rust/sc-helper/data/autoupdate/all.conf", {"upgrade_type": "default", "reboot": "never"}),
    ("rust/sc-helper/data/autoupdate/50-avalonos.conf", {"reboot": "never", "emit_via": "stdio"}),
):
    p = root / rel
    if p.is_file():
        txt = p.read_text(encoding="utf-8", errors="strict")
        scan_forbidden(rel, txt, "ini")
        check_ini_kv(rel, txt, exp)

# The reset must precede the one exact replacement command, timeout, and vetted isolation directives.
for rel in STOCK_DROPINS:
    p = root / rel
    if p.is_file():
        txt = p.read_text(encoding="utf-8", errors="strict")
        scan_forbidden(rel, txt, "unit")
        lines = [line.strip() for line in txt.splitlines() if line.strip() and not line.strip().startswith(("#", ";"))]
        if lines != [
            "[Service]",
            "ExecStart=",
            "ExecStart=/usr/libexec/avalonos/autoupdate-run --stock-unit",
            "TimeoutStartSec=7800",
            "PrivateTmp=yes",
            "ProtectHome=yes",
        ]:
            fail(f"{rel}: expected Service section, ExecStart reset, exact stock-unit command, 7800s timeout, PrivateTmp=yes, and ProtectHome=yes")

# Scan units
for rel in (
    "rust/sc-helper/data/systemd/avalonos-autoupdate.service",
    "rust/sc-helper/data/systemd/avalonos-autoupdate.timer",
    "overlay/usr/lib/systemd/user/avalonos-update-center-notify.path",
    "overlay/usr/lib/systemd/user/avalonos-update-center-notify.service",
):
    p = root / rel
    if p.is_file():
        txt = p.read_text(encoding="utf-8", errors="strict")
        scan_forbidden(rel, txt, "unit")

service = root / "rust/sc-helper/data/systemd/avalonos-autoupdate.service"
if service.is_file():
    timeouts = [line.strip() for line in service.read_text(encoding="utf-8").splitlines() if line.strip().startswith("TimeoutStartSec=")]
    if timeouts != ["TimeoutStartSec=7800"]:
        fail("avalonos-autoupdate.service must have TimeoutStartSec=7800")

path_unit = root / "overlay/usr/lib/systemd/user/avalonos-update-center-notify.path"
if path_unit.is_file():
    pt = path_unit.read_text(encoding="utf-8", errors="strict")
    if "PathChanged=/run/avalonos-autoupdate/status.json" not in pt:
        fail("avalonos-update-center-notify.path missing PathChanged=/run/avalonos-autoupdate/status.json")
    if "Unit=avalonos-update-center-notify.service" not in pt:
        fail("avalonos-update-center-notify.path missing Unit=avalonos-update-center-notify.service")

# Scan notify helper
notify_path = root / "overlay/usr/libexec/avalonos/update-center-notify"
if notify_path.is_file():
    nt = notify_path.read_text(encoding="utf-8", errors="strict")
    scan_forbidden("overlay/usr/libexec/avalonos/update-center-notify", nt, "python")
    if "AvalonOS never restarts automatically" not in nt:
        fail("update-center-notify missing 'AvalonOS never restarts automatically' wording")
    if "Automatic update failed - open Update Center" not in nt:
        fail("update-center-notify missing 'Automatic update failed - open Update Center' wording")

# Scan Rust autoupdate files
for rel in [
    "rust/sc-helper/src/bin/sc-autoupdate.rs",
    "rust/sc-helper/src/bin/autoupdate-run.rs",
    *OPTIONAL_RUST_MODULES,
]:
    p = root / rel
    if p.is_file():
        scan_forbidden(rel, p.read_text(encoding="utf-8", errors="strict"), "rust")

# Runner must check deprecated /etc/dnf/dnf5-plugins/automatic.conf in non-test code.
runner_sources = [
    root / rel
    for rel in ("rust/sc-helper/src/autorun.rs", "rust/sc-helper/src/bin/autoupdate-run.rs")
    if (root / rel).is_file()
]
if runner_sources:
    runner_non_test = "\n".join(
        re.split(r"(?m)^\s*#\[cfg\(test\)\]", p.read_text(encoding="utf-8", errors="strict"), maxsplit=1)[0]
        for p in runner_sources
    )
    if "/etc/dnf/dnf5-plugins/automatic.conf" not in runner_non_test:
        fail("runner source must reference /etc/dnf/dnf5-plugins/automatic.conf outside #[cfg(test)]")

# Scan presets
preset_texts = []
p80 = root / "packaging/rpm/80-avalonos.preset"
if p80.is_file():
    t80 = p80.read_text(encoding="utf-8", errors="strict")
    scan_forbidden("packaging/rpm/80-avalonos.preset", t80, "preset")
    preset_texts.append(("packaging/rpm/80-avalonos.preset", t80))

for rel in OPTIONAL_PRESETS:
    p = root / rel
    if p.is_file():
        t = p.read_text(encoding="utf-8", errors="strict")
        scan_forbidden(rel, t, "preset")
        preset_texts.append((rel, t))

rs_spec = root / "packaging/rpm/avalonos-rs.spec"
if rs_spec.is_file():
    rs_txt = rs_spec.read_text(encoding="utf-8", errors="strict")
    inline_preset = extract_inline_preset(rs_txt)
    if inline_preset:
        scan_forbidden("avalonos-rs.spec:80-avalonos-autoupdate.preset", inline_preset, "preset")
        preset_texts.append(("avalonos-rs.spec:80-avalonos-autoupdate.preset", inline_preset))

    auto_presets = [
        (lbl, txt) for lbl, txt in preset_texts
        if "autoupdate" in lbl or "avalonos-autoupdate.timer" in txt
    ]
    if not auto_presets:
        fail("no 80-avalonos-autoupdate.preset found")
    else:
        combined_preset = "\n".join(txt for _, txt in auto_presets)
        for req_line in (
            "disable avalonos-autoupdate.timer",
            "disable dnf5-automatic.timer",
            "disable dnf-automatic.timer",
        ):
            if not re.search(rf"^\s*{re.escape(req_line)}\s*$", combined_preset, re.M):
                fail(f"80-avalonos-autoupdate.preset missing {req_line!r}")
        for unit in ("avalonos-autoupdate.timer", "dnf5-automatic.timer", "dnf-automatic.timer"):
            if re.search(rf"^\s*enable\s+{re.escape(unit)}\b", combined_preset, re.M):
                fail(f"80-avalonos-autoupdate.preset must not enable {unit}")

    rs_scripts = extract_spec_scriptlets(rs_txt)
    scan_forbidden("packaging/rpm/avalonos-rs.spec(%post*)", rs_scripts, "spec")
    if re.search(r"%systemd_postun_with_restart\s+avalonos-autoupdate", rs_scripts):
        fail("avalonos-rs.spec must use %systemd_postun (not _with_restart) for avalonos-autoupdate.timer")
    for macro in ("%systemd_post avalonos-autoupdate.timer", "%systemd_preun avalonos-autoupdate.timer", "%systemd_postun avalonos-autoupdate.timer"):
        if macro not in rs_scripts:
            fail(f"avalonos-rs.spec missing {macro!r}")

    rs_files = extract_spec_files(rs_txt)
    for conf_line in (
        "%{_datadir}/avalonos/autoupdate/security.conf",
        "%{_datadir}/avalonos/autoupdate/all.conf",
        "%{_datadir}/dnf5/dnf5-plugins/automatic.conf.d/50-avalonos.conf",
        "%{_unitdir}/dnf5-automatic.service.d/50-avalonos.conf",
        "%{_unitdir}/dnf-automatic.service.d/50-avalonos.conf",
    ):
        matches = [ln.strip() for ln in rs_files.splitlines() if conf_line in ln]
        if not matches:
            fail(f"avalonos-rs.spec %files missing {conf_line}")
        for ln in matches:
            if "%config" in ln:
                fail(f"avalonos-rs.spec %files must not mark {conf_line} as %config: {ln}")

av_spec = root / "packaging/rpm/avalonos.spec"
if av_spec.is_file():
    av_scripts = extract_spec_scriptlets(av_spec.read_text(encoding="utf-8", errors="strict"))
    scan_forbidden("packaging/rpm/avalonos.spec(%post*)", av_scripts, "spec")

if failures:
    for f in failures:
        print(f"FAIL: {f}", file=sys.stderr)
    sys.exit(1)

if missing_siblings:
    print(f"SKIP: awaiting unmerged sibling files ({', '.join(missing_siblings)})")
    sys.exit(77)

print("PASS: autoupdate no-reboot static gate")
PY
}

if [[ -n $TARGET_ROOT ]]; then
    run_check "$TARGET_ROOT" "$STRICT"
    exit $?
fi

# Always run self-tests against synthetic good and bad fixtures first.
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

make_good_tree() {
    local dst="$1"
    local unit
    mkdir -p \
        "$dst/rust/sc-helper/data/autoupdate" \
        "$dst/rust/sc-helper/data/systemd" \
        "$dst/rust/sc-helper/src/bin" \
        "$dst/overlay/usr/lib/systemd/user" \
        "$dst/overlay/usr/libexec/avalonos" \
        "$dst/packaging/rpm"

    cat > "$dst/rust/sc-helper/data/autoupdate/security.conf" <<'EOF'
[commands]
apply_updates = yes
download_updates = yes
upgrade_type = security
reboot = never
network_online_timeout = 60
random_sleep = 0

[emitters]
emit_via = stdio
emit_no_updates = yes
EOF

    cat > "$dst/rust/sc-helper/data/autoupdate/all.conf" <<'EOF'
[commands]
apply_updates = yes
download_updates = yes
upgrade_type = default
reboot = never
network_online_timeout = 60
random_sleep = 0

[emitters]
emit_via = stdio
emit_no_updates = yes
EOF

    cat > "$dst/rust/sc-helper/data/autoupdate/50-avalonos.conf" <<'EOF'
[base]
user_agent=avalonos-automatic

[commands]
reboot=never

[emitters]
emit_via=stdio
EOF

    cat > "$dst/rust/sc-helper/data/systemd/avalonos-autoupdate.service" <<'EOF'
[Unit]
Description=AvalonOS automatic updates

[Service]
Type=oneshot
ExecStart=/usr/libexec/avalonos/autoupdate-run
SyslogIdentifier=avalonos-autoupdate
Nice=19
TimeoutStartSec=7800
EOF

    cat > "$dst/rust/sc-helper/data/systemd/avalonos-autoupdate.timer" <<'EOF'
[Unit]
Description=AvalonOS automatic update timer

[Timer]
OnCalendar=*-*-* 06:00:00
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
EOF

    for unit in dnf5-automatic dnf-automatic; do
        mkdir -p "$dst/rust/sc-helper/data/systemd/$unit.service.d"
        cat > "$dst/rust/sc-helper/data/systemd/$unit.service.d/50-avalonos.conf" <<'EOF'
[Service]
ExecStart=
ExecStart=/usr/libexec/avalonos/autoupdate-run --stock-unit
TimeoutStartSec=7800
PrivateTmp=yes
ProtectHome=yes
EOF
    done

    cp "$ROOT/overlay/usr/lib/systemd/user/avalonos-update-center-notify.path" \
        "$dst/overlay/usr/lib/systemd/user/avalonos-update-center-notify.path"
    cp "$ROOT/overlay/usr/lib/systemd/user/avalonos-update-center-notify.service" \
        "$dst/overlay/usr/lib/systemd/user/avalonos-update-center-notify.service"
    cp "$ROOT/overlay/usr/libexec/avalonos/update-center-notify" \
        "$dst/overlay/usr/libexec/avalonos/update-center-notify"
    cp "$ROOT/packaging/rpm/80-avalonos.preset" "$dst/packaging/rpm/80-avalonos.preset"
    cp "$ROOT/packaging/rpm/avalonos-rs.spec" "$dst/packaging/rpm/avalonos-rs.spec"
    cp "$ROOT/packaging/rpm/avalonos.spec" "$dst/packaging/rpm/avalonos.spec"

    cat > "$dst/rust/sc-helper/src/autorun.rs" <<'EOF'
const DEPRECATED_AUTOMATIC: &str = "/etc/dnf/dnf5-plugins/automatic.conf";
pub fn is_forbidden_key(k: &str) -> bool {
    matches!(k, "reboot" | "reboot_command" | "upgrade_type" | "emit_via")
}
    #[cfg(test)]
mod tests {
    // reboot_command = /sbin/reboot
    // reboot = 1
    // shutdown
}
EOF
    cat > "$dst/rust/sc-helper/src/autoupdate.rs" <<'EOF'
pub fn state() -> &'static str { "off" }
EOF
    cat > "$dst/rust/sc-helper/src/bin/sc-autoupdate.rs" <<'EOF'
fn main() {}
EOF
    cat > "$dst/rust/sc-helper/src/bin/autoupdate-run.rs" <<'EOF'
fn main() {}
EOF
}

expect_bad_fixture() {
    local name="$1"
    shift
    local fdir="$tmp/bad-$name"
    make_good_tree "$fdir"
    "$@" "$fdir"
    if run_check "$fdir" 1 >/dev/null 2>&1; then
        echo "FAIL: self-test '$name' did not fail as expected" >&2
        exit 1
    fi
    echo "ok    self-test bad fixture rejected: $name"
}

make_good_tree "$tmp/good"
run_check "$tmp/good" 1 >/dev/null
echo "ok    self-test valid fixture accepted"

for unit in dnf5-automatic dnf-automatic; do
    expect_bad_fixture "missing-$unit-dropin" bash -c 'rm "$2/rust/sc-helper/data/systemd/$1.service.d/50-avalonos.conf"' _ "$unit"
    expect_bad_fixture "missing-$unit-reset" bash -c 'printf "[Service]\nExecStart=/usr/libexec/avalonos/autoupdate-run --stock-unit\n" > "$2/rust/sc-helper/data/systemd/$1.service.d/50-avalonos.conf"' _ "$unit"
    expect_bad_fixture "missing-$unit-timeout" bash -c 'sed -i.bak "/TimeoutStartSec=/d" "$2/rust/sc-helper/data/systemd/$1.service.d/50-avalonos.conf"' _ "$unit"
    expect_bad_fixture "short-$unit-timeout" bash -c 'sed -i.bak "s/7800/90/" "$2/rust/sc-helper/data/systemd/$1.service.d/50-avalonos.conf"' _ "$unit"
    expect_bad_fixture "missing-$unit-private-tmp" bash -c 'sed -i.bak "/PrivateTmp=/d" "$2/rust/sc-helper/data/systemd/$1.service.d/50-avalonos.conf"' _ "$unit"
    expect_bad_fixture "missing-$unit-protect-home" bash -c 'sed -i.bak "/ProtectHome=/d" "$2/rust/sc-helper/data/systemd/$1.service.d/50-avalonos.conf"' _ "$unit"
    expect_bad_fixture "wrong-$unit-command" bash -c 'printf "[Service]\nExecStart=\nExecStart=/usr/bin/dnf5 automatic\n" > "$2/rust/sc-helper/data/systemd/$1.service.d/50-avalonos.conf"' _ "$unit"
done
expect_bad_fixture "short-avalonos-timeout" bash -c 'sed -i.bak "s/7800/7500/" "$1/rust/sc-helper/data/systemd/avalonos-autoupdate.service"' _
expect_bad_fixture "distribution-missing-marker" bash -c 'sed -i.bak "/user_agent=/d" "$1/rust/sc-helper/data/autoupdate/50-avalonos.conf"' _
expect_bad_fixture "distribution-wrong-section" bash -c 'sed -i.bak "s/\[commands\]/[wrong]/" "$1/rust/sc-helper/data/autoupdate/50-avalonos.conf"' _
expect_bad_fixture "distribution-missing-emitter" bash -c 'sed -i.bak "/emit_via=/d" "$1/rust/sc-helper/data/autoupdate/50-avalonos.conf"' _
expect_bad_fixture "reboot-when-changed" bash -c 'sed -i.bak "s/reboot = never/reboot = when-changed/" "$1/rust/sc-helper/data/autoupdate/security.conf"' _
expect_bad_fixture "security-wrong-upgrade-type" bash -c 'sed -i.bak "s/upgrade_type = security/upgrade_type = default/" "$1/rust/sc-helper/data/autoupdate/security.conf"' _
expect_bad_fixture "all-wrong-upgrade-type" bash -c 'sed -i.bak "s/upgrade_type = default/upgrade_type = security/" "$1/rust/sc-helper/data/autoupdate/all.conf"' _
expect_bad_fixture "reboot-command-in-conf" bash -c 'printf "reboot_command = /sbin/reboot\n" >> "$1/rust/sc-helper/data/autoupdate/50-avalonos.conf"' _
expect_bad_fixture "unit-success-action" bash -c 'printf "SuccessAction=reboot\n" >> "$1/rust/sc-helper/data/systemd/avalonos-autoupdate.service"' _
expect_bad_fixture "unit-failure-action" bash -c 'printf "FailureAction=poweroff\n" >> "$1/rust/sc-helper/data/systemd/avalonos-autoupdate.service"' _
expect_bad_fixture "unit-on-failure" bash -c 'printf "OnFailure=reboot.target\n" >> "$1/rust/sc-helper/data/systemd/avalonos-autoupdate.service"' _
expect_bad_fixture "unit-on-success" bash -c 'printf "OnSuccess=reboot.target\n" >> "$1/rust/sc-helper/data/systemd/avalonos-autoupdate.service"' _
expect_bad_fixture "unit-exec-start-post" bash -c 'printf "ExecStartPost=/usr/sbin/reboot\n" >> "$1/rust/sc-helper/data/systemd/avalonos-autoupdate.service"' _
expect_bad_fixture "unit-start-limit-action" bash -c 'printf "StartLimitAction=reboot\n" >> "$1/rust/sc-helper/data/systemd/avalonos-autoupdate.service"' _
expect_bad_fixture "timer-job-timeout-action" bash -c 'printf "JobTimeoutAction=poweroff\n" >> "$1/rust/sc-helper/data/systemd/avalonos-autoupdate.timer"' _
expect_bad_fixture "spec-percent-config" bash -c 'sed -i.bak "s|%{_datadir}/avalonos/autoupdate/security.conf|%config %{_datadir}/avalonos/autoupdate/security.conf|" "$1/packaging/rpm/avalonos-rs.spec"' _
expect_bad_fixture "spec-post-systemctl-reboot" bash -c 'sed -i.bak "s|%systemd_post avalonos-autoupdate.timer|%systemd_post avalonos-autoupdate.timer\nsystemctl reboot|" "$1/packaging/rpm/avalonos-rs.spec"' _
expect_bad_fixture "spec-postun-with-restart" bash -c 'sed -i.bak "s|%systemd_postun avalonos-autoupdate.timer|%systemd_postun_with_restart avalonos-autoupdate.timer|" "$1/packaging/rpm/avalonos-rs.spec"' _
expect_bad_fixture "preset-enables-timer" bash -c 'sed -i.bak "s|disable avalonos-autoupdate.timer|enable avalonos-autoupdate.timer|" "$1/packaging/rpm/avalonos-rs.spec"' _
expect_bad_fixture "rust-shutdown" bash -c 'printf "fn bad() { let _ = std::process::Command::new(\"shutdown\"); }\n" >> "$1/rust/sc-helper/src/bin/autoupdate-run.rs"' _
expect_bad_fixture "rust-kexec" bash -c 'printf "fn bad() { let _ = \"kexec\"; }\n" >> "$1/rust/sc-helper/src/bin/autoupdate-run.rs"' _
expect_bad_fixture "rust-reboot-command-before-tests" bash -c 'printf "reboot_command = bad\n#[cfg(test)]\nmod tests {}\n" > "$1/rust/sc-helper/src/autorun.rs"' _
expect_bad_fixture "rust-reboot-assignment-before-tests" bash -c 'printf "reboot = 1\n#[cfg(test)]\nmod tests {}\n" > "$1/rust/sc-helper/src/autorun.rs"' _
expect_bad_fixture "runner-missing-deprecated-conf" bash -c 'sed -i.bak "/dnf5-plugins\/automatic\.conf/d" "$1/rust/sc-helper/src/autorun.rs"' _
expect_bad_fixture "runner-deprecated-conf-only-in-tests" bash -c 'printf "pub fn ok() {}\n#[cfg(test)]\nmod tests { const P: &str = \"/etc/dnf/dnf5-plugins/automatic.conf\"; }\n" > "$1/rust/sc-helper/src/autorun.rs"' _
expect_bad_fixture "notify-systemctl-poweroff" bash -c 'printf "# systemctl poweroff\n" >> "$1/overlay/usr/libexec/avalonos/update-center-notify"' _

run_check "$ROOT" "$STRICT"
