#!/usr/bin/env python3
"""P-L22: exact fingerprint line forms are allowed; planted tokens are not."""
import json
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TQ = chr(39) * 3
cfg = (ROOT / ".gitleaks.toml").read_text().splitlines()
pats = []
for line in cfg:
    s = line.strip()
    if s.startswith(TQ) and s.endswith(TQ + ","):
        pats.append(s[3:-4])
    elif s.startswith(TQ) and s.endswith(TQ):
        pats.append(s[3:-3])
if len(pats) < 4:
    print(f"FAIL  expected at least 4 allowlist regexes, got {len(pats)}: {pats!r}")
    sys.exit(1)
compiled = [re.compile(p) for p in pats]

env = [l for l in (ROOT / "upstream.env").read_text().splitlines() if l.startswith("FEDORA_KEY_FPR=")]
keys = [l for l in (ROOT / "scripts/build-updates-img.sh").read_text().splitlines() if "36F612DC" in l]
pin = [l for l in (ROOT / "keys/PINNED-FINGERPRINTS").read_text().splitlines() if l.startswith("36F612DC")]
if len(env) != 1 or len(keys) != 1 or len(pin) != 1:
    print("FAIL  unexpected fingerprint line counts")
    sys.exit(1)
samples = [env[0], keys[0], pin[0]]
ok = 0
fail = 0
for line in samples:
    if any(p.search(line) for p in compiled):
        print("ok    allowlist matches tree line form")
        ok += 1
    else:
        print("FAIL  tree line not allowed")
        fail += 1
    planted = line + " planted-token"
    if any(p.search(planted) for p in compiled):
        print("FAIL  planted token on a fingerprint line is hidden")
        fail += 1
    else:
        print("ok    planted token on a fingerprint line is not allowed")
        ok += 1
if any("revision = " in p.pattern for p in compiled):
    print("ok    revision allowlist retained")
    ok += 1
else:
    print("FAIL  revision allowlist missing")
    fail += 1
# P-I34-011 must never allowlist the entire datastream path.
cfg_text = (ROOT / ".gitleaks.toml").read_text()
blocks = re.split(r"(?m)^\[\[allowlists\]\]\s*$", cfg_text)
p_i34 = [block for block in blocks[1:] if re.search(r'(?m)^description\s*=\s*["\']P-I34-011:', block)]
if len(p_i34) != 1:
    print(f"FAIL  expected one P-I34-011 allowlist, got {len(p_i34)}")
    fail += 1
elif re.search(r"(?m)^\s*paths\s*=", p_i34[0]):
    print("FAIL  P-I34-011 allowlist contains paths")
    fail += 1
else:
    print("ok    P-I34-011 allowlist has no paths")
    ok += 1
grub_pats = [re.compile(p) for p in pats if "GRUB2_PASSWORD" in p]
if len(grub_pats) != 1:
    print(f"FAIL  expected one GRUB sample regex, got {len(grub_pats)}")
    fail += 1
else:
    ds = ROOT / "packaging/rpm/scap-l2/ssg-avalonos-ds.xml"
    sample_lines = [l for l in ds.read_text().splitlines() if l.startswith("GRUB2_PASSWORD=grub.pbkdf2.sha512.")]
    if len(sample_lines) != 1:
        print(f"FAIL  expected one GRUB2_PASSWORD sample line, got {len(sample_lines)}")
        fail += 1
    elif grub_pats[0].search(sample_lines[0]):
        print("ok    P-I34 sample line is allowlisted")
        ok += 1
    else:
        print("FAIL  P-I34 sample line is not allowlisted")
        fail += 1
    planted = "AKIAIOSFODNN7EXAMPLE"
    if grub_pats[0].search(planted) or any(g.search("export AWS_SECRET=" + planted) for g in grub_pats):
        print("FAIL  P-I34 regex hides a planted key")
        fail += 1
    else:
        print("ok    P-I34 regex does not hide a planted key")
        ok += 1
    # A GRUB hash with extra trailing text must not be hidden.
    if sample_lines and grub_pats[0].search(sample_lines[0] + " extra"):
        print("FAIL  P-I34 regex hides trailing text on the sample line")
        fail += 1
    else:
        print("ok    P-I34 regex is anchored (no trailing text)")
        ok += 1

# Exercise gitleaks against the actual datastream path in a scratch tree.
gitleaks = shutil.which("gitleaks")
if not gitleaks:
    print("skip  gitleaks integration cases: gitleaks binary not found")
else:
    with tempfile.TemporaryDirectory() as tmp:
        scratch = Path(tmp)
        datastream = scratch / "packaging/rpm/scap-l2/ssg-avalonos-ds.xml"
        datastream.parent.mkdir(parents=True)
        report = scratch / "report.json"
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
        aws = "AKIA" + "".join(secrets.choice(alphabet) for _ in range(16))
        github = "ghp_" + "".join(secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789") for _ in range(36))

        real_ds = (ROOT / "packaging/rpm/scap-l2/ssg-avalonos-ds.xml").read_text()

        def scan(content):
            # P-M3-011 / SEC 5: scan a scratch copy of the real datastream with
            # the planted lines appended, at the datastream's repo path.
            datastream.write_text(real_ds + content + "\n")
            report.unlink(missing_ok=True)
            result = subprocess.run(
                [gitleaks, "detect", "--no-git", "--source", str(scratch),
                 "--config", str(ROOT / ".gitleaks.toml"), "--report-format", "json",
                 "--report-path", str(report)],
                capture_output=True, text=True,
            )
            if result.returncode not in (0, 1) or not report.exists():
                raise RuntimeError(f"gitleaks scan failed ({result.returncode}): {result.stderr}")
            findings = json.loads(report.read_text())
            return findings or []

        try:
            findings = scan("AWS_ACCESS_KEY_ID=" + aws + "\nGITHUB_TOKEN=" + github)
            found = {item.get("Secret") for item in findings}
            if aws in found and github in found:
                print("ok    synthetic AWS and GitHub tokens in datastream are reported")
                ok += 1
            else:
                print("FAIL  synthetic tokens in datastream were not both reported")
                fail += 1
            findings = scan("")
            if findings:
                print("FAIL  unmodified datastream (OCIL sample) was reported: "
                      + ", ".join(sorted({str(item.get("RuleID")) for item in findings})))
                fail += 1
            else:
                print("ok    OCIL sample in datastream is suppressed")
                ok += 1
        except (OSError, RuntimeError, ValueError) as exc:
            print(f"FAIL  gitleaks integration: {exc}")
            fail += 1

print(f"summary: {ok} ok, {fail} failed")
sys.exit(0 if fail == 0 else 1)
