#!/usr/bin/env python3
"""P-L22: exact fingerprint line forms are allowed; planted tokens are not.

P-L23-011: a missing gitleaks binary is a failure unless --allow-skip is
given (then the summary says SKIPPED, never a plain pass). Planted tokens
are also checked outside the datastream path. P-I47-011: a full GRUB
pbkdf2 value is reported by the custom rule; the OCIL sample is not.
"""
import json
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ALLOW_SKIP = "--allow-skip" in sys.argv[1:]
if any(a != "--allow-skip" for a in sys.argv[1:]):
    print("usage: gitleaks-allowlist-test.py [--allow-skip]")
    sys.exit(2)
skipped = False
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
grub_pats = [re.compile(p) for p in pats if p.startswith("(?m)^GRUB2_PASSWORD")]
if len(grub_pats) != 1:
    print(f"FAIL  expected one GRUB sample regex, got {len(grub_pats)}")
    fail += 1
else:
    ds = ROOT / "packaging/rpm/scap-l2/ssg-avalonos-ds.xml"
    sample_lines = [l for l in ds.read_text().splitlines() if l.startswith("GRUB2_" + "PASSWORD=" + "grub.pbkdf2.sha512.")]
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
    if ALLOW_SKIP:
        print("SKIP  gitleaks integration cases: gitleaks binary not found (--allow-skip)")
        skipped = True
    else:
        print("FAIL  gitleaks binary not found (pass --allow-skip to skip the integration cases)")
        fail += 1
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

        outside = scratch / "overlay/etc/avalonos-planted.conf"
        outside.parent.mkdir(parents=True)

        def scan(content, other=""):
            # P-M3-011 / SEC 5: scan a scratch copy of the real datastream with
            # the planted lines appended, at the datastream's repo path.
            # P-L23-011: `other` is planted in a file outside that path.
            datastream.write_text(real_ds + content + "\n")
            outside.write_text(other + "\n")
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
            aws2 = "AKIA" + "".join(secrets.choice(alphabet) for _ in range(16))
            findings = scan("", "AWS_ACCESS_KEY_ID=" + aws2)
            if aws2 in {item.get("Secret") for item in findings}:
                print("ok    synthetic AWS token outside the datastream path is reported")
                ok += 1
            else:
                print("FAIL  synthetic AWS token outside the datastream path was not reported")
                fail += 1
            hexd = "0123456789ABCDEF"
            grub = ("grub.pbkdf2.sha512.10000."
                    + "".join(secrets.choice(hexd) for _ in range(64)) + "."
                    + "".join(secrets.choice(hexd) for _ in range(128)))
            findings = scan("", "GRUB2_PASSWORD=" + grub)
            if any(item.get("RuleID") == "avalonos-grub-pbkdf2" for item in findings):
                print("ok    full-form GRUB pbkdf2 value is reported (P-I47)")
                ok += 1
            else:
                print("FAIL  full-form GRUB pbkdf2 value was not reported (P-I47)")
                fail += 1
            # L-11: scan each original false-positive line at its exact path,
            # with a separate key and then a key appended to that line.
            l11 = [block for block in blocks[1:] if 'L-11-011:' in block]
            if len(l11) != 1:
                raise ValueError("expected one L-11 allowlist")
            if "paths" in l11[0]:
                # gitleaks 8.30: a paths entry allowlists the whole file.
                print("FAIL  L-11 allowlist must not use paths")
                fail += 1
            else:
                print("ok    L-11 allowlist has no paths")
                ok += 1
            lines = [line.strip()[3:-4] for line in l11[0].splitlines()
                     if line.strip().startswith(TQ + "(?m)^")]
            if len(lines) != 3:
                raise ValueError("expected three L-11 line patterns")
            originals = [re.sub(r"\\(.)", r"\1", pattern[5:-1]) for pattern in lines]
            cases = list(zip(["testing/offline/gitleaks-allowlist-test.py",
                              "testing/offline/rust-parity-make-user.py",
                              "testing/offline/rust-parity-make-user.py"], originals))
            # QA-L3: fixed high-entropy fake keys avoid random entropy and stopword flakes.
            tokens = ["aB3dE5gH7jK9mN2pQ4rS6tV8wX1yZ0cF3hJ5kL7n",
                      "bC4eF6hJ8kM0nP3qR5sT7vW9xY2zA1dG4jK6mN8p",
                      "cD5fG7jK9mN1pQ4rS6tV8wX0yZ3aB2eH5kL7nP9q",
                      "dE6gH8kL0nP2qR5sT7vW9xY1zA4bC3fJ6mN8pQ0r",
                      "eF7hJ9mN1pQ3rS6tV8wX0yZ2aB5cD4gK7nP9qR1s",
                      "fG8jK0nP2qR4sT7vW9xY1zA3bC6dE5hL8pQ0rS2t"]
            for case_index, (rel, original) in enumerate(cases):
                target = scratch / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(original + "\n")
                if scan(""):
                    print(f"FAIL  L-11 original line reported in {rel}")
                    fail += 1
                else:
                    print(f"ok    L-11 original line suppressed in {rel}")
                    ok += 1
                for separator_index, suffix in enumerate(("\n", " ")):
                    token = tokens[case_index * 2 + separator_index]
                    target.write_text(original + suffix + "api_key = \"" + token + "\"\n")
                    findings = scan("")
                    if any(token in str(item.get("Secret", "")) or token in str(item.get("Match", "")) for item in findings):
                        print(f"ok    L-11 planted key reported in {rel} (separator {suffix!r})")
                        ok += 1
                    else:
                        print(f"FAIL  L-11 planted key hidden in {rel} (separator {suffix!r})")
                        fail += 1
                target.unlink()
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

print(f"summary: {ok} ok, {fail} failed" + (" (gitleaks integration SKIPPED)" if skipped else ""))
sys.exit(0 if fail == 0 else 1)
