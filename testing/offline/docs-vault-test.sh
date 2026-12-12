#!/usr/bin/env bash
# avalonos-docs vault: required notes, minimal .obsidian, spec file list, paths.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
VAULT="$ROOT/docs/avalonos-docs-vault"
SPEC="$ROOT/packaging/rpm/avalonos.spec"
MU="$ROOT/overlay/usr/bin/avalonos-make-user"
pass=0; fails=0
ok()  { echo "ok    $*"; pass=$((pass+1)); }
nok() { echo "FAIL  $*"; fails=$((fails+1)); }

[ -d "$VAULT/.obsidian" ] && ok "vault has .obsidian" || nok "missing .obsidian"
for f in app.json appearance.json core-plugins.json; do
    [ -f "$VAULT/.obsidian/$f" ] && ok "obsidian $f" || nok "missing .obsidian/$f"
done
for f in Welcome.md Install.md Network.md Monitors.md Updates.md GPU.md Hardening.md Partitions.md First-boot.md Root-account.md Resizing-partitions.md Bluetooth.md Waivers.md Scan.md Email-Alerts.md; do
    [ -s "$VAULT/$f" ] && ok "note $f" || nok "missing note $f"
done

# File list in the docs package (dot files must be explicit).
for needle in \
    '%dir %{_datadir}/avalonos' \
    '%dir %{_datadir}/avalonos/docs' \
    '%dir %{_datadir}/avalonos/docs/.obsidian' \
    '%{_datadir}/avalonos/docs/.obsidian/*' \
    '%{_datadir}/avalonos/docs/*.md'
do
    if grep -Fqx "$needle" "$SPEC"; then
        ok "spec $needle"
    else
        nok "spec missing $needle"
    fi
done

if grep -q 'DOCS_VAULT_SRC = "/usr/share/avalonos/docs"' "$MU" \
        && grep -q 'DOCS_VAULT_DEST_NAME = "AvalonOS-Docs"' "$MU"; then
    ok "make-user copies from /usr/share/avalonos/docs to ~/AvalonOS-Docs"
else
    nok "make-user vault paths"
fi

# Content facts (do not invent).
if grep -q 'EAP username and password are not supported' "$VAULT/Network.md" \
        && grep -q 'EAP-MSCHAPv2' "$VAULT/Network.md"; then
    ok "Network.md marks EAP username/password unsupported"
else
    nok "Network.md EAP note"
fi
if grep -q 'Super+P' "$VAULT/Monitors.md" && grep -q 'kanshi' "$VAULT/Monitors.md"; then
    ok "Monitors.md has Super+P and kanshi"
else
    nok "Monitors.md Super+P/kanshi"
fi
if grep -q 'https://avalonwavesoftware.github.io/AvalonOS/repo/\$releasever/\$basearch/' "$VAULT/Updates.md" \
        && grep -q 'gpgcheck=1' "$VAULT/Updates.md" \
        && grep -q 'repo_gpgcheck=1' "$VAULT/Updates.md" \
        && grep -q '/etc/yum.repos.d/avalonos.repo' "$VAULT/Updates.md" \
        && grep -q '/etc/pki/rpm-gpg/' "$VAULT/Updates.md"; then
    ok "Updates.md has baseurl, gpg checks, and points at avalonos.repo"
else
    nok "Updates.md repo facts"
fi
# R9-B1: shipped vault text must not contain the key-isolation name patterns.
if grep -R -E -q -i -- 'RPM-GPG-KEY-avalonos|rpm-signing-test@' "$VAULT"; then
    nok "vault contains a key file name or TEST UID"
else
    ok "vault has no key file names or TEST UID"
fi
if grep -q 'Secure Boot must be off' "$VAULT/GPU.md" \
        && grep -q 'LIBGL_ALWAYS_SOFTWARE=1' "$VAULT/GPU.md" \
        && grep -q 'avalonos.gpu=sw' "$VAULT/GPU.md"; then
    ok "GPU.md has Secure Boot, software-render, and avalonos.gpu=sw"
else
    nok "GPU.md GPU facts"
fi
if grep -Fq '[!IMPORTANT]' "$VAULT/Install.md" \
        && grep -Fq '[!IMPORTANT]' "$VAULT/Welcome.md" \
        && grep -Fq '**You need an internet connection to install AvalonOS.** The ISO is a net install: it downloads packages from Fedora and RPM Fusion mirrors while it installs. Plug in wired Ethernet before you start, since it'"'"'s the most reliable option.' "$VAULT/Install.md" \
        && grep -Fq '**You need an internet connection to install AvalonOS.** The ISO is a net install: it downloads packages from Fedora and RPM Fusion mirrors while it installs. Plug in wired Ethernet before you start, since it'"'"'s the most reliable option.' "$VAULT/Welcome.md"; then
    ok "Install.md and Welcome.md use the Marketing IMPORTANT net-install callout"
else
    nok "vault net-install IMPORTANT callout"
fi
if grep -Fq 'Plug in wired Ethernet before you start; you need an internet connection to install AvalonOS.' "$VAULT/Install.md"; then
    ok "Install.md has the before-boot internet reminder"
else
    nok "Install.md missing before-boot internet reminder"
fi
if grep -Fqx -- "- Dolphin is the file manager, picked so AvalonOS can build on KDE's ongoing work on network sharing." "$VAULT/Welcome.md"; then
    ok "Welcome.md has the Dolphin / KDE network-sharing line"
else
    nok "Welcome.md missing Dolphin / KDE network-sharing line"
fi

# First-boot copy must refuse overwrite and must not follow symlinks.
if grep -q 'os.path.lexists(dest)' "$MU" \
        && grep -q 'shutil.copytree(src, dest, symlinks=True, dirs_exist_ok=False)' "$MU" \
        && grep -q 'os.lstat(src)' "$MU" \
        && grep -q 'stat.S_ISLNK' "$MU" \
        && grep -q 'os.lchown' "$MU"; then
    ok "make-user copy is no-overwrite, no-follow, lchown"
else
    nok "make-user copy safety"
fi

if grep -Fq '`openscap-scanner` and `avalonos-scap-l2` are installed by default.' "$VAULT/Scan.md" \
        && grep -Fq 'openscap-scanner` comes from Fedora' "$VAULT/Scan.md"; then
    ok "Scan.md says both packages are installed by default (scanner from Fedora)"
else
    nok "Scan.md missing default-install / Fedora scanner wording"
fi

# P-L20-011: reports must not go to world-readable /tmp.
if grep -E -- '/tmp/avalonos-scap' "$VAULT/Scan.md"; then
    nok "Scan.md must not write reports under /tmp"
elif grep -Fq 'install -d -m 0700 /root/avalonos-scap' "$VAULT/Scan.md" \
        && grep -Fq 'umask 077' "$VAULT/Scan.md" \
        && grep -Fq '/root/avalonos-scap/arf.xml' "$VAULT/Scan.md" \
        && grep -Fiq 'review the report before sharing' "$VAULT/Scan.md"; then
    ok "Scan.md writes reports under a 0700 /root/avalonos-scap directory"
else
    nok "Scan.md missing 0700 report directory / review-before-sharing wording"
fi

# Every [[wikilink]] in the vault must resolve to a note.
broken=$(grep -oh '\[\[[^]|#]*' "$VAULT"/*.md | sed 's/^\[\[//' | sort -u | while IFS= read -r n; do [ -f "$VAULT/$n.md" ] || echo "$n"; done)
[ -z "$broken" ] && ok "all vault wikilinks resolve" || nok "broken vault wikilinks: $broken"
# Root account page (Master Chief 2026-12-03 10:23 PM CT): locked root fails
# CIS 5.4.2.4 in the scan; a password passes it; never an empty password.
R="$VAULT/Root-account.md"
if grep -Fq 'xccdf_org.ssgproject.content_rule_ensure_root_password_configured' "$R" \
        && grep -Fq 'CIS 5.4.2.4' "$R" && grep -Fq 'Ensure Authentication Required for Single User Mode' "$R" \
        && grep -Fq '**fails**' "$R" && grep -Fq '**passes**' "$R" \
        && grep -Fq 'no_empty_passwords_etc_shadow' "$R" && grep -Fq '7.2.2' "$R" \
        && grep -Fq 'accounts_passwords_pam_faillock_even_deny_root_or_root_unlock_time' "$R" \
        && grep -Fq '5.3.2.1.3' "$R" && grep -Fq 'never have an empty password' "$R" \
        && grep -Fq '[[Root-account]]' "$VAULT/Welcome.md" && grep -Fq '[[Root-account]]' "$VAULT/First-boot.md"; then
    ok "Root-account.md states the 5.4.2.4 fail/pass, 7.2.2, faillock root rule, and is linked"
else
    nok "Root-account.md missing required root-account facts or links"
fi
# 0.3.0 (Master Chief 2026-12-03 10:43 PM CT): area snip is Super+Shift+P (Mod+Shift+P).
NIRI="$ROOT/overlay/etc/niri/config.kdl"
if grep -Eq '^ *Mod\+Shift\+P .*grim -g' "$NIRI" && ! grep -Eq '^ *(Mod\+Print|Ctrl\+Shift\+P) ' "$NIRI" \
        && [ "$(grep -Ec '^ *Mod\+Shift\+P ' "$NIRI")" = 1 ] \
        && grep -Fq '**Super+Shift+P** — snip' "$VAULT/Welcome.md"; then
    ok "snip bind is Mod+Shift+P (once, old Mod+Print gone, no Ctrl+Shift+P) and documented"
else
    nok "snip bind / docs mismatch"
fi
# Resizing-partitions (Master Chief 2026-12-03 10:48 PM CT): rule IDs must
# exist in the shipped datastream; safe-copy, fstab and relabel steps present.
RP="$VAULT/Resizing-partitions.md"
DS="$ROOT/packaging/rpm/scap-l2/ssg-avalonos-ds.xml"
missing=$(grep -oE '`(partition_for|mount_option)_[a-z0-9_]+`' "$RP" | tr -d '`' | sort -u \
    | while IFS= read -r r; do grep -q "xccdf_org.ssgproject.content_rule_$r\"" "$DS" || echo "$r"; done)
if [ -z "$missing" ] && grep -Fq 'rsync -aAXH --numeric-ids' "$RP" && grep -Fq '.autorelabel' "$RP" \
        && grep -Fq 'emergency mode' "$RP" && grep -Fq 'lvextend -r' "$RP" && grep -Fq 'AvalonOS-CIS-report.html' "$RP" \
        && grep -Fq '[[Resizing-partitions]]' "$VAULT/Welcome.md"; then
    ok "Resizing-partitions.md: rule IDs exist in the datastream, safe steps present, linked"
else
    nok "Resizing-partitions.md: missing steps/link or unknown rule IDs: $missing"
fi
# 0.3.2 Email Alerts: page linked from Welcome, Hardening and Network; states
# the password file, the mandatory-TLS choice and the unchanged auditd target.
EA="$VAULT/Email-Alerts.md"
if grep -Fq '/etc/postfix/sasl_passwd' "$EA" && grep -Fq '0600' "$EA" && grep -Fq 'smtp_tls_security_level = verify' "$EA" && grep -Fq 'fingerprint' "$EA" && grep -Fq 'smtp_tls_CAfile' "$EA" \
        && grep -Fq '/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem' "$EA" && grep -Fq 'avalonos-relay-ca.pem' "$EA" \
        && grep -Fq 'Pin fingerprint' "$EA" && grep -Fq 'Custom CA file' "$EA" \
        && ! grep -Eiq 'security_level = encrypt|does not verify|not verified' "$EA" \
        && grep -Fq 'Relays without TLS are not supported' "$EA" && ! grep -Eiq 'security_level = may|allow(ed)? unencrypted|unencrypted relay' "$EA" \
        && grep -Fq 'smtp_tls_wrappermode = yes' "$EA" && grep -Fq 'action_mail_acct = root' "$EA" && grep -Fq 'loopback-only' "$EA" \
        && grep -Fq 'check-policy' "$EA" && grep -Fq 'A relay is required' "$EA" && grep -Fq 'smtp_tls_per_site' "$EA" \
        && ! grep -Fq 'tries to deliver directly' "$EA" \
        && grep -Fq 'Send test email' "$EA" && ! grep -q 'not-a-real-password' "$EA" \
        && grep -Fq '[[Email-Alerts]]' "$VAULT/Welcome.md" && grep -Fq '[[Email-Alerts]]' "$VAULT/Hardening.md" && grep -Fq '[[Email-Alerts]]' "$VAULT/Network.md"; then
    ok "Email-Alerts.md: password file, TLS choice, auditd target, test button; linked from Welcome/Hardening/Network"
else
    nok "Email-Alerts.md: missing facts or links"
fi
echo "docs-vault-test: $pass passed, $fails failed"
[ "$fails" -eq 0 ]
