#!/usr/bin/env bash
# Offline test of the Email Alerts root helper, its polkit files, the cis-apply
# relay rule and the packaging (0.3.2-b: the relay is always TLS; 0.3.2-c: also
# with no relay, a relay-less set only for an address on this machine, TLS policy
# overrides refused, and (P-H5) the relay certificate is always verified: modes
# public / pin / ca). Fake values
# only: smtp.example.test, port 587, user test, password not-a-real-password,
# alerts@example.test. Every tool the helper calls is a fake; paths are
# rewritten in a copy.
#   --negative-control  break the helper (TLS not enforced; password logged)
#                       and expect the matching checks to FAIL.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
HELPER="$ROOT/overlay/usr/libexec/avalonos/email-alerts-helper"
POLICY="$ROOT/overlay/usr/share/polkit-1/actions/com.avalonwave.avalonos.email-alerts.policy"
RULES="$ROOT/overlay/usr/share/polkit-1/rules.d/50-avalonos-email-alerts.rules"
CIS="$ROOT/overlay/usr/libexec/avalonos/cis-apply"
SPEC="$ROOT/packaging/rpm/avalonos.spec"
PW=not-a-real-password
neg=0; [ "${1:-}" = --negative-control ] && neg=1
pass=0; fails=0
ok() { echo "ok    $1"; pass=$((pass + 1)); }
nok() { echo "FAIL  $1"; fails=$((fails + 1)); }
chk() { local d=$1; shift; if "$@"; then ok "$d"; else nok "$d"; fi; }
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
mkdir -p "$T/bin" "$T/etc/postfix" "$T/etc/avalonos" "$T/run" "$T/logs"
chmod 0755 "$T" "$T/etc" "$T/etc/postfix" "$T/etc/avalonos"

# ---- fakes ------------------------------------------------------------------
fake() { # name body
    { printf '#!/bin/bash\nprintf "%%s\\n" "$0 $*" >> %q/logs/argv.log\nenv > %q/logs/env.$(basename "$0").$$\n' "$T" "$T"; cat; } > "$T/bin/$1"
    chmod 0755 "$T/bin/$1"
}
fake postconf <<'F'
dir=; mode=; args=()
while [ $# -gt 0 ]; do case $1 in -c) dir=$2; shift ;; -e) mode=e ;; -X) mode=X ;; -h) mode=h ;; -P) mode=P ;; -x) ;; *) args+=("$1") ;; esac; shift; done
cf=$dir/main.cf; touch "$cf"
case $mode in
  h) case ${args[0]} in
       default_database_type) echo hash ;;
       smtp_tls_security_level) if [ -f "${0%/bin/*}/weak-level" ]; then echo encrypt; else sed -n "s/^smtp_tls_security_level *= *//p" "$cf" | tail -1; fi ;;
       mydestination) cat "${0%/bin/*}/mydestination" 2>/dev/null || echo "avalonos.example.test, localhost.example.test, localhost" ;;
       *) sed -n "s/^${args[0]} *= *//p" "$cf" | tail -1 ;;
     esac ;;
  P) cat "${0%/bin/*}/master.ov" 2>/dev/null || : ;;
  e) for kv in "${args[@]}"; do k=${kv%% =*}; grep -v "^$k *=" "$cf" > "$cf.t"; printf '%s\n' "$kv" >> "$cf.t"; mv "$cf.t" "$cf"; done
     if [ -e "${0%/bin/*}/rc.postconf" ]; then exit 1; fi
     if [ -e "${0%/bin/*}/kill.postconf" ]; then kill -9 "$PPID"; fi ;;
  X) for k in "${args[@]}"; do grep -v "^$k *=" "$cf" > "$cf.t"; mv "$cf.t" "$cf"; done ;;
esac
F
fake postmap <<'F'
base=${0%/bin/*}
cp "$1" "$1.db"; chmod 0644 "$1.db"
exit "$(cat "$base/rc.postmap" 2>/dev/null || echo 0)"
F
fake newaliases <<'F'
exit "$(cat "${0%/bin/*}/rc.newaliases" 2>/dev/null || echo 0)"
F
fake postsuper <<'F'
:
F
fake systemctl <<'F'
exit "$(cat "${0%/bin/*}/rc.systemctl" 2>/dev/null || echo 0)"
F
fake sendmail <<'F'
base=${0%/bin/*}
cat > "$base/logs/sent.mail"
id=$(sed -n 's/^Message-ID: <\(.*\)>$/\1/p' "$base/logs/sent.mail")
st=$(cat "$base/send.status" 2>/dev/null || echo sent)
[ "$st" = none ] && exit 0
printf 'ABC123: message-id=<%s>\n' "$id" >> "$base/logs/journal"
case $st in
    fwd-*)  # real Postfix: local delivers root via the alias, then smtp relays the copy
        st=${st#fwd-}
        printf 'ABC123: to=<root@host.example.test>, orig_to=<root>, relay=local, status=sent (forwarded as DEF456)\n' >> "$base/logs/journal"
        [ "$st" = none ] && exit 0
        printf 'DEF456: to=<alerts@example.test>, orig_to=<root>, relay=smtp.example.test[192.0.2.1]:587, status=%s (fake)\n' "$st" >> "$base/logs/journal" ;;
    *) printf 'ABC123: to=<alerts@example.test>, orig_to=<root>, relay=smtp.example.test[192.0.2.1]:587, status=%s (fake)\n' "$st" >> "$base/logs/journal" ;;
esac
# the reason in the parentheses can be overridden to test the tls/auth mapping
if [ -e "$base/send.reason" ]; then sed -i "s/(fake)/($(cat "$base/send.reason"))/" "$base/logs/journal"; fi
exit 0
F
fake journalctl <<'F'
base=${0%/bin/*}
if [ -e "$base/journal.track" ]; then printf 'call\n' >> "$base/journal.calls"; fi
if [ -e "$base/journal.fail" ]; then exit 1; fi
if [ -e "$base/journal.fail-once" ]; then
    rm -f "$base/journal.fail-once"
    cat "$base/logs/journal"
    exit 1
fi
if [ -e "$base/journal.large" ]; then
    awk 'NR == 1 { print; sub(/^ABC123:/, "WRONG:"); duplicate=$0; next }
         { print }
         END { for (i=0; i<30000; i++) print "unrelated journal line padding 012345678901234567890123456789"; print duplicate }' "$base/logs/journal"
else
    cat "$base/logs/journal" 2>/dev/null || :
fi
F
fake logger <<'F'
printf '%s\n' "$*" >> "${0%/bin/*}/logs/logger.log"
F

mkhelper() { # src dst
    sed -e "s#^ALIASES=.*#ALIASES=$T/etc/aliases#" \
        -e "s#^POSTFIX_DIR=.*#POSTFIX_DIR=$T/etc/postfix#" \
        -e "s#^SASL=.*#SASL=$T/etc/postfix/sasl_passwd#" \
        -e "s#^CAFILE=.*#CAFILE=$T/etc/postfix/avalonos-relay-ca.pem#" \
        -e "s#^STATE_DIR=.*#STATE_DIR=$T/etc/avalonos#" \
        -e "s#^STATE=.*#STATE=$T/etc/avalonos/email-alerts.conf#" \
        -e "s#^LOCK=.*#LOCK=$T/run/email-alerts.lock#" \
        -e "s#^POSTCONF=.*#POSTCONF=$T/bin/postconf#" \
        -e "s#^POSTMAP=.*#POSTMAP=$T/bin/postmap#" \
        -e "s#^POSTSUPER=.*#POSTSUPER=$T/bin/postsuper#" \
        -e "s#^TXN=.*#TXN=$T/etc/avalonos/.txn#" \
        -e "s#^STDIN_WAIT=.*#STDIN_WAIT=2#" \
        -e "s#^NEWALIASES=.*#NEWALIASES=$T/bin/newaliases#" \
        -e "s#^SENDMAIL=.*#SENDMAIL=$T/bin/sendmail#" \
        -e "s#^SYSTEMCTL=.*#SYSTEMCTL=$T/bin/systemctl#" \
        -e "s#^JOURNALCTL=.*#JOURNALCTL=$T/bin/journalctl#" \
        -e "s#^LOGGER=.*#LOGGER=$T/bin/logger#" \
        -e "s#^RESTORECON=.*#RESTORECON=$T/bin/no-restorecon#" \
        -e "s#^TEST_WAIT=.*#TEST_WAIT=4#" "$1" > "$2"
    chmod 0755 "$2"
}
H=$T/helper
if [ "$neg" = 1 ]; then
    sed -e 's/set smtp_tls_security_level = verify/set smtp_tls_security_level = may/' \
        -e 's/^            pw=$/            note "debug $pw"; pw=/' "$HELPER" > "$T/broken"
    cmp -s "$HELPER" "$T/broken" && { echo "negative control: mutation did not apply"; exit 1; }
    mkhelper "$T/broken" "$H"
else
    mkhelper "$HELPER" "$H"
fi
grep -q "$T/bin/postconf" "$H" && ! grep -qE '^(POSTCONF|SENDMAIL|JOURNALCTL)=/usr' "$H" || { echo "path rewrite failed"; exit 1; }

printf 'inet_interfaces = loopback-only\nmynetworks_style = host\nsmtp_tls_security_level = may\n' > "$T/etc/postfix/main.cf"
printf 'mailer-daemon:\tpostmaster\npostmaster:\troot\n#root:\tmarc\nroot:\told@example.test\n' > "$T/etc/aliases"
chmod 0644 "$T/etc/aliases"

OUT=$T/logs/stdout.all
run() { # cmd [stdin-file]; sets rc and out
    local in=${2:-/dev/null}
    out=$("$H" "$1" < "$in" 2>>"$T/logs/stderr.all"); rc=$?
    printf '%s\n' "$out" >> "$OUT"
}
cf() { cat "$T/etc/postfix/main.cf"; }
has() { grep -Fxq -- "$1" "$T/etc/postfix/main.cf"; }
mode() { stat -c %a "$1"; }
input() { printf '%s' "$1" > "$T/in"; }
snap() { (cd "$T/etc" && find . -type f -exec sha256sum {} + | sort) ; }

# ---- static: polkit, packaging ----------------------------------------------
chk "helper is mode 0755 and bash -n clean" sh -c '[ "$(stat -c %a "$1")" = 755 ] && bash -n "$1"' sh "$HELPER"
chk "polkit action: allow_any no, allow_inactive no, allow_active auth_admin" \
    sh -c 'grep -q "<allow_any>no</allow_any>" "$1" && grep -q "<allow_inactive>no</allow_inactive>" "$1" && grep -q "<allow_active>auth_admin</allow_active>" "$1"' sh "$POLICY"
chk "polkit action exec.path is the helper" grep -q 'org.freedesktop.policykit.exec.path">/usr/libexec/avalonos/email-alerts-helper<' "$POLICY"
chk "polkit action XML is well formed" python3 -c 'import sys,xml.dom.minidom as m; m.parse(sys.argv[1])' "$POLICY"
chk "polkit rule (P-I91): active local wheel AUTH_ADMIN, others NO, root NOT_HANDLED, no YES/KEEP" \
    sh -c 'grep -q "isInGroup(\"wheel\") && subject.local && subject.active" "$1" && grep -q "polkit.Result.AUTH_ADMIN;" "$1" && grep -q "return polkit.Result.NO;" "$1" && grep -q "subject.user === \"root\"" "$1" && ! grep -Eq "Result\.(YES|AUTH_ADMIN_KEEP|AUTH_SELF)" "$1" && grep -q "com.avalonwave.avalonos.email-alerts" "$1"' sh "$RULES"
for p in '%{_libexecdir}/avalonos/email-alerts-helper' '%{_datadir}/polkit-1/actions/com.avalonwave.avalonos.email-alerts.policy' '%{_datadir}/polkit-1/rules.d/50-avalonos-email-alerts.rules'; do
    chk "spec %files cis lists $p" awk -v p="$p" '/^%files([[:space:]]|$)/{f=($2=="cis"); next} /^%(package|changelog|description|post|pre|preun|postun|posttrans|triggerin)([[:space:]]|$)/{f=0} f && $0==p {found=1} END{exit !found}' "$SPEC"
done
chk "avalonos-cis Requires cyrus-sasl-plain and polkit" \
    awk '/^%package cis$/{f=1;next} /^%(package|description)/{f=0} f && /^Requires:[[:space:]]+cyrus-sasl-plain$/{a=1} f && /^Requires:[[:space:]]+polkit$/{b=1} END{exit !(a&&b)}' "$SPEC"
chk "kickstart installs cyrus-sasl-plain" grep -qx cyrus-sasl-plain "$ROOT/kickstart/packages.inc"
for p in ./usr/libexec/avalonos/email-alerts-helper ./usr/share/polkit-1/actions/com.avalonwave.avalonos.email-alerts.policy ./usr/share/polkit-1/rules.d/50-avalonos-email-alerts.rules; do
    chk "overlay.manifest lists $p" grep -q "	$p\$" "$ROOT/packaging/overlay.manifest"
done
chk "auditd keeps action_mail_acct = root" grep -qx 'action_mail_acct = root' "$ROOT/overlay/usr/share/avalonos/cis/auditd.conf"
chk "helper never touches inet_interfaces or mynetworks_style" sh -c '! grep -Eq "(postfix_set|postfix_unset|-e|-X).*(inet_interfaces|mynetworks)" "$1"' sh "$HELPER"

# ---- status (empty) ---------------------------------------------------------
run status
chk "status with nothing saved" test "$out" = $'address=\nrelay=\nport=\nuser=\npassword=unset\ntls_mode=\ntls_pin=\ntls_ca=unset'

# ---- set: relay + login -----------------------------------------------------
input $'address=alerts@example.test\nrelay=smtp.example.test\nport=587\nuser=test\npassword='"$PW"$'\n'
run set "$T/in"
chk "set relay+login prints ok" sh -c '[ "$1" = 0 ] && [ "$2" = ok ]' sh "$rc" "$out"
chk "aliases: exactly one root line, the new address" sh -c '[ "$(grep -cE "^[[:space:]]*root[[:space:]]*:" "$1")" = 1 ] && grep -qx "root: alerts@example.test" "$1" && grep -q "^#root:" "$1" && grep -q "^postmaster:" "$1"' sh "$T/etc/aliases"
chk "aliases keeps mode 0644" test "$(mode "$T/etc/aliases")" = 644
chk "newaliases ran" grep -q '/newaliases' "$T/logs/argv.log"
chk "relayhost = [smtp.example.test]:587" has 'relayhost = [smtp.example.test]:587'
chk "smtp_tls_security_level = verify (mandatory TLS, replaces the old may; no wrappermode on 587)" sh -c 'grep -Fxq "smtp_tls_security_level = verify" "$1" && ! grep -Eq "smtp_tls_security_level = (may|none)" "$1" && ! grep -q "smtp_tls_wrappermode" "$1"' sh "$T/etc/postfix/main.cf"
chk "smtp_sasl_auth_enable = yes" has 'smtp_sasl_auth_enable = yes'
chk "smtp_sasl_password_maps = hash:<sasl_passwd>" has "smtp_sasl_password_maps = hash:$T/etc/postfix/sasl_passwd"
chk "SASL only over TLS: noanonymous in smtp_sasl_security_options and smtp_sasl_tls_security_options" \
    sh -c 'grep -Fxq "smtp_sasl_security_options = noanonymous" "$1" && grep -Fxq "smtp_sasl_tls_security_options = noanonymous" "$1" && ! grep -q noplaintext "$1"' sh "$T/etc/postfix/main.cf"
chk "helper has no code path that sets TLS level may, none, encrypt or an unencrypted option (code, not comments)" sh -c '! grep -v "^[[:space:]]*#" "$1" | grep -Eq "security_level *= *(may|none|encrypt)|unencrypted"' sh "$HELPER"
chk "inet_interfaces and mynetworks_style unchanged" sh -c 'grep -Fxq "inet_interfaces = loopback-only" "$1" && grep -Fxq "mynetworks_style = host" "$1"' sh "$T/etc/postfix/main.cf"
chk "sasl_passwd is 0600 with [relay]:port user:password" sh -c '[ "$(stat -c %a "$1")" = 600 ] && [ "$(cat "$1")" = "[smtp.example.test]:587 test:not-a-real-password" ]' sh "$T/etc/postfix/sasl_passwd"
chk "postmap map is 0600" test "$(mode "$T/etc/postfix/sasl_passwd.db")" = 600
chk "postmap got only the file path" grep -qx "$T/bin/postmap $T/etc/postfix/sasl_passwd" "$T/logs/argv.log"
chk "state file 0644, no password" sh -c '[ "$(stat -c %a "$1")" = 644 ] && grep -qx "RELAY=smtp.example.test" "$1" && grep -qx "USER=test" "$1" && ! grep -q "not-a-real" "$1"' sh "$T/etc/avalonos/email-alerts.conf"
chk "postfix reloaded" grep -q "systemctl reload-or-restart postfix.service" "$T/logs/argv.log"
chk "transaction directory is gone after a successful set" test ! -e "$T/etc/avalonos/.txn"
run managed-relay
chk "managed-relay prints [relay]:port" test "$out" = "[smtp.example.test]:587"
run status
chk "status: values, password=set, never the password" test "$out" = $'address=alerts@example.test\nrelay=smtp.example.test\nport=587\nuser=test\npassword=set\ntls_mode=public\ntls_pin=\ntls_ca=unset'

# ---- keep_password ----------------------------------------------------------
before=$(sha256sum < "$T/etc/postfix/sasl_passwd")
input $'address=alerts@example.test\nrelay=smtp.example.test\nport=587\nuser=test\nkeep_password=yes\n'
run set "$T/in"
chk "keep_password with same relay/user: ok, sasl_passwd unchanged" sh -c '[ "$1" = ok ] && [ "$2" = "$3" ]' sh "$out" "$before" "$(sha256sum < "$T/etc/postfix/sasl_passwd")"
input $'address=alerts@example.test\nrelay=smtp.example.test\nport=587\nuser=other\nkeep_password=yes\n'
run set "$T/in"
chk "keep_password with another user: invalid: password" sh -c '[ "$1" = 2 ] && [ "$2" = "invalid: password" ]' sh "$rc" "$out"

# ---- port 465 = implicit TLS (wrappermode) -----------------------------------
input $'address=alerts@example.test\nrelay=smtp.example.test\nport=465\nuser=test\npassword='"$PW"$'\n'; run set "$T/in"
chk "port 465: encrypt + smtp_tls_wrappermode = yes, relayhost [..]:465" sh -c '[ "$1" = ok ] && grep -Fxq "smtp_tls_security_level = verify" "$2" && grep -Fxq "smtp_tls_wrappermode = yes" "$2" && grep -Fxq "relayhost = [smtp.example.test]:465" "$2"' sh "$out" "$T/etc/postfix/main.cf"
input $'address=alerts@example.test\nrelay=smtp.example.test\nport=587\nuser=test\npassword='"$PW"$'\n'; run set "$T/in"
chk "back to 587: wrappermode removed again, still encrypt" sh -c 'grep -Fxq "smtp_tls_security_level = verify" "$1" && ! grep -q "smtp_tls_wrappermode" "$1"' sh "$T/etc/postfix/main.cf"
input $'address=alerts@example.test\nrelay=smtp.example.test\nport=587\nuser=test\npassword='"$PW"$'\n'; run set "$T/in"

# ---- invalid input leaves everything unchanged ------------------------------
good=$'address=alerts@example.test\nrelay=smtp.example.test\nport=587\nuser=test\npassword='"$PW"
bad() { # label expected-field payload
    local s; s=$(snap); printf '%s' "$3" > "$T/in"; run set "$T/in"
    if [ "$rc" = 2 ] && [ "$out" = "invalid: $2" ] && [ "$(snap)" = "$s" ]; then ok "rejects $1 -> invalid: $2, nothing changed"; else nok "rejects $1 (rc=$rc out=$out)"; fi
}
bad "address without TLD" address $'address=alerts@example\n'
bad "address a@b.c" address $'address=a@b.c\n'
bad "address a@-b.test" address $'address=a@-b.test\n'
bad "address with space" address $'address=al erts@example.test\n'
bad "address with newline injection" input $'address=alerts@example.test\nroot: evil@example.test\n'
bad "relay with port" relay $'address=alerts@example.test\nrelay=smtp.example.test:25\nport=587\n'
bad "relay in brackets" relay $'address=alerts@example.test\nrelay=[smtp.example.test]\nport=587\n'
bad "port 0" port $'address=alerts@example.test\nrelay=smtp.example.test\nport=0\n'
bad "port 65536" port $'address=alerts@example.test\nrelay=smtp.example.test\nport=65536\n'
bad "port 58a" port $'address=alerts@example.test\nrelay=smtp.example.test\nport=58a\n'
bad "user with colon" user $'address=alerts@example.test\nrelay=smtp.example.test\nport=587\nuser=te:st\npassword=x\n'
bad "user without relay" user $'address=alerts@example.test\nuser=test\npassword=x\n'
bad "login without password" password $'address=alerts@example.test\nrelay=smtp.example.test\nport=587\nuser=test\n'
bad "empty password" password $'address=alerts@example.test\nrelay=smtp.example.test\nport=587\nuser=test\npassword=\n'
bad "password with CR" password "$good"$'\r\n'
bad "password with leading space" password $'address=alerts@example.test\nrelay=smtp.example.test\nport=587\nuser=test\npassword= x\n'
bad "password with trailing space" password $'address=alerts@example.test\nrelay=smtp.example.test\nport=587\nuser=test\npassword=x \n'
bad "unknown key" input $'address=alerts@example.test\nrelayhost=evil\n'
bad "duplicate key" input $'address=alerts@example.test\naddress=other@example.test\n'
bad "line without =" input $'address=alerts@example.test\nnonsense\n'
printf 'address=alerts@example.test\npassword=a\0b\n' > "$T/in"; s=$(snap); run set "$T/in"
chk "rejects a NUL byte -> invalid: input, nothing changed" sh -c '[ "$1" = 2 ] && [ "$2" = "invalid: input" ] && [ "$3" = "$4" ]' sh "$rc" "$out" "$s" "$(snap)"
{ printf 'address=alerts@example.test\nuser='; head -c 13000 /dev/zero | tr '\0' a; } > "$T/in"; s=$(snap); run set "$T/in"
chk "rejects input over 12288 bytes -> invalid: input" sh -c '[ "$1" = 2 ] && [ "$2" = "invalid: input" ] && [ "$3" = "$4" ]' sh "$rc" "$out" "$s" "$(snap)"

# ---- test email -------------------------------------------------------------
expect_test() { # label status reason want
    echo "$2" > "$T/send.status"; : > "$T/logs/journal"
    if [ -n "$3" ]; then echo "$3" > "$T/send.reason"; else rm -f "$T/send.reason"; fi
    run test
    chk "test email, $1 -> '$4' (rc $5)" sh -c '[ "$1" = "$2" ] && [ "$3" = "$4" ]' sh "$out" "$4" "$rc" "$5"
}
expect_test "delivery sent" sent "" ok 0

# The first matching line precedes more than a pipe buffer of journal output.
# A later match has a different queue ID, so success also checks first-match wins.
touch "$T/journal.large"
expect_test "large journal, first matching queue ID" sent "" ok 0

# Recreate the original early-exit pipeline without the new failure guard, so
# this control proves that the large producer actually triggers SIGPIPE.
mkhelper "$HELPER" "$T/helper.sigpipe.base"
sed 's/!found \&\& index($0, id) { sub(\/:.\*\/, "", $1); print $1; found=1 }/index($0, id) { sub(\/:.\*\/, "", $1); print $1; exit }/; s/) || qid=$/)/' "$T/helper.sigpipe.base" > "$T/helper.sigpipe"
chmod 0755 "$T/helper.sigpipe"
if cmp -s "$T/helper.sigpipe.base" "$T/helper.sigpipe"; then
    nok "SIGPIPE negative control mutation applied"
else
    : > "$T/logs/journal"
    sigpipe_out=$("$T/helper.sigpipe" test 2>>"$T/logs/stderr.all"); sigpipe_rc=$?
    chk "SIGPIPE negative control: original lookup exits 141 silently" sh -c '[ "$1" = 141 ] && [ -z "$2" ]' sh "$sigpipe_rc" "$sigpipe_out"
fi
rm -f "$T/journal.large"

# A producer may emit a match and then fail; discard that partial result and
# retry instead of exiting silently or treating the failed read as successful.
touch "$T/journal.fail-once" "$T/journal.track"
expect_test "transient journal failure is retried" sent "" ok 0
chk "transient failure discards partial queue ID and retries lookup" sh -c '[ ! -e "$1/journal.fail-once" ] && [ "$(wc -l < "$1/journal.calls")" -eq 3 ]' sh "$T"
rm -f "$T/journal.track"
touch "$T/journal.fail"
expect_test "persistent journal failure reports failed" sent "" failed 1
rm -f "$T/journal.fail"

expect_test "bounced" bounced "" failed 1
expect_test "deferred" deferred "" failed 1
expect_test "no result in time" none "" failed 1
expect_test "forwarded then sent" fwd-sent "" ok 0
expect_test "forwarded then bounced" fwd-bounced "" failed 1
expect_test "forwarded then deferred" fwd-deferred "" failed 1
expect_test "forwarded then no result" fwd-none "" failed 1
expect_test "TLS required but not offered" fwd-deferred "TLS is required, but was not offered by host smtp.example.test[192.0.2.1]" "failed: tls" 1
expect_test "TLS handshake failure" fwd-deferred "Cannot start TLS: handshake failure" "failed: tls" 1
expect_test "TLS library problem" deferred "TLS library problem: error:0A000126" "failed: tls" 1
expect_test "SASL auth refused" fwd-deferred "SASL authentication failed; server smtp.example.test[192.0.2.1] said: 535 5.7.8 bad" "failed: auth" 1
expect_test "relay name with tls in a refused connection" fwd-deferred "connect to tls.ssl.example.test[192.0.2.1]:587: Connection refused" failed 1
expect_test "relay name with tls in a SASL failure stays auth" fwd-deferred "SASL authentication failed; server tls.example.test[192.0.2.1] said: 535 5.7.8 bad" "failed: auth" 1
expect_test "connection refused" fwd-deferred "connect to smtp.example.test[192.0.2.1]:587: Connection refused" failed 1
rm -f "$T/send.reason"
chk "a relay NAME containing tls/ssl is not read as a TLS failure (only the reason is classified)" sh -c '
    f=$(sed -n "/^classify_reason()/,/^}/p" "$1"); eval "$f"
    [ "$(classify_reason "XYZ: to=<a@b.test>, relay=tls.ssl.example.test[192.0.2.1]:587, dsn=4.4.1, status=deferred (connect refused)")" = other ]' sh "$HELPER"
echo fwd-deferred > "$T/send.status"; : > "$T/logs/journal"; : > "$T/logs/argv.log"; run test
chk "a failed test message is removed from the queue (postsuper -d DEF456)" grep -qx "$T/bin/postsuper -d DEF456" "$T/logs/argv.log"
echo sent > "$T/send.status"; : > "$T/logs/journal"; : > "$T/logs/argv.log"; run test
chk "a delivered test message is left alone (no postsuper)" sh -c '! grep -q postsuper "$1"' sh "$T/logs/argv.log"
id1=$(sed -n 's/^Message-ID: <\(.*\)>$/\1/p' "$T/logs/sent.mail"); run test
id2=$(sed -n 's/^Message-ID: <\(.*\)>$/\1/p' "$T/logs/sent.mail")
chk "test Message-ID is a random UUID, different every run (P-I93)" sh -c 'echo "$1" | grep -Eq "^avalonos-email-alerts-test\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}@localhost$" && [ "$1" != "$2" ]' sh "$id1" "$id2"
chk "test email went to root with a test subject" sh -c 'grep -qx "To: root" "$1" && grep -q "^Subject: AvalonOS Email Alerts test" "$1"' sh "$T/logs/sent.mail"
chk "sendmail got only -i root" grep -qx "$T/bin/sendmail -i root" "$T/logs/argv.log"
# A hand-edited weaker level must be repaired before the test message is sent.
sed -i 's/^smtp_tls_security_level = .*/smtp_tls_security_level = encrypt/' "$T/etc/postfix/main.cf"
: > "$T/logs/journal"; : > "$T/logs/argv.log"; run test
chk "test repairs hand-edited encrypt before sending" sh -c '[ "$1" = ok ] && grep -Fxq "smtp_tls_security_level = verify" "$2" && grep -q "/sendmail" "$3"' sh "$out" "$T/etc/postfix/main.cf" "$T/logs/argv.log"
: > "$T/weak-level"; : > "$T/logs/argv.log"; run test
chk "test refuses to send if postconf still reports encrypt" sh -c '[ "$1" = 1 ] && [ "$2" = "failed: policy" ] && ! grep -q "/sendmail" "$3"' sh "$rc" "$out" "$T/logs/argv.log"
rm -f "$T/weak-level"



# ---- relay without login, then no relay -------------------------------------
input $'address=alerts@example.test\nrelay=smtp.example.test\nport=25\nuser=\n'
run set "$T/in"
chk "relay without login: relayhost set, still encrypt, SASL settings and files removed" \
    sh -c '[ "$1" = ok ] && grep -Fxq "relayhost = [smtp.example.test]:25" "$2" && grep -Fxq "smtp_tls_security_level = verify" "$2" && ! grep -q "^smtp_sasl" "$2" && [ ! -e "$3" ] && [ ! -e "$3.db" ]' sh "$out" "$T/etc/postfix/main.cf" "$T/etc/postfix/sasl_passwd"
input $'address=alerts@example.test\nrelay=\nport=587\n'; s=$(snap); run set "$T/in"
chk "P-M9: no relay and an address that is not on this machine -> invalid: relay, nothing changed" sh -c '[ "$1" = 2 ] && [ "$2" = "invalid: relay" ] && [ "$3" = "$4" ]' sh "$rc" "$out" "$s" "$(snap)"
input $'address=alerts@avalonos.example.test\nrelay=\nport=587\n'; run set "$T/in"
chk "P-M9: no relay, address on this machine: ok; relayhost, wrappermode, SASL keys and map gone; encrypt floor kept; alias set" \
    sh -c '[ "$1" = ok ] && ! grep -Eq "^(relayhost|smtp_tls_wrappermode|smtp_sasl)" "$2" && grep -Fxq "smtp_tls_security_level = verify" "$2" && grep -qx "root: alerts@avalonos.example.test" "$3" && [ ! -e "$4" ] && [ ! -e "$4.db" ]' sh "$out" "$T/etc/postfix/main.cf" "$T/etc/aliases" "$T/etc/postfix/sasl_passwd"
for a in alerts@LOCALHOST.example.test alerts@avalonos.example.test; do
    input "address=$a"$'\nrelay=\nport=587\n'; run set "$T/in"
    chk "P-M9: no relay, $a (mydestination match, case-insensitive) -> ok" test "$out" = ok
done
printf '$myhostname, /etc/postfix/dest.map, regexp:/x, hash:/y, [bracket], *.wild.test\n' > "$T/mydestination"
for a in alerts@myhostname.example.test alerts@dest.map alerts@wild.test alerts@x.test; do
    input "address=$a"$'\nrelay=\nport=587\n'; s=$(snap); run set "$T/in"
    chk "P-M9: mydestination with a map/regexp/wildcard entry never makes $a local -> invalid: relay" sh -c '[ "$1" = 2 ] && [ "$2" = "invalid: relay" ]' sh "$rc" "$out"
done
rm -f "$T/mydestination"
input $'address=alerts@example.test\nrelay=smtp.example.test\nport=587\n'; run set "$T/in"
chk "a relay is accepted for any valid address (relay with no login)" test "$out" = ok

# ---- managed-tls: the one TLS policy, also used by cis-apply (P-M9, P-L44) -------
out=$("$H" managed-tls --no-relay)
chk "managed-tls --no-relay: public-mode floor (verify + system bundle), unset wrappermode + 4 SASL keys, remove the sasl map files and any custom CA" \
    test "$out" = "unset smtp_tls_CApath
unset tls_append_default_CA
set smtp_tls_security_level = verify
set smtp_tls_CAfile = /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem
set smtp_tls_verify_cert_match = hostname
unset smtp_tls_fingerprint_digest
unset smtp_tls_fingerprint_cert_match
remove $T/etc/postfix/avalonos-relay-ca.pem
unset smtp_tls_wrappermode
unset smtp_sasl_auth_enable
unset smtp_sasl_password_maps
unset smtp_sasl_security_options
unset smtp_sasl_tls_security_options
remove $T/etc/postfix/sasl_passwd
remove $T/etc/postfix/sasl_passwd.db
remove $T/etc/postfix/sasl_passwd.lmdb
remove $T/etc/postfix/sasl_passwd.cdb"
out=$("$H" managed-tls)
chk "managed-tls with a managed relay (587, no login): same lines as no relay" sh -c 'printf "%s\n" "$1" | grep -Fxq "set smtp_tls_security_level = verify" && ! printf "%s\n" "$1" | grep -q "^set smtp_sasl"' sh "$out"
chk "managed-tls takes no other argument" sh -c '"$1" managed-tls --nope >/dev/null 2>&1; [ $? = 1 ]' sh "$H"
chk "tls_mode_ok accepts only public|pin|ca; encrypt, may, none, verify, empty and odd case are refused" sh -c '
    f=$(sed -n "/^tls_mode_ok()/p" "$1"); eval "$f"; tls_mode_ok public && tls_mode_ok pin && tls_mode_ok ca && ! tls_mode_ok encrypt && ! tls_mode_ok may && ! tls_mode_ok none && ! tls_mode_ok verify && ! tls_mode_ok PUBLIC && ! tls_mode_ok ""' sh "$HELPER"

# ---- P-L43: TLS policy overrides ----------------------------------------------
run check-policy
chk "check-policy: ok on a clean main.cf" sh -c '[ "$1" = 0 ] && [ "$2" = ok ]' sh "$rc" "$out"
printf 'smtp_tls_policy_maps = hash:/etc/postfix/tls_policy\n' >> "$T/etc/postfix/main.cf"
run check-policy
chk "check-policy: smtp_tls_policy_maps -> exit 1, override: smtp_tls_policy_maps" sh -c '[ "$1" = 1 ] && [ "$2" = "override: smtp_tls_policy_maps" ]' sh "$rc" "$out"
input $'address=alerts@example.test\nrelay=smtp.example.test\nport=587\n'; s=$(snap); run set "$T/in"
chk "set with a TLS policy map present -> failed: policy, nothing changed" sh -c '[ "$1" = 1 ] && [ "$2" = "failed: policy" ] && [ "$3" = "$4" ]' sh "$rc" "$out" "$s" "$(snap)"
echo sent > "$T/send.status"; : > "$T/logs/sendmail.before"; run test
chk "test with a TLS policy map present -> failed: policy (nothing is sent)" sh -c '[ "$1" = 1 ] && [ "$2" = "failed: policy" ]' sh "$rc" "$out"
sed -i '/^smtp_tls_policy_maps/d' "$T/etc/postfix/main.cf"
printf 'smtp_tls_per_site = hash:/etc/postfix/tls_site\n' >> "$T/etc/postfix/main.cf"; run check-policy
chk "check-policy: smtp_tls_per_site -> override" sh -c '[ "$1" = 1 ] && [ "$2" = "override: smtp_tls_per_site" ]' sh "$rc" "$out"
sed -i '/^smtp_tls_per_site/d' "$T/etc/postfix/main.cf"
printf 'smtp/unix/smtp_tls_security_level = may\nsmtp/unix/smtp_tls_policy_maps = hash:/x\nsmtp/unix/smtp_helo_name = x\nsmtp/inet/smtp_tls_security_level = verify\n' > "$T/master.ov"; run check-policy
chk "check-policy: master.cf -o weakening level and policy maps flagged; encrypt and unrelated -o settings are not" \
    sh -c '[ "$1" = 1 ] && [ "$2" = "override: master.cf:smtp_tls_security_level master.cf:smtp_tls_policy_maps" ]' sh "$rc" "$out"
input $'address=alerts@example.test\nrelay=smtp.example.test\nport=587\n'; s=$(snap); run set "$T/in"
chk "set with a master.cf TLS override present -> failed: policy" sh -c '[ "$1" = 1 ] && [ "$2" = "failed: policy" ] && [ "$3" = "$4" ]' sh "$rc" "$out" "$s" "$(snap)"
printf 'smtp/inet/smtp_tls_security_level = verify\n' > "$T/master.ov"; run check-policy
chk "check-policy: a master.cf -o smtp_tls_security_level = verify is fine" sh -c '[ "$1" = 0 ] && [ "$2" = ok ]' sh "$rc" "$out"
printf 'smtp/inet/smtp_tls_security_level = encrypt\n' > "$T/master.ov"; run check-policy
chk "check-policy: a master.cf -o smtp_tls_security_level = encrypt IS an override (weaker than verify)" sh -c '[ "$1" = 1 ] && [ "$2" = "override: master.cf:smtp_tls_security_level" ]' sh "$rc" "$out"
rm -f "$T/master.ov"
chk "check-policy is read-only: main.cf has no new keys" sh -c '! grep -q smtp_tls_policy "$1"' sh "$T/etc/postfix/main.cf"

# ---- P-H5: verified relay TLS (public | pin | ca) -----------------------------------
if command -v openssl >/dev/null; then
    mkdir -p "$T/certs"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$T/certs/a.key" -out "$T/certs/a.pem" -days 2 -subj "/CN=Fake Test CA A (not real)" >/dev/null 2>&1
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$T/certs/b.key" -out "$T/certs/b.pem" -days 2 -subj "/CN=Fake Test CA B (not real)" >/dev/null 2>&1
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$T/certs/x.key" -out "$T/certs/x.pem" -not_before 20200101000000Z -not_after 20200102000000Z -subj "/CN=Expired (not real)" >/dev/null 2>&1
    rm -f "$T/certs"/*.key
    cat "$T/certs/a.pem" "$T/certs/b.pem" > "$T/certs/ab.pem"
    b64() { base64 -w0 "$1"; }
    HAVE_SSL=1
else
    echo "SKIP  P-H5 CA checks (openssl missing)"; HAVE_SSL=0
fi
PIN64=00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF
PINC=00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF
base=$'address=alerts@example.test\nrelay=smtp.example.test\nport=587\n'
CA=$T/etc/postfix/avalonos-relay-ca.pem
# -- public (default, explicit and implied)
input "$base"; run set "$T/in"
chk "set without tls_mode = public: verify + system CA bundle + hostname match, no fingerprint keys, no custom CA" \
    sh -c '[ "$1" = ok ] && grep -Fxq "smtp_tls_security_level = verify" "$2" && grep -Fxq "smtp_tls_CAfile = /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem" "$2" && grep -Fxq "smtp_tls_verify_cert_match = hostname" "$2" && ! grep -Eq "^smtp_tls_fingerprint|encrypt|= may|= none" "$2" && [ ! -e "$3" ]' sh "$out" "$T/etc/postfix/main.cf" "$CA"
chk "state records TLS_MODE=public; status shows it" sh -c 'grep -qx "TLS_MODE=public" "$1"' sh "$T/etc/avalonos/email-alerts.conf"
input "${base}tls_mode=public"$'\n'; run set "$T/in"; chk "explicit tls_mode=public: ok" test "$out" = ok
# -- pin
input "${base}tls_mode=pin"$'\ntls_pin='"$PINC"$'\n'; run set "$T/in"
chk "pin (colon form): fingerprint level, sha256, cert_match = the pin; no CAfile, no verify_cert_match, no encrypt/may" \
    sh -c '[ "$1" = ok ] && grep -Fxq "smtp_tls_security_level = fingerprint" "$2" && grep -Fxq "smtp_tls_fingerprint_digest = sha256" "$2" && grep -Fxq "smtp_tls_fingerprint_cert_match = $3" "$2" && ! grep -Eq "^(smtp_tls_CAfile|smtp_tls_verify_cert_match)|encrypt|= may" "$2"' sh "$out" "$T/etc/postfix/main.cf" "$PINC"
run status
chk "status after pin: tls_mode=pin, tls_pin = normalised pin, tls_ca=unset" sh -c 'printf "%s\n" "$1" | grep -qx "tls_mode=pin" && printf "%s\n" "$1" | grep -qx "tls_pin=$2" && printf "%s\n" "$1" | grep -qx "tls_ca=unset"' sh "$out" "$PINC"
lc=$(printf '%s' "$PIN64" | tr 'A-F' 'a-f')
input "${base}tls_mode=pin"$'\ntls_pin='"$lc"$'\n'; run set "$T/in"
chk "pin as 64 lowercase hex is normalised to uppercase colon form" sh -c '[ "$1" = ok ] && grep -Fxq "smtp_tls_fingerprint_cert_match = $2" "$3"' sh "$out" "$PINC" "$T/etc/postfix/main.cf"
input "${base}tls_mode=pin"$'\ntls_pin='"$(printf '%s' "$PINC" | tr 'A-F' 'a-f')"$'\n'; run set "$T/in"
chk "pin as lowercase colon pairs is accepted" test "$out" = ok
bad_tls() { # label field payload-extra
    local s2; s2=$(snap); input "${base}$3"; run set "$T/in"
    if [ "$rc" = 2 ] && [ "$out" = "invalid: $2" ] && [ "$(snap)" = "$s2" ]; then ok "rejects $1 -> invalid: $2, nothing changed"; else nok "rejects $1 (rc=$rc out=$out)"; fi
}
bad_tls "pin mode with no pin" tls_pin $'tls_mode=pin\n'
bad_tls "empty pin" tls_pin $'tls_mode=pin\ntls_pin=\n'
bad_tls "pin of 63 hex" tls_pin $'tls_mode=pin\ntls_pin='"${PIN64:1}"$'\n'
bad_tls "pin of 65 hex" tls_pin $'tls_mode=pin\ntls_pin='"${PIN64}A"$'\n'
bad_tls "pin with 31 pairs" tls_pin $'tls_mode=pin\ntls_pin='"${PINC%:*}"$'\n'
bad_tls "pin with trailing colon" tls_pin $'tls_mode=pin\ntls_pin='"$PINC:"$'\n'
bad_tls "pin with a space" tls_pin $'tls_mode=pin\ntls_pin='"${PINC/:/ }"$'\n'
bad_tls "pin with sha256: prefix" tls_pin $'tls_mode=pin\ntls_pin=sha256:'"$PINC"$'\n'
bad_tls "pin with non-hex" tls_pin $'tls_mode=pin\ntls_pin='"${PIN64/AA/GG}"$'\n'
bad_tls "pin with mixed colon and bare pairs" tls_pin $'tls_mode=pin\ntls_pin='"${PINC/:11:22/1122}"$'\n'
bad_tls "pin with a newline injection" input $'tls_mode=pin\ntls_pin='"$PIN64"$'\nsmtp_tls_security_level=may\n'
bad_tls "tls_mode=encrypt" tls_mode $'tls_mode=encrypt\n'
bad_tls "tls_mode=may" tls_mode $'tls_mode=may\n'
bad_tls "tls_mode=none" tls_mode $'tls_mode=none\n'
bad_tls "tls_mode=verify (free text)" tls_mode $'tls_mode=verify\n'
bad_tls "tls_mode=PUBLIC" tls_mode $'tls_mode=PUBLIC\n'
bad_tls "empty tls_mode" tls_mode $'tls_mode=\n'
bad_tls "public with a pin" tls_pin $'tls_mode=public\ntls_pin='"$PIN64"$'\n'
bad_tls "public with a CA" tls_ca $'tls_mode=public\ntls_ca=QUJD\n'
bad_tls "public with keep_ca" tls_ca $'tls_mode=public\nkeep_ca=yes\n'
bad_tls "pin with a CA" tls_ca $'tls_mode=pin\ntls_pin='"$PIN64"$'\ntls_ca=QUJD\n'
bad_tls "ca with a pin" tls_pin $'tls_mode=ca\ntls_pin='"$PIN64"$'\ntls_ca=QUJD\n'
bad_tls "ca with neither tls_ca nor keep_ca" tls_ca $'tls_mode=ca\n'
bad_tls "ca with keep_ca but no CA installed" tls_ca $'tls_mode=ca\nkeep_ca=yes\n'
bad_tls "ca with keep_ca=no" tls_ca $'tls_mode=ca\nkeep_ca=no\n'
bad_tls "ca that is not base64" tls_ca $'tls_mode=ca\ntls_ca=not base64!\n'
bad_tls "ca with bad base64 length" tls_ca $'tls_mode=ca\ntls_ca=QUJDR\n'
bad_tls "ca that is base64 of plain text" tls_ca $'tls_mode=ca\ntls_ca='"$(printf 'hello world' | base64 -w0)"$'\n'
input $'address=alerts@avalonos.example.test\nrelay=\nport=587\ntls_mode=public\n'; s=$(snap); run set "$T/in"
chk "no relay with tls_mode -> invalid: tls_mode, nothing changed" sh -c '[ "$1" = 2 ] && [ "$2" = "invalid: tls_mode" ] && [ "$3" = "$4" ]' sh "$rc" "$out" "$s" "$(snap)"
input $'address=alerts@avalonos.example.test\nrelay=\nport=587\ntls_pin='"$PIN64"$'\n'; s=$(snap); run set "$T/in"
chk "no relay with tls_pin -> invalid: tls_mode" sh -c '[ "$1" = 2 ] && [ "$2" = "invalid: tls_mode" ]' sh "$rc" "$out"
# -- ca
if [ "$HAVE_SSL" = 1 ]; then
    input "${base}tls_mode=ca"$'\ntls_ca='"$(b64 "$T/certs/a.pem")"$'\n'; run set "$T/in"
    chk "ca (new): verify + CAfile = the custom file + hostname match; file is 0644 with exactly the certificate" \
        sh -c '[ "$1" = ok ] && grep -Fxq "smtp_tls_security_level = verify" "$2" && grep -Fxq "smtp_tls_CAfile = $3" "$2" && grep -Fxq "smtp_tls_verify_cert_match = hostname" "$2" && ! grep -Eq "^smtp_tls_fingerprint|encrypt" "$2" && [ "$(stat -c %a "$3")" = 644 ] && [ "$(cat "$3")" = "$(cat "$4")" ]' sh "$out" "$T/etc/postfix/main.cf" "$CA" "$T/certs/a.pem"
    run status
    chk "status after ca: tls_mode=ca, tls_ca=set, tls_pin empty" sh -c 'printf "%s\n" "$1" | grep -qx "tls_mode=ca" && printf "%s\n" "$1" | grep -qx "tls_ca=set" && printf "%s\n" "$1" | grep -qx "tls_pin="' sh "$out"
    cas=$(sha256sum < "$CA")
    input "${base}tls_mode=ca"$'\nkeep_ca=yes\n'; run set "$T/in"
    chk "ca with keep_ca=yes: ok, CA file unchanged" sh -c '[ "$1" = ok ] && [ "$2" = "$3" ]' sh "$out" "$cas" "$(sha256sum < "$CA")"
    input "${base}tls_mode=ca"$'\ntls_ca='"$(b64 "$T/certs/b.pem")"$'\n'; run set "$T/in"
    chk "ca replaced by another certificate" sh -c '[ "$1" = ok ] && [ "$(cat "$2")" = "$(cat "$3")" ]' sh "$out" "$CA" "$T/certs/b.pem"
    bad_tls "ca with two certificates" tls_ca $'tls_mode=ca\ntls_ca='"$(b64 "$T/certs/ab.pem")"$'\n'
    bad_tls "ca that is expired" tls_ca $'tls_mode=ca\ntls_ca='"$(b64 "$T/certs/x.pem")"$'\n'
    bad_tls "ca with tls_ca AND keep_ca" tls_ca $'tls_mode=ca\nkeep_ca=yes\ntls_ca='"$(b64 "$T/certs/a.pem")"$'\n'
    sed '$d' "$T/certs/a.pem" | base64 -w0 > "$T/trunc.b64"
    bad_tls "ca without the END line" tls_ca $'tls_mode=ca\ntls_ca='"$(cat "$T/trunc.b64")"$'\n'
    { echo "junk"; cat "$T/certs/a.pem"; } | base64 -w0 > "$T/junk.b64"
    bad_tls "ca with a junk line before BEGIN" tls_ca $'tls_mode=ca\ntls_ca='"$(cat "$T/junk.b64")"$'\n'
    { cat "$T/certs/a.pem"; echo "junk"; } | base64 -w0 > "$T/junk2.b64"
    bad_tls "ca with a junk line after END" tls_ca $'tls_mode=ca\ntls_ca='"$(cat "$T/junk2.b64")"$'\n'
    { printf -- '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n'; } | base64 -w0 > "$T/fake.b64"
    bad_tls "ca that has the PEM shape but is not a certificate (openssl refuses)" tls_ca $'tls_mode=ca\ntls_ca='"$(cat "$T/fake.b64")"$'\n'
    head -c 7000 /dev/zero | tr '\0' A | base64 -w0 > "$T/big.b64"
    bad_tls "ca over the size cap" tls_ca $'tls_mode=ca\ntls_ca='"$(cat "$T/big.b64")"$'\n'
    chk "a rejected CA never replaced the installed one" sh -c '[ "$(cat "$1")" = "$(cat "$2")" ]' sh "$CA" "$T/certs/b.pem"
    # switching away removes the custom CA (no stale trust anchor)
    input "${base}tls_mode=pin"$'\ntls_pin='"$PIN64"$'\n'; run set "$T/in"
    chk "ca -> pin: the custom CA file is removed" sh -c '[ "$1" = ok ] && [ ! -e "$2" ] && ! grep -q "avalonos-relay-ca" "$3"' sh "$out" "$CA" "$T/etc/postfix/main.cf"
    input "${base}tls_mode=ca"$'\nkeep_ca=yes\n'; s=$(snap); run set "$T/in"
    chk "keep_ca after the CA was removed (mode is pin) -> invalid: tls_ca, nothing changed" sh -c '[ "$1" = 2 ] && [ "$2" = "invalid: tls_ca" ] && [ "$3" = "$4" ]' sh "$rc" "$out" "$s" "$(snap)"
    input "${base}tls_mode=ca"$'\ntls_ca='"$(b64 "$T/certs/a.pem")"$'\n'; run set "$T/in"
    input "${base}"; run set "$T/in"
    chk "ca -> public: the custom CA file is removed, system bundle restored" sh -c '[ "$1" = ok ] && [ ! -e "$2" ] && grep -Fxq "smtp_tls_CAfile = /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem" "$3"' sh "$out" "$CA" "$T/etc/postfix/main.cf"
    # the same on a rolled-back set: the CA file comes back
    input "${base}tls_mode=ca"$'\ntls_ca='"$(b64 "$T/certs/a.pem")"$'\n'; run set "$T/in"
    s=$(snap); echo 1 > "$T/rc.systemctl"
    input "${base}tls_mode=ca"$'\ntls_ca='"$(b64 "$T/certs/b.pem")"$'\n'; run set "$T/in"; echo 0 > "$T/rc.systemctl"
    chk "a failed set (reload fails) is rolled back, including the custom CA file" sh -c '[ "$1" = 1 ] && [ "$2" = failed ] && [ "$3" = "$4" ] && [ "$(cat "$5")" = "$(cat "$6")" ]' sh "$rc" "$out" "$s" "$(snap)" "$CA" "$T/certs/a.pem"
    out=$("$H" managed-tls)
    chk "managed-tls for a ca relay: verify + the custom file, keeps the file (no remove line for it)" sh -c 'printf "%s\n" "$1" | grep -Fxq "set smtp_tls_CAfile = $2" && printf "%s\n" "$1" | grep -Fxq "set smtp_tls_security_level = verify" && ! printf "%s\n" "$1" | grep -Fxq "remove $2"' sh "$out" "$CA"
    cp "$T/etc/avalonos/email-alerts.conf" "$T/state.ca"
    rm -f "$CA"; out=$("$H" managed-tls)
    chk "managed-tls: state says ca but the CA file is missing -> falls back to public (still verified)" sh -c 'printf "%s\n" "$1" | grep -Fxq "set smtp_tls_CAfile = /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"' sh "$out"
fi
input "${base}tls_mode=pin"$'\ntls_pin='"$PIN64"$'\n'; run set "$T/in"
out=$("$H" managed-tls)
chk "custom CA isolates trust from default CA paths" sh -c '
    f=$(sed -n "/^valid_pin()/,/^}/p;/^norm_pin()/,/^}/p;/^tls_mode_ok()/p;/^tls_lines()/,/^}/p" "$1"); eval "$f"
    CAFILE=/tmp/ca.pem; SYSTEM_CA=/tmp/system.pem; SASL=/tmp/sasl; TLS_MODE_DEFAULT=public
    out=$(tls_lines smtp.example.test 587 no ca "") || exit 1
    printf "%s\n" "$out" | grep -Fxq "set smtp_tls_CApath = " && printf "%s\n" "$out" | grep -Fxq "set tls_append_default_CA = no"' sh "$HELPER"
chk "managed-tls for a pin relay: fingerprint level, digest, cert_match; unset CAfile and verify_cert_match" sh -c 'for l in "set smtp_tls_security_level = fingerprint" "set smtp_tls_fingerprint_digest = sha256" "set smtp_tls_fingerprint_cert_match = $2" "unset smtp_tls_CAfile" "unset smtp_tls_verify_cert_match"; do printf "%s\n" "$1" | grep -Fxq "$l" || exit 1; done' sh "$out" "$PINC"
cp "$T/etc/avalonos/email-alerts.conf" "$T/state.pin"
sed -i 's/^TLS_MODE=.*/TLS_MODE=encrypt/' "$T/etc/avalonos/email-alerts.conf"; out=$("$H" managed-tls)
chk "managed-tls: an unknown saved mode (encrypt) is read as public, never relaxed" sh -c 'printf "%s\n" "$1" | grep -Fxq "set smtp_tls_security_level = verify" && ! printf "%s\n" "$1" | grep -Eq "encrypt|may|none"' sh "$out"
cp "$T/state.pin" "$T/etc/avalonos/email-alerts.conf"; sed -i 's/^TLS_PIN=.*/TLS_PIN=zz/' "$T/etc/avalonos/email-alerts.conf"; out=$("$H" managed-tls)
chk "managed-tls: a damaged saved pin falls back to public (verified, not unverified)" sh -c 'printf "%s\n" "$1" | grep -Fxq "set smtp_tls_security_level = verify"' sh "$out"
cp "$T/state.pin" "$T/etc/avalonos/email-alerts.conf"
printf 'ADDRESS=alerts@example.test\nRELAY=smtp.example.test\nPORT=587\nUSER=\nTLS_MODE=pin\nTLS_PIN=zz\n' > "$T/etc/avalonos/email-alerts.conf"; run status
chk "status: damaged saved pin -> tls_mode=public, tls_pin empty" sh -c 'printf "%s\n" "$1" | grep -qx "tls_mode=public" && printf "%s\n" "$1" | grep -qx "tls_pin="' sh "$out"
cp "$T/state.pin" "$T/etc/avalonos/email-alerts.conf"
chk "tls_lines refuses a pin that is not valid and never prints encrypt/may/none for any mode" sh -c '
    f=$(sed -n "/^valid_pin()/,/^}/p;/^norm_pin()/,/^}/p;/^tls_mode_ok()/p;/^tls_lines()/,/^}/p" "$1"); eval "$f"
    SYSTEM_CA=/x CAFILE=/y SASL=/z POSTCONF=/bin/false POSTFIX_DIR=/q
    ! tls_lines smtp.example.test 587 no pin zz >/dev/null && ! tls_lines smtp.example.test 587 no encrypt "" >/dev/null &&
    for m in public ca; do tls_lines smtp.example.test 587 no $m "" | grep -Eq "= (encrypt|may|none)$" && exit 1; done; tls_lines smtp.example.test 587 no pin '"$PIN64"' | grep -Eq "= (encrypt|may|none)$" && exit 1; exit 0' sh "$HELPER"
# -- test email: certificate failures are their own answer, never a retry without verification
expect_test "certificate not trusted" fwd-deferred "Server certificate not trusted" "failed: cert" 1
expect_test "certificate verification failed (untrusted issuer)" fwd-deferred "certificate verification failed for smtp.example.test[192.0.2.1]:587: untrusted issuer CN=x" "failed: cert" 1
expect_test "server certificate not verified" fwd-deferred "Server certificate not verified" "failed: cert" 1
expect_test "fingerprint mismatch" fwd-deferred "certificate fingerprint mismatch" "failed: cert" 1
expect_test "peer certificate could not be verified" deferred "Peer certificate could not be verified" "failed: cert" 1
expect_test "TLS handshake failure stays tls" fwd-deferred "Cannot start TLS: handshake failure" "failed: tls" 1
rm -f "$T/send.reason"
input "$base"; run set "$T/in"

# ---- transactional set/clear (P-L41) ------------------------------------------
input "$good"$'\n'; run set "$T/in"
good_state=$(snap); good_modes="$(mode "$T/etc/postfix/sasl_passwd") $(mode "$T/etc/aliases")"
newset=$'address=new@example.test\nrelay=other.example.test\nport=465\nuser=newuser\npassword=other-fake-password\n'
fail_case() { # label how
    printf '%s' "$newset" > "$T/in"
    case $2 in
        postmap) echo 1 > "$T/rc.postmap" ;;
        postconf) : > "$T/rc.postconf" ;;
        reload) echo 1 > "$T/rc.systemctl" ;;
        newaliases) echo 1 > "$T/rc.newaliases" ;;
    esac
    run set "$T/in"
    rm -f "$T/rc.postmap" "$T/rc.postconf" "$T/rc.systemctl" "$T/rc.newaliases"
    chk "$1: failed, and aliases, sasl_passwd(+map), main.cf and state are all restored byte for byte" \
        sh -c '[ "$1" = 1 ] && [ "$2" = failed ] && [ "$3" = "$4" ] && [ "$5" = "$6" ] && [ ! -e "$7" ]' sh "$rc" "$out" "$good_state" "$(snap)" "$good_modes" "$(mode "$T/etc/postfix/sasl_passwd") $(mode "$T/etc/aliases")" "$T/etc/avalonos/.txn"
}
fail_case "postmap fails after the new sasl_passwd is in place" postmap
fail_case "postconf fails after some keys were changed" postconf
fail_case "postfix reload fails after everything was written" reload
fail_case "newaliases fails after the new alias is in place" newaliases
run status
chk "after the failed attempts the old settings still show" test "$out" = $'address=alerts@example.test\nrelay=smtp.example.test\nport=587\nuser=test\npassword=set\ntls_mode=public\ntls_pin=\ntls_ca=unset'
chk "no new password in any file after a rolled-back set" sh -c '! grep -rlF other-fake-password "$1"' sh "$T/etc"
# a SIGKILL in the middle leaves a snapshot; the next set/clear rolls it back first
touch "$T/kill.postconf"; printf '%s' "$newset" > "$T/in"; run set "$T/in"; rm -f "$T/kill.postconf"
chk "SIGKILL mid-set leaves the snapshot (crash case)" test -e "$T/etc/avalonos/.txn/ready"
run clear
chk "next clear recovers: ok, snapshot removed, local root mail again" sh -c '[ "$1" = ok ] && [ ! -e "$2" ] && ! grep -Eq "^(relayhost|smtp_sasl|smtp_tls_wrappermode)" "$3" && grep -Fxq "smtp_tls_security_level = verify" "$3" && ! grep -q "other-fake-password" "$4" 2>/dev/null' sh "$out" "$T/etc/avalonos/.txn" "$T/etc/postfix/main.cf" "$T/etc/postfix/sasl_passwd"
echo 0 > "$T/rc.systemctl"
echo 1 > "$T/rc.systemctl"; input $'address=alerts@avalonos.example.test\n'; run set "$T/in"
chk "postfix reload failure -> failed (no relay case)" sh -c '[ "$1" = 1 ] && [ "$2" = failed ]' sh "$rc" "$out"
echo 0 > "$T/rc.systemctl"
input "$good"$'\n'; run set "$T/in"
good_state=$(snap)
echo 1 > "$T/rc.systemctl"; run clear; echo 0 > "$T/rc.systemctl"
chk "clear whose reload fails is rolled back too" sh -c '[ "$1" = 1 ] && [ "$2" = failed ] && [ "$3" = "$4" ]' sh "$rc" "$out" "$good_state" "$(snap)"
run clear
chk "clear: ok, no root alias or marker, no relay/SASL/state; the encrypt floor STAYS (P-M9)" \
    sh -c '[ "$1" = ok ] && ! grep -qE "^[[:space:]]*root[[:space:]]*:|^# AvalonOS Email Alerts" "$2" && ! grep -Eq "^(relayhost|smtp_sasl|smtp_tls_wrappermode)" "$3" && grep -Fxq "smtp_tls_security_level = verify" "$3" && [ ! -e "$4" ] && [ ! -e "$5" ]' \
    sh "$out" "$T/etc/aliases" "$T/etc/postfix/main.cf" "$T/etc/postfix/sasl_passwd" "$T/etc/avalonos/email-alerts.conf"
run managed-relay
chk "managed-relay prints nothing after clear" test -z "$out"

# ---- stdin: memory only, deadline before the lock (P-L40 / P-L42) ---------------
mkdir -p "$T/nowhere"; rmdir "$T/nowhere"
input "$good"$'\n'
out=$(TMPDIR="$T/nowhere" "$H" set < "$T/in" 2>/dev/null); rc=$?
chk "set works with no usable temp directory (nothing is staged in /tmp)" sh -c '[ "$1" = 0 ] && [ "$2" = ok ]' sh "$rc" "$out"
chk "every mktemp in the helper has an explicit template in an /etc directory (never /tmp)" sh -c '! grep mktemp "$1" | grep -vE "mktemp \"[$]"' sh "$HELPER"
chk "helper does not use here-strings or heredocs (bash may stage those in a temp file)" sh -c '! grep -nE "<<<|<< *[A-Z_]+" "$1"' sh "$HELPER"
s=$(snap)
( printf 'address=alerts@example.test\nrelay=smtp.exa'; sleep 6 ) | "$H" set > "$T/stalled.out" 2>/dev/null &
stalled=$!
sleep 0.5
start=$(date +%s); out=$("$H" clear < /dev/null 2>/dev/null); rc=$?; took=$(( $(date +%s) - start ))
chk "a stalled writer does not hold the lock: another clear completes at once" sh -c '[ "$1" = ok ] && [ "$2" -le 3 ]' sh "$out" "$took"
wait "$stalled" 2>/dev/null || :
chk "stalled stdin: helper gives up after the read deadline with plain 'failed'" test "$(cat "$T/stalled.out")" = failed
input "$good"$'\n'; run set "$T/in"
{ head -c 4097 /dev/zero | tr '\0' a; } > "$T/in"; out=$("$H" set < "$T/in" 2>/dev/null); rc=$?
chk "oversized stdin (4097+ bytes, no newline) -> invalid: input" sh -c '[ "$1" = 2 ] && [ "$2" = "invalid: input" ]' sh "$rc" "$out"
# duplicate keys in the state file (P-I94): the value is not trusted
cp "$T/etc/avalonos/email-alerts.conf" "$T/state.keep"
printf 'ADDRESS=alerts@example.test\nRELAY=smtp.example.test\nPORT=587\nPORT=25\nUSER=test\n' > "$T/etc/avalonos/email-alerts.conf"
run managed-relay
chk "duplicate state keys: managed-relay prints nothing (first-wins and last-wins both refused)" test -z "$out"
run status
chk "duplicate state keys: status shows port empty" sh -c 'printf "%s\n" "$1" | grep -qx "port="' sh "$out"
cp "$T/state.keep" "$T/etc/avalonos/email-alerts.conf"
printf 'ADDRESS=alerts@example.test\nRELAY=evil host\nPORT=587\n' > "$T/etc/avalonos/email-alerts.conf"; run managed-relay
chk "invalid relay in the state file: managed-relay prints nothing" test -z "$out"
cp "$T/state.keep" "$T/etc/avalonos/email-alerts.conf"

# ---- non-root ---------------------------------------------------------------
if [ "$(id -u)" = 0 ] && command -v setpriv >/dev/null; then
    chmod -R a+rX "$T"; input "$good"$'\n'; chmod 0644 "$T/in"; s=$(snap)
    for c in set test clear; do
        o=$(setpriv --reuid=65534 --regid=65534 --clear-groups "$H" "$c" < "$T/in" 2>/dev/null); r=$?
        chk "non-root '$c' -> failed, nothing changed" sh -c '[ "$1" = 1 ] && [ "$2" = failed ] && [ "$3" = "$4" ]' sh "$r" "$o" "$s" "$(snap)"
    done
    o=$(setpriv --reuid=65534 --regid=65534 --clear-groups "$H" check-policy 2>/dev/null)
    chk "non-root check-policy and managed-tls work (read-only)" sh -c '[ "$1" = ok ] && "$2" managed-tls --no-relay >/dev/null' sh "$o" "$H"
    o=$(setpriv --reuid=65534 --regid=65534 --clear-groups "$H" status 2>/dev/null)
    chk "non-root status works" sh -c 'printf "%s\n" "$1" | head -1 | grep -q "^address="' sh "$o"
else
    echo "SKIP  non-root checks (needs root and setpriv)"
fi

# ---- the password never leaks -----------------------------------------------
input "$good"$'\n'; run set "$T/in"; run status; echo sent > "$T/send.status"; run test
leak=$(grep -rlF -- "$PW" "$T/logs" "$T/etc/avalonos" "$T/etc/aliases" "$T/etc/postfix/main.cf" 2>/dev/null | grep -v '/logs/sent.mail$' || true)
chk "password not in stdout, stderr, argv or env of any tool, logger, journal, state, aliases or main.cf" test -z "$leak"
[ -z "$leak" ] || echo "      leaked into: $leak"
chk "password only in sasl_passwd (+ its map)" sh -c '[ "$(grep -rlF -- "$1" "$2" | sort | tr "\n" " ")" = "$2/postfix/sasl_passwd $2/postfix/sasl_passwd.db " ]' sh "$PW" "$T/etc"
pwlines=$(grep -cE '\$pw([^a-z]|$)' "$HELPER")
chk "helper uses \$pw only in valid_password and the sasl_passwd printf (builtin, no argv)" \
    sh -c '[ "$1" = 2 ] && grep -Fq "valid_password \"\$pw\" || invalid password" "$2" && grep -Fq "printf '"'"'[%s]:%s %s:%s\\n'"'"' \"\$relay\" \"\$port\" \"\$user\" \"\$pw\" > \"\$tmp\"" "$2"' sh "$pwlines" "$HELPER"

# ---- cis-apply keeps only the managed relay, with mandatory TLS ---------------
# ensure_postfix is run from a copy whose paths point at the temp tree and whose
# managed-relay question goes to the (path-rewritten) helper under test.
fn=$(awk '/^ensure_postfix\(\) \{/{f=1} f{print} f&&/^}/{exit}' "$CIS" | sed "s#/usr/bin/logger#$T/bin/logger#g; s#/usr/libexec/avalonos/email-alerts-helper#$H#g; s#local f=/etc/postfix/main.cf#local f=$T/cis/main.cf#; s#\[ -d /etc/postfix \]#[ -d $T/cis ]#")
mkdir -p "$T/cis"
cis_case() { # label state-file-content main.cf-content expect(kept|removed) [extra-grep -F lines that must be present...]
    local label=$1 state=$2 cfg=$3 want=$4; shift 4
    printf '%s' "$state" > "$T/etc/avalonos/email-alerts.conf"; [ -n "$state" ] || rm -f "$T/etc/avalonos/email-alerts.conf"
    printf '%s' "$cfg" > "$T/cis/main.cf"
    ( log() { printf '%s\n' "$*" >> "$T/cis.log"; }; eval "$fn"; ensure_postfix ) || { nok "$label (ensure_postfix failed)"; return; }
    local got=removed; grep -q '^relayhost' "$T/cis/main.cf" && got=kept
    local bad=0
    [ "$got" = "$want" ] || bad=1
    grep -Fxq 'inet_interfaces = loopback-only' "$T/cis/main.cf" && grep -Fxq 'mynetworks_style = host' "$T/cis/main.cf" || bad=1
    local l; for l in "$@"; do grep -Fxq -- "$l" "$T/cis/main.cf" || { bad=1; echo "      missing: $l"; }; done
    if [ "$bad" = 0 ]; then ok "$label"; else nok "$label (relayhost $got)"; fi
}
mksasl() { printf '[smtp.example.test]:587 test:not-a-real-password\n' > "$T/etc/postfix/sasl_passwd"; cp "$T/etc/postfix/sasl_passwd" "$T/etc/postfix/sasl_passwd.db"; }
mksasl
STATE587=$'ADDRESS=alerts@example.test\nRELAY=smtp.example.test\nPORT=587\nUSER=test\n'
cis_case "cis-apply keeps the managed relay and forces encrypt, loopback-only; repairs an old 'may'" \
    "$STATE587" \
    $'inet_interfaces = all\nmynetworks_style = subnet\nrelayhost = [smtp.example.test]:587\nsmtp_tls_security_level = may\nsmtp_sasl_auth_enable = yes\nsmtp_sasl_password_maps = hash:/etc/postfix/sasl_passwd\nsmtp_sasl_security_options = noplaintext, noanonymous\n' kept \
    'smtp_tls_security_level = verify' 'smtp_sasl_security_options = noanonymous' 'smtp_sasl_tls_security_options = noanonymous' "smtp_sasl_password_maps = hash:$T/etc/postfix/sasl_passwd"
chk "cis-apply: kept relay on 587 leaves no smtp_tls_wrappermode" sh -c '! grep -q smtp_tls_wrappermode "$1"' sh "$T/cis/main.cf"
cis_case "cis-apply: managed relay on 465 gets smtp_tls_wrappermode = yes" \
    $'ADDRESS=alerts@example.test\nRELAY=smtp.example.test\nPORT=465\nUSER=test\n' \
    $'relayhost = [smtp.example.test]:465\nsmtp_sasl_auth_enable = yes\n' kept \
    'smtp_tls_security_level = verify' 'smtp_tls_wrappermode = yes'
cis_case "cis-apply: a managed relay without login still gets encrypt and no SASL keys invented" \
    $'ADDRESS=alerts@example.test\nRELAY=smtp.example.test\nPORT=25\n' \
    $'relayhost = [smtp.example.test]:25\n' kept 'smtp_tls_security_level = verify'
chk "cis-apply: no SASL option lines added without smtp_sasl_auth_enable" sh -c '! grep -q smtp_sasl "$1"' sh "$T/cis/main.cf"
mksasl
cis_case "cis-apply removes a relayhost that is not the managed one (P-L44: also SASL keys, wrappermode, the sasl map; floor encrypt)" \
    $'ADDRESS=alerts@example.test\nRELAY=smtp.example.test\nPORT=587\n' \
    $'inet_interfaces = loopback-only\nmynetworks_style = host\nrelayhost = [evil.example.test]:25\nsmtp_tls_security_level = may\nsmtp_tls_wrappermode = yes\nsmtp_sasl_auth_enable = yes\nsmtp_sasl_password_maps = hash:/etc/postfix/sasl_passwd\nsmtp_sasl_security_options = noanonymous\nsmtp_sasl_tls_security_options = noanonymous\n' removed \
    'smtp_tls_security_level = verify'
chk "P-L44: after the drop no smtp_sasl_* or wrappermode line remains, and sasl_passwd + map files are gone" sh -c '! grep -Eq "^(smtp_sasl|smtp_tls_wrappermode)" "$1" && [ ! -e "$2" ] && [ ! -e "$2.db" ]' sh "$T/cis/main.cf" "$T/etc/postfix/sasl_passwd"
mksasl
cis_case "cis-apply with nothing managed and no relayhost: encrypt floor set (a 'may' is repaired), SASL leftovers removed" "" \
    $'inet_interfaces = loopback-only\nsmtp_tls_security_level = may\nsmtp_sasl_auth_enable = yes\n' removed 'smtp_tls_security_level = verify'
chk "P-M9: cis-apply with no relay leaves no may/none level and no SASL line" sh -c '! grep -Eq "security_level *= *(may|none)|^smtp_sasl" "$1"' sh "$T/cis/main.cf"
cis_case "cis-apply removes any relayhost when nothing is managed" "" \
    $'inet_interfaces = loopback-only\nmynetworks_style = host\nrelayhost = [smtp.example.test]:587\nsmtp_sasl_password_maps = hash:/etc/postfix/sasl_passwd\n' removed 'smtp_tls_security_level = verify'
mksasl
cis_case "cis-apply: managed relay but no relayhost line -> relay lines re-applied (relayhost itself is the helper's), sasl map kept" \
    "$STATE587" $'inet_interfaces = loopback-only\n' removed 'smtp_tls_security_level = verify' 'smtp_sasl_auth_enable = yes'
chk "cis-apply keeps the sasl map for a managed relay" test -e "$T/etc/postfix/sasl_passwd"
: > "$T/cis.log"; printf 'smtp_tls_policy_maps = hash:/etc/postfix/tls_policy\n' >> "$T/etc/postfix/main.cf"   # the helper reads its own (rewritten) main.cf
cis_case "cis-apply: a TLS policy override is warned about, not deleted (P-L43)" \
    "$STATE587" $'relayhost = [smtp.example.test]:587\nsmtp_tls_policy_maps = hash:/etc/postfix/tls_policy\n' kept 'smtp_tls_policy_maps = hash:/etc/postfix/tls_policy' 'smtp_tls_security_level = verify'
sed -i '/^smtp_tls_policy_maps/d' "$T/etc/postfix/main.cf"
chk "cis-apply logs a WARNING naming the override, and tells the journal" sh -c 'grep -q "WARNING: override: smtp_tls_policy_maps" "$1" && grep -q "TLS policy override" "$2/logs/argv.log"' sh "$T/cis.log" "$T"
chk "cis-apply source: the TLS lines come from email-alerts-helper managed-tls (no copy of the policy), only smtp_tls_/smtp_sasl_ keys and sasl_passwd files are touched" \
    sh -c 'grep -q "managed-tls" "$1" && grep -q "smtp_(tls|sasl)_\[A-Za-z_\]" "$1" && grep -q "sasl_passwd\*" "$1"' sh "$CIS"
cis_case "cis-apply removes the relay when the state file repeats a key (P-I94)" \
    $'ADDRESS=alerts@example.test\nRELAY=smtp.example.test\nPORT=587\nPORT=25\n' \
    $'relayhost = [smtp.example.test]:587\n' removed
cis_case "cis-apply removes the relay when the state file has an invalid relay" \
    $'ADDRESS=alerts@example.test\nRELAY=smtp.example.test:587\nPORT=587\n' \
    $'relayhost = [smtp.example.test:587]:587\n' removed

# P-H5 in cis-apply: the saved mode is re-applied; an old encrypt level is repaired
cis_case "cis-apply: managed PIN relay -> fingerprint level, sha256, the pin; stale encrypt/CAfile gone (P-H5)" \
    $'ADDRESS=alerts@example.test\nRELAY=smtp.example.test\nPORT=587\nTLS_MODE=pin\nTLS_PIN='"$PINC"$'\n' \
    $'relayhost = [smtp.example.test]:587\nsmtp_tls_security_level = encrypt\nsmtp_tls_CAfile = /x\nsmtp_tls_verify_cert_match = nexthop\n' kept \
    'smtp_tls_security_level = fingerprint' 'smtp_tls_fingerprint_digest = sha256' "smtp_tls_fingerprint_cert_match = $PINC"
chk "cis-apply pin: no encrypt, no CAfile, no verify_cert_match left" sh -c '! grep -Eq "encrypt|^smtp_tls_CAfile|^smtp_tls_verify_cert_match" "$1"' sh "$T/cis/main.cf"
if [ "$HAVE_SSL" = 1 ]; then
    cp "$T/certs/a.pem" "$CA"
    cis_case "cis-apply: managed CA relay -> verify + the custom CA file; the file is kept (P-H5)" \
        $'ADDRESS=alerts@example.test\nRELAY=smtp.example.test\nPORT=465\nTLS_MODE=ca\n' \
        $'relayhost = [smtp.example.test]:465\nsmtp_tls_security_level = may\n' kept \
        'smtp_tls_security_level = verify' "smtp_tls_CAfile = $CA" 'smtp_tls_verify_cert_match = hostname' 'smtp_tls_wrappermode = yes'
    chk "cis-apply ca: the CA file is still there" test -e "$CA"
    cis_case "cis-apply drops an unmanaged relay: the custom CA file goes too, public mode returns" \
        $'ADDRESS=alerts@example.test\nRELAY=smtp.example.test\nPORT=465\nTLS_MODE=ca\n' \
        $'relayhost = [evil.example.test]:25\nsmtp_tls_CAfile = '"$CA"$'\n' removed \
        'smtp_tls_security_level = verify' 'smtp_tls_CAfile = /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem'
    chk "cis-apply drop: custom CA file removed" test ! -e "$CA"
fi
cis_case "cis-apply: a state file from 0.3.2-b (no TLS_MODE) is read as public" "$STATE587" \
    $'relayhost = [smtp.example.test]:587\nsmtp_tls_security_level = encrypt\n' kept 'smtp_tls_security_level = verify' 'smtp_tls_CAfile = /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem'
chk "cis-apply never writes encrypt/may/none" sh -c '! grep -Eq "security_level *= *(encrypt|may|none)" "$1"' sh "$T/cis/main.cf"

echo "email-alerts-helper-test: $pass passed, $fails failed"
if [ "$neg" = 1 ]; then
    [ "$fails" -gt 0 ] && { echo "ok: NEGATIVE CONTROL broken helper fails ($fails checks)"; exit 0; }
    echo "FAIL: NEGATIVE CONTROL broken helper passed"; exit 1
fi
[ "$fails" -eq 0 ]
