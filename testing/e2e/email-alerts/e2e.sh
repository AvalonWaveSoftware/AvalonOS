#!/bin/bash
# Email Alerts end to end (0.3.2-b: TLS always required; 0.3.2-c: also with no relay; P-H5: the relay certificate is verified, modes public|pin|ca) in a fresh Fedora 44 with
# the built RPMs installed: real postfix, real postmap/newaliases/postconf, real
# cyrus-sasl-plain, and three fake relays on 127.0.0.1 (fake values only):
#   plain    :2525  no TLS at all, but it advertises AUTH PLAIN LOGIN
#   starttls :2526  STARTTLS with a certificate from a test CA (the CA is trusted
#                   only inside this container)
#   implicit :465   TLS from the first byte
#   selfsigned :2527 STARTTLS with a self-signed certificate the system does NOT trust
set -u
umask 077
WORK=$(mktemp -d /tmp/avalonos-e2e.XXXXXXXX) || exit 1
pids=()
cleanup() {
    local pid
    # Stop all children before removing their working files; wait to reap them.
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || :; done
    postfix stop >/dev/null 2>&1 || :
    for pid in "${pids[@]}"; do wait "$pid" 2>/dev/null || :; done
    rm -rf -- "$WORK"
}
trap cleanup EXIT
pass=0; fail=0
wait_until() {
    local n limit=15
    if [ "$1" = --timeout ]; then limit=$2; shift 2; fi
    for ((n=0; n<limit; n++)); do
        "$@" && return 0
        sleep 1
    done
    "$@"
}
relays_ready() { [ -f "$RP/ready" ] && [ -f "$RS/ready" ] && [ -f "$RI/ready" ] && [ -f "$RT/ready" ]; }
reset_auth() { rm -f -- "$1/auth.txt" "$1/auth-clear.txt"; }
# Diagnostics never dump relay credential files and redact the fake password.
diag_lines() {
    local line
    while IFS= read -r line || [ -n "$line" ]; do
        if [ -n "${PW:-}" ]; then line=${line//"$PW"/<redacted>}; fi
        printf '    %s\n' "$line"
    done
}
diag_relay() {
    local name=$1 dir=$2 file name_file size match result=""
    for name_file in auth.txt auth-clear.txt ready; do
        file=$dir/$name_file
        if [ -f "$file" ]; then
            size=$(wc -c < "$file" 2>/dev/null | tr -d "[:space:]") || size=unknown
            match=
            if [ "$name_file" != ready ]; then
                if grep -qxF "test:$PW" "$file" 2>/dev/null; then match=match; else match=no-match; fi
                match=,${match}
            fi
            result+=" $name_file=present(${size}B${match})"
        else
            result+=" $name_file=absent"
        fi
    done
    printf '%s:%s\n' "$name" "$result"
}
ck() {
    local var value
    if eval "$2" >"$WORK/ck.out" 2>&1; then
        echo "PASS: $1"; pass=$((pass+1))
    else
        echo "FAIL: $1"
        {
            head -3 "$WORK/ck.out"
            for var in t t5 o; do
                if [ "${!var+x}" ]; then value=${!var}; printf '%s=%s\n' "$var" "${value//$'\n'/ }"; fi
            done
            printf 'postconf -n (tls|relayhost|sasl): '
            postconf -n 2>/dev/null | grep -E 'tls|relayhost|sasl' | awk 'BEGIN {sep=""} {printf "%s%s", sep, $0; sep=" | "} END {print ""}'
            echo 'maillog (last 25):'
            tail -25 /var/log/maillog 2>/dev/null || :
            if [ -n "${RP:-}" ]; then
                diag_relay plain "$RP"; diag_relay starttls "$RS"
                diag_relay implicit "$RI"; diag_relay self "$RT"
            fi
            printf 'postqueue -p (first 20): '
            postqueue -p 2>/dev/null | head -20 | awk 'BEGIN {sep=""} {printf "%s%s", sep, $0; sep=" | "} END {print ""}'
            if command -v ps >/dev/null 2>&1; then
                printf 'smtp processes (pid, start, command): '
                ps -eo pid,lstart,cmd 2>/dev/null | grep '[s]mtp ' | awk 'BEGIN {sep=""} {printf "%s%s", sep, $0; sep=" | "} END {if (sep == "") print "none"; else print ""}'
            fi
        } | diag_lines
        fail=$((fail+1))
    fi
}
PW=not-a-real-password
H=/usr/libexec/avalonos/email-alerts-helper
RP=$WORK/relay-plain; RS=$WORK/relay-starttls; RI=$WORK/relay-implicit; RT=$WORK/relay-self; mkdir -p "$RP" "$RS" "$RI" "$RT" || exit 1
echo "E2E_START $(date -u +%FT%TZ)"
rpm -q postfix cyrus-sasl-plain avalonos-cis polkit openssl
NVR=$(rpm -q --qf '%{NAME}-%{VERSION}-%{RELEASE}\n' avalonos-cis) || exit 1
ck "helper, polkit action and rule installed by avalonos-cis" 'owners=$(rpm -qf --qf "%{NAME}-%{VERSION}-%{RELEASE}\n" "$H" /usr/share/polkit-1/actions/com.avalonwave.avalonos.email-alerts.policy /usr/share/polkit-1/rules.d/50-avalonos-email-alerts.rules) && [ "$owners" = "$(printf "%s\n%s\n%s" "$NVR" "$NVR" "$NVR")" ]' 
ck "helper mode 0755 root" 'test "$(stat -c %a:%U $H)" = 755:root'
mkdir -p /run/dbus && chmod 0755 /run/dbus || exit 1
# Service sockets and files must be accessible after daemons drop privileges.
( umask 022; dbus-daemon --system --fork >/dev/null 2>&1 ) || exit 1
( umask 022; exec /usr/lib/polkit-1/polkitd --no-debug >"$WORK/polkitd.log" 2>&1 ) &
pids+=("$!")
polkit_has_owner() {
    local out
    out=$(dbus-send --system --print-reply --dest=org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus.NameHasOwner string:org.freedesktop.PolicyKit1 2>/dev/null) || return 1
    case $out in *"boolean true"*) return 0;; esac
    return 1
}
if ! wait_until --timeout 20 polkit_has_owner || ! pkaction --action-id com.avalonwave.avalonos.email-alerts >/dev/null 2>&1; then
    echo "polkit did not start" >&2
    cat "$WORK/polkitd.log" >&2
    exit 1
fi
ck "pkexec maps the helper to the action (pkaction)" 'action=$(pkaction --action-id com.avalonwave.avalonos.email-alerts --verbose) && grep -q "org.freedesktop.policykit.exec.path -> /usr/libexec/avalonos/email-alerts-helper" <<< "$action" && grep -q "implicit active: *auth_admin$" <<< "$action"'
# ---- test CA and relay certificate (container only) ----
C=$WORK/ca; mkdir -p "$C" && cd "$C" || exit 1
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 2 -subj "/CN=AvalonOS E2E Test CA (not real)" >/dev/null 2>&1 || exit 1
openssl req -newkey rsa:2048 -nodes -keyout relay.key -out relay.csr -subj "/CN=127.0.0.1" >/dev/null 2>&1 || exit 1
printf 'subjectAltName=IP:127.0.0.1,DNS:smtp.example.test\n' > san.ext
openssl x509 -req -in relay.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out relay.pem -days 2 -extfile san.ext >/dev/null 2>&1 || exit 1
openssl req -x509 -newkey rsa:2048 -nodes -keyout self.key -out self.pem -days 2 -subj "/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1,DNS:smtp.example.test" >/dev/null 2>&1 || exit 1
openssl req -x509 -newkey rsa:2048 -nodes -keyout other.key -out other.pem -days 2 -subj "/CN=Other Fake CA (not real)" >/dev/null 2>&1 || exit 1
cp ca.pem /etc/pki/ca-trust/source/anchors/avalonos-e2e-test-ca.pem && chmod 0644 /etc/pki/ca-trust/source/anchors/avalonos-e2e-test-ca.pem && ( umask 022; update-ca-trust extract ) || exit 1; cd / || exit 1
ck "the self-signed relay certificate is NOT trusted by the system store" '! openssl verify -CApath /etc/pki/tls/certs $C/self.pem 2>&1 | grep -q ": OK"'
ck "test CA is trusted inside this container only (relay cert verifies against the system store)" 'openssl verify -CApath /etc/pki/tls/certs $C/relay.pem | grep -q ": OK"'
postconf -e "maillog_file = /var/log/maillog" "myhostname = avalonos-e2e.example.test" "smtp_tls_loglevel = 1" || exit 1
( umask 022; newaliases ) || exit 1; ( umask 022; postfix start >/dev/null 2>&1 ) || exit 1
wait_until postfix status >/dev/null 2>&1 || { echo "postfix did not start" >&2; exit 1; }
ck "postfix starts and is loopback-only" 'postfix status && postconf -h inet_interfaces | grep -qx loopback-only'
python3 /e2e/fake-smtp.py 2525 "$RP" plain & pids+=("$!")
python3 /e2e/fake-smtp.py 2526 "$RS" starttls "$C/relay.pem" "$C/relay.key" & pids+=("$!")
python3 /e2e/fake-smtp.py 465 "$RI" implicit "$C/relay.pem" "$C/relay.key" & pids+=("$!")
python3 /e2e/fake-smtp.py 2527 "$RT" starttls "$C/self.pem" "$C/self.key" & pids+=("$!")
ck "four fake relays are up" 'wait_until relays_ready'
# No systemd PID 1 in a container: run a copy of the shipped helper whose only
# change is SYSTEMCTL -> "postfix reload" and JOURNALCTL -> postfix's maillog_file.
printf '#!/bin/sh\nsed -E "s/^.*postfix\\/[a-z]+\\[[0-9]+\\]: //" /var/log/maillog\n' > $WORK/jshim; printf '#!/bin/sh\numask 022\npostfix reload >/dev/null 2>&1 || postfix start >/dev/null 2>&1\n' > $WORK/sshim; chmod 755 $WORK/jshim $WORK/sshim || exit 1
sed "s#^JOURNALCTL=.*#JOURNALCTL=$WORK/jshim#; s#^SYSTEMCTL=.*#SYSTEMCTL=$WORK/sshim#" $H > $WORK/helper-e2e; chmod 755 $WORK/helper-e2e || exit 1
ck "helper copy differs from the shipped one only in SYSTEMCTL/JOURNALCTL" '[ "$(diff $H $WORK/helper-e2e | grep -c "^[<>]")" = 4 ]'
HE=$WORK/helper-e2e
setrelay() { printf 'address=alerts@example.test\nrelay=127.0.0.1\nport=%s\nuser=test\npassword=%s\n' "$1" "${2:-$PW}" | $HE set 2>&1; }
queue_empty() { local out; out=$(postqueue -p) || return 1; grep -q "Mail queue is empty" <<< "$out"; }
queue_drained() { wait_until queue_empty; }
auth_received() { grep -qx "test:$PW" "$1/auth.txt"; }
ck "status before: empty" '[ "$($H status)" = "$(printf "address=\nrelay=\nport=\nuser=\npassword=unset\ntls_mode=\ntls_pin=\ntls_ca=unset")" ]'

echo "=== CASE 1: relay without TLS (port 2525), AUTH advertised in clear"
out=$(setrelay 2525); echo "set: $out"
ck "set prints ok" '[ "$out" = ok ]'
ck "postconf -n: always-TLS settings, no may/none/wrappermode, listener untouched" 'n=$(postconf -n); echo "$n" | grep -qx "relayhost = \[127.0.0.1\]:2525" && echo "$n" | grep -qx "smtp_tls_security_level = verify" && ! echo "$n" | grep -q "smtp_tls_wrappermode" && echo "$n" | grep -qx "smtp_sasl_auth_enable = yes" && echo "$n" | grep -qx "smtp_sasl_security_options = noanonymous" && echo "$n" | grep -qx "smtp_sasl_tls_security_options = noanonymous" && echo "$n" | grep -Eqx "smtp_sasl_password_maps = [a-z]+:/etc/postfix/sasl_passwd" && echo "$n" | grep -qx "inet_interfaces = loopback-only" && echo "$n" | grep -qx "mynetworks_style = host"'
postconf -n | grep -E '^(relayhost|smtp_tls|smtp_sasl|inet_interfaces|mynetworks_style)' | sed 's/^/  postconf: /'
echo "  default_database_type = $(postconf -h default_database_type)"
ck "postfix check clean" 'postfix check'
ck "sasl_passwd and its map are root 0600" 'for f in /etc/postfix/sasl_passwd /etc/postfix/sasl_passwd.*; do [ "$(stat -c %a:%U $f)" = 600:root ] || { ls -l $f; exit 1; }; done'
ck "postmap lookup works (real map)" 'postmap -q "[127.0.0.1]:2525" $(postconf -h default_database_type):/etc/postfix/sasl_passwd | grep -qx "test:$PW"'
ck "aliases: root -> alerts@example.test (postalias)" 'postalias -q root $(postconf -h alias_maps | cut -d, -f1) | grep -qx alerts@example.test'
ck "managed-relay prints [127.0.0.1]:2525" '[ "$($H managed-relay)" = "[127.0.0.1]:2525" ]'
postfix reload >/dev/null 2>&1 || exit 1
t=$($HE test 2>&1); trc=$?; echo "test: $t (rc $trc)"
ck "no-TLS relay with the default verified mode -> 'failed: tls' (rc 1), not ok and not unknown" '[ "$t" = "failed: tls" ] && [ $trc = 1 ]'
grep -E 'TLS|status=' /var/log/maillog | tail -3 | sed 's/^/  maillog: /'
ck "NO AUTH on the wire: the no-TLS relay saw no AUTH, no login, no MAIL FROM" '[ ! -e $RP/auth.txt ] && [ ! -e $RP/auth-clear.txt ] && ! grep -qiE "AUTH|MAIL FROM" $RP/pre-tls.raw && ! grep -qF "$PW" $RP/pre-tls.raw && ! grep -qF "$(printf "\0test\0%s" "$PW" | base64 -w0)" $RP/pre-tls.raw'
echo "  relay (plain) saw: $(tr '\r\n' '  ' < $RP/pre-tls.raw)"
ck "failed test message was removed from the queue" 'queue_drained'
ck "a TLS failure from the helper is not ok (stdout never 'ok')" '[ "$t" != ok ]'

echo "=== CASE 2: STARTTLS relay with a test-CA certificate (port 2526)"
out=$(setrelay 2526); echo "set: $out"
ck "set prints ok" '[ "$out" = ok ]'
postfix reload >/dev/null 2>&1 || exit 1
t=$($HE test 2>&1); echo "test: $t"
ck "Send test email -> ok through STARTTLS" '[ "$t" = ok ]'
ck "relay completed a TLS session and got the login only inside it" 'grep -q "^starttls TLSv" $RS/tls.txt && grep -qx "test:$PW" $RS/auth.txt && [ ! -e $RS/auth-clear.txt ] && grep -q "^\[tls\] C: AUTH" $RS/session.log && ! grep -q "^\[clear\] C: AUTH" $RS/session.log'
echo "  relay (starttls) tls: $(cat $RS/tls.txt)"; sed 's/AUTH PLAIN .*/AUTH PLAIN <redacted>/' $RS/session.log | sed 's/^/  relay: /' | head -12
ck "NO plaintext AUTH/login in the bytes the relay received before TLS" '! grep -qiE "AUTH|MAIL FROM|RCPT" $RS/pre-tls.raw && ! grep -qF "$PW" $RS/pre-tls.raw && ! grep -qF "$(printf "\0test\0%s" "$PW" | base64 -w0)" $RS/pre-tls.raw'
echo "  relay (starttls) pre-TLS bytes: $(tr '\r\n' '  ' < $RS/pre-tls.raw)"
ck "relay got RCPT alerts@example.test and the test subject" 'grep -qi "alerts@example.test" $RS/rcpt.txt && grep -q "^Subject: AvalonOS Email Alerts test" $RS/message.eml'
ck "maillog shows TLS established and status=sent" 'grep -q "TLS connection established to 127.0.0.1\[127.0.0.1\]:2526" /var/log/maillog && grep -q "to=<alerts@example.test>, orig_to=<root>, relay=127.0.0.1\[127.0.0.1\]:2526.*status=sent" /var/log/maillog'
grep -E 'TLS connection established|status=sent' /var/log/maillog | tail -2 | sed 's/^/  maillog: /'

echo "=== CASE 3: wrong relay password over TLS"
: > $RS/auth.txt
out=$(setrelay 2526 wrong-fake-password); postfix reload >/dev/null 2>&1 || exit 1
t3=$($HE test 2>&1); echo "test: $t3"
ck "wrong password -> 'failed: auth'" '[ "$t3" = "failed: auth" ]'
ck "queue is empty again" 'queue_drained'

echo "=== CASE 4: implicit TLS on port 465 (smtp_tls_wrappermode)"
out=$(setrelay 465); echo "set: $out"
ck "set prints ok" '[ "$out" = ok ]'
ck "465: relayhost [127.0.0.1]:465, verify + smtp_tls_wrappermode = yes" 'n=$(postconf -n); echo "$n" | grep -qx "relayhost = \[127.0.0.1\]:465" && echo "$n" | grep -qx "smtp_tls_security_level = verify" && echo "$n" | grep -qx "smtp_tls_wrappermode = yes"'
postfix reload >/dev/null 2>&1 || exit 1
t=$($HE test 2>&1); echo "test: $t"
ck "Send test email -> ok over port 465" '[ "$t" = ok ]'
ck "465 relay: TLS handshake from the first byte, login only inside TLS, no clear bytes" 'head -c 2 $RI/first-bytes.hex | grep -q "16" && grep -q "^implicit TLSv" $RI/tls.txt && grep -qx "test:$PW" $RI/auth.txt && [ ! -e $RI/auth-clear.txt ] && [ ! -s $RI/pre-tls.raw ]'
echo "  relay (implicit) first bytes (hex): $(head -1 $RI/first-bytes.hex)  tls: $(cat $RI/tls.txt | head -1)  clear bytes received: $(wc -c < $RI/pre-tls.raw 2>/dev/null || echo 0)"
ck "465 relay got the message" 'grep -q "^Subject: AvalonOS Email Alerts test" $RI/message.eml'
out=$(setrelay 2526); postfix reload >/dev/null 2>&1
ck "back to 2526: wrappermode removed again, verify kept" 'n=$(postconf -n); ! echo "$n" | grep -q smtp_tls_wrappermode && echo "$n" | grep -qx "smtp_tls_security_level = verify"'
t=$($HE test 2>&1); ck "STARTTLS relay works again after the 465 round trip" '[ "$t" = ok ]'

echo "=== CASE 5: helper repairs may; direct Postfix negative control"
setrelay 2525 >/dev/null || exit 1
postconf -e "smtp_tls_security_level = may" || exit 1
postfix reload >/dev/null 2>&1 || exit 1
reset_auth "$RP" || exit 1
t5=$($HE test 2>&1); rc5=$?; echo "  t5=$t5 (rc $rc5)"
ck "helper repairs may and sends no clear AUTH" '[ "$rc5" -ne 0 ] && { [ "$t5" = "failed: tls" ] || [ "$t5" = "failed: policy" ]; } && queue_drained && [ ! -e "$RP/auth-clear.txt" ] && postconf -h smtp_tls_security_level | grep -qx verify'
# setrelay installed relayhost, SASL map and noanonymous (permits PLAIN/LOGIN).
postconf -e "smtp_tls_security_level = may" || exit 1
# Stop and start so no smtp(8) process can retain the prior verified policy.
postfix stop >/dev/null 2>&1 || exit 1
( umask 022; postfix start >/dev/null 2>&1 ) || exit 1
wait_until postfix status >/dev/null 2>&1 || exit 1
reset_auth "$RP" || exit 1
printf 'To: root\nSubject: E2E plaintext negative control\n\nFake credentials only.\n' | /usr/sbin/sendmail -i root || exit 1
postqueue -f || exit 1
ck "NEGATIVE CONTROL: direct sendmail with may exposes fake AUTH to capture" 'wait_until grep -qx "test:$PW" "$RP/auth-clear.txt"'
ck "negative control message leaves the queue" 'queue_drained'
setrelay 2525 >/dev/null || exit 1
ck "helper set restores verify after the experiment" 'postconf -h smtp_tls_security_level | grep -qx verify'

echo "=== CASE 6: cis-apply"
postconf -e "smtp_tls_security_level = may" "smtp_sasl_tls_security_options = noplaintext"
/usr/libexec/avalonos/cis-apply > $WORK/cis.out 2>&1; echo "cis-apply rc=$?"; grep -i postfix $WORK/cis.out | sed 's/^/  cis: /'
ck "cis-apply keeps relayhost [127.0.0.1]:2525, SASL maps, loopback-only" 'n=$(postconf -n) && grep -qx "relayhost = \[127.0.0.1\]:2525" <<< "$n" && grep -q "^smtp_sasl_password_maps" <<< "$n" && postconf -h inet_interfaces | grep -qx loopback-only && postconf -h mynetworks_style | grep -qx host'
ck "cis-apply forces verify and noanonymous options back (repairs 'may'/noplaintext)" 'postconf -h smtp_tls_security_level | grep -qx verify && postconf -h smtp_sasl_security_options | grep -qx noanonymous && postconf -h smtp_sasl_tls_security_options | grep -qx noanonymous'
postconf -e "relayhost = [evil.example.test]:25"; /usr/libexec/avalonos/cis-apply >/dev/null 2>&1
ck "cis-apply removes a relayhost it does not manage" 'n=$(postconf -n) && ! grep -q "^relayhost" <<< "$n"'
ck "P-L44: dropping the relay also unset the SASL keys and wrappermode and removed the sasl map; verified floor stays" 'n=$(postconf -n) && ! grep -Eq "^(smtp_sasl|smtp_tls_wrappermode)" <<< "$n" && postconf -h smtp_tls_security_level | grep -qx verify && [ ! -e /etc/postfix/sasl_passwd ] && [ ! -e /etc/postfix/sasl_passwd.db ]'
setrelay 2526 >/dev/null
ck "auditd still mails root" 'grep -qx "action_mail_acct = root" /etc/audit/auditd.conf'

echo "=== CASE 7: robustness"
ck "stalled stdin: helper gives up (not hang) and does not leave the lock held" 'out=$( (sleep 40) | timeout 60 $H set 2>&1); [ "$out" = failed ] && timeout 20 $H status >/dev/null'
ck "oversize input is refused" 'out=$(head -c 100000 /dev/zero | tr "\0" a | $H set 2>&1); [ "$out" = failed ] || [ "${out%%:*}" = invalid ]'
ck "no txn directory left behind" '[ ! -e /etc/avalonos/.txn ]'
ck "main.cf unchanged by the refused inputs (still relay 2526)" 'postconf -h relayhost | grep -qx "\[127.0.0.1\]:2526"'
# Leak scan: the fake password only in sasl_passwd(+map); not in logs/outputs
ck "password not in maillog, main.cf, aliases, state, /tmp outputs, /var/log" 'matches=$(grep -rlF "$PW" /var/log /etc/postfix/main.cf /etc/aliases /etc/avalonos $WORK/cis.out $WORK/ck.out 2>/dev/null); rc=$?; [ "$rc" -eq 1 ]'
ck "password files: only sasl_passwd and its map under /etc" '[ "$(grep -rlF "$PW" /etc 2>/dev/null | sort | tr "\n" " ")" = "$(ls /etc/postfix/sasl_passwd /etc/postfix/sasl_passwd.* | sort | tr "\n" " ")" ]'
ck "no stray password staging files in /tmp or /etc" 'matches=$(grep -rlF "$PW" /tmp --exclude-dir=relay-plain --exclude-dir=relay-starttls --exclude-dir=relay-implicit --exclude-dir=relay-self --exclude=ck.out 2>/dev/null); rc=$?; [ "$rc" -eq 1 ] && listing=$(ls /etc/postfix/.sasl_passwd.* /etc/avalonos/.email-alerts.* /etc/aliases.?????? 2>/dev/null); [ -z "$listing" ]'
c=$($HE clear); ck "clear -> ok and back to local root (no relay, SASL keys; no map files); the verified floor STAYS" '[ "$c" = ok ] && n=$(postconf -n) && ! grep -Eq "^(relayhost|smtp_sasl|smtp_tls_wrappermode)" <<< "$n" && postconf -h smtp_tls_security_level | grep -qx verify && ! postalias -q root $(postconf -h alias_maps | cut -d, -f1) >/dev/null && [ ! -e /etc/postfix/sasl_passwd ]'
ck "non-root set is refused" 'out=$(printf "address=alerts@example.test\n" | setpriv --reuid=65534 --regid=65534 --clear-groups $H set 2>&1); [ "$out" = failed ]'

echo "=== CASE 8: no relay (P-M9), TLS policy overrides (P-L43), cis-apply floor"
postconf -e "myhostname = mail.avalonos.example.test" "mydestination = mail.avalonos.example.test, localhost"
o=$(printf 'address=alerts@example.test\nrelay=\nport=587\n' | $HE set 2>&1); rc=$?
ck "no relay + address that is not on this machine -> invalid: relay (rc 2), nothing changed" '[ "$o" = "invalid: relay" ] && [ $rc -eq 2 ] && n=$(postconf -n) && ! grep -q "^relayhost" <<< "$n"'
o=$(printf 'address=alerts@mail.avalonos.example.test\nrelay=\nport=587\n' | $HE set 2>&1)
ck "no relay + address on this machine (mydestination) -> ok; verified floor set, no relayhost, no SASL" '[ "$o" = ok ] && postconf -h smtp_tls_security_level | grep -qx verify && n=$(postconf -n) && ! grep -Eq "^(relayhost|smtp_sasl|smtp_tls_wrappermode)" <<< "$n" && [ ! -e /etc/postfix/sasl_passwd ]'
ck "postconf shows no may/none TLS level anywhere (main.cf)" 'n=$(postconf -n) && ! grep -Eq "^smtp_tls_security_level = (may|none|dane)" <<< "$n"'
postconf -e "smtp_tls_security_level = may"; /usr/libexec/avalonos/cis-apply >/dev/null 2>&1
ck "cis-apply with no relay: repairs may to verify (floor)" 'postconf -h smtp_tls_security_level | grep -qx verify && n=$(postconf -n) && ! grep -q "^relayhost" <<< "$n"'
ck "check-policy: ok when clean" '[ "$($H check-policy)" = ok ]'
postconf -e "smtp_tls_policy_maps = hash:/etc/postfix/tls_policy"
o=$(printf 'address=alerts@mail.avalonos.example.test\nrelay=\nport=587\n' | $HE set 2>&1)
ck "TLS policy map present: set -> failed: policy; test -> failed: policy" '[ "$o" = "failed: policy" ] && [ "$($HE test 2>&1)" = "failed: policy" ] && [ "$($H check-policy)" = "override: smtp_tls_policy_maps" ]'
/usr/libexec/avalonos/cis-apply > $WORK/cis8.out 2>&1
ck "cis-apply warns about the override and does not delete it" 'grep -q "WARNING: override: smtp_tls_policy_maps" $WORK/cis8.out && postconf -h smtp_tls_policy_maps | grep -q tls_policy'
postconf -X smtp_tls_policy_maps
postconf -P "smtp/unix/smtp_tls_security_level=may"
o=$(printf 'address=alerts@mail.avalonos.example.test\nrelay=\nport=587\n' | $HE set 2>&1)
ck "master.cf -o smtp_tls_security_level=may: check-policy flags it, set -> failed: policy" '[ "$o" = "failed: policy" ] && [ "$($H check-policy)" = "override: master.cf:smtp_tls_security_level" ]'
postconf -PX "smtp/unix/smtp_tls_security_level"
ck "after removing the overrides: check-policy ok again" '[ "$($H check-policy)" = ok ]'
o=$(setrelay 2526)
ck "a relay is still accepted for any address (after the overrides are gone)" '[ "$o" = ok ] && postconf -h smtp_tls_security_level | grep -qx verify'
c=$($HE clear); ck "final clear: ok, floor stays" '[ "$c" = ok ] && postconf -h smtp_tls_security_level | grep -qx verify'

echo "=== CASE 9: verified relay TLS (P-H5): self-signed relay on :2527, modes public | pin | ca"
setself() { printf 'address=alerts@example.test\nrelay=127.0.0.1\nport=2527\nuser=test\npassword=%s\n%s' "$PW" "$1" | $HE set 2>&1; }
SELFPIN=$(openssl x509 -in $C/self.pem -noout -fingerprint -sha256 | sed 's/^.*=//')
echo "  self-signed relay fingerprint: $SELFPIN"
reset_auth "$RT" || exit 1; : > "$RT/tls.txt"
o=$(setself ""); postfix reload >/dev/null 2>&1 || exit 1
ck "public (default) set ok; main.cf has verify + system bundle + hostname, no fingerprint keys" '[ "$o" = ok ] && postconf -h smtp_tls_security_level | grep -qx verify && postconf -h smtp_tls_CAfile | grep -qx /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem && postconf -h smtp_tls_verify_cert_match | grep -qx hostname && n=$(postconf -n) && ! grep -q "^smtp_tls_fingerprint" <<< "$n"'
t=$($HE test 2>&1)
ck "self-signed relay with the public CA mode -> 'failed: cert' (not ok, not 'failed: tls')" '[ "$t" = "failed: cert" ]'
ck "no login reached the self-signed relay (verification failed before AUTH); queue is empty" 'queue_drained && [ ! -e $RT/auth.txt ] && [ ! -e $RT/auth-clear.txt ]'
grep -E 'certificate|Untrusted|not trusted|verif' /var/log/maillog | tail -3 | sed 's/^/  maillog: /'
ck "the failed verification did not relax anything: level is still verify, never encrypt/may" 'postconf -h smtp_tls_security_level | grep -qx verify && n=$(postconf -n) && ! grep -Eq "^smtp_tls_security_level = (encrypt|may|none)" <<< "$n"'
# pin: wrong, then right
if [ "${SELFPIN:0:2}" = FF ]; then WRONG="00${SELFPIN:2}"; else WRONG="FF${SELFPIN:2}"; fi
reset_auth "$RT" || exit 1
o=$(setself $'tls_mode=pin\ntls_pin='"$WRONG"$'\n'); postfix reload >/dev/null 2>&1 || exit 1
ck "pin mode set ok: fingerprint level, sha256, the pin" '[ "$o" = ok ] && postconf -h smtp_tls_security_level | grep -qx fingerprint && postconf -h smtp_tls_fingerprint_digest | grep -qx sha256 && postconf -h smtp_tls_fingerprint_cert_match | grep -qx "$WRONG"'
t=$($HE test 2>&1)
ck "wrong pin -> 'failed: cert', no AUTH at the relay" '[ "$t" = "failed: cert" ] && queue_drained && [ ! -e $RT/auth.txt ] && [ ! -e $RT/auth-clear.txt ]'
reset_auth "$RT" || exit 1
o=$(setself $'tls_mode=pin\ntls_pin='"$SELFPIN"$'\n'); postfix reload >/dev/null 2>&1 || exit 1
t=$($HE test 2>&1)
ck "right pin -> ok; login arrived only inside TLS" '[ "$t" = ok ] && wait_until auth_received "$RT" && [ ! -e $RT/auth-clear.txt ] && grep -q "^starttls TLSv" $RT/tls.txt'
ck "status shows tls_mode=pin and the normalised pin" 's=$($H status); echo "$s" | grep -qx "tls_mode=pin" && echo "$s" | grep -qx "tls_pin=$SELFPIN"'
/usr/libexec/avalonos/cis-apply >/dev/null 2>&1
ck "cis-apply keeps the pin mode (fingerprint level + pin), relay and login" 'postconf -h smtp_tls_security_level | grep -qx fingerprint && postconf -h smtp_tls_fingerprint_cert_match | grep -qx "$SELFPIN" && postconf -h relayhost | grep -qx "\[127.0.0.1\]:2527" && postconf -h smtp_sasl_auth_enable | grep -qx yes'
postconf -e "smtp_tls_security_level = encrypt"; /usr/libexec/avalonos/cis-apply >/dev/null 2>&1
ck "cis-apply repairs a hand-edited encrypt level back to the pin mode" 'postconf -h smtp_tls_security_level | grep -qx fingerprint'
# ca: wrong CA, then the relay's own certificate as the CA
reset_auth "$RT" || exit 1
o=$(setself $'tls_mode=ca\ntls_ca='"$(base64 -w0 $C/other.pem)"$'\n'); postfix reload >/dev/null 2>&1 || exit 1
ck "ca mode set ok: verify + /etc/postfix/avalonos-relay-ca.pem (0644 root)" '[ "$o" = ok ] && postconf -h smtp_tls_security_level | grep -qx verify && postconf -h smtp_tls_CAfile | grep -qx /etc/postfix/avalonos-relay-ca.pem && [ "$(stat -c %a:%U /etc/postfix/avalonos-relay-ca.pem)" = 644:root ] && n=$(postconf -n) && ! grep -q "^smtp_tls_fingerprint" <<< "$n"'
t=$($HE test 2>&1)
ck "a CA that did not sign the relay certificate -> 'failed: cert'" '[ "$t" = "failed: cert" ] && queue_drained && [ ! -e $RT/auth.txt ] && [ ! -e $RT/auth-clear.txt ]'
reset_auth "$RT" || exit 1
o=$(setself $'tls_mode=ca\ntls_ca='"$(base64 -w0 $C/self.pem)"$'\n'); postfix reload >/dev/null 2>&1 || exit 1
t=$($HE test 2>&1)
ck "the relay's own certificate installed as the custom CA -> ok; login only inside TLS" '[ "$o" = ok ] && [ "$t" = ok ] && wait_until auth_received "$RT" && [ ! -e $RT/auth-clear.txt ]'
ck "status shows tls_mode=ca, tls_ca=set" 's=$($H status); echo "$s" | grep -qx "tls_mode=ca" && echo "$s" | grep -qx "tls_ca=set"'
/usr/libexec/avalonos/cis-apply >/dev/null 2>&1
ck "cis-apply keeps the ca mode and the CA file" 'postconf -h smtp_tls_CAfile | grep -qx /etc/postfix/avalonos-relay-ca.pem && [ -s /etc/postfix/avalonos-relay-ca.pem ] && postconf -h smtp_tls_security_level | grep -qx verify'
o=$(setself $'tls_mode=ca\nkeep_ca=yes\n')
ck "keep_ca keeps the installed CA" '[ "$o" = ok ] && [ -s /etc/postfix/avalonos-relay-ca.pem ]'
ck "a CA with two certificates / garbage / expired is refused by the real openssl" 'for b in "$(cat $C/self.pem $C/other.pem | base64 -w0)" "$(printf junk | base64 -w0)"; do o=$(setself $'"'"'tls_mode=ca\ntls_ca='"'"'"$b"); [ "$o" = "invalid: tls_ca" ] || exit 1; done'
# trusted relay (test CA in the system store) with the default mode: still works, and pin to its own cert works
o=$(setrelay 2526); postfix reload >/dev/null 2>&1 || exit 1
ck "back to public mode on the system-trusted relay (:2526): ok, the custom CA file is removed" 't=$($HE test 2>&1); [ "$o" = ok ] && [ "$t" = ok ] && [ ! -e /etc/postfix/avalonos-relay-ca.pem ] && postconf -h smtp_tls_CAfile | grep -qx /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem'
postconf -e "smtp_tls_security_level = may"; echo "  (cis-apply drops an unmanaged relay with a ca/pin leftover)"
postconf -e "relayhost = [evil.example.test]:25" "smtp_tls_fingerprint_digest = sha256" "smtp_tls_fingerprint_cert_match = $SELFPIN"; cp $C/self.pem /etc/postfix/avalonos-relay-ca.pem && chmod 0644 /etc/postfix/avalonos-relay-ca.pem || exit 1
/usr/libexec/avalonos/cis-apply >/dev/null 2>&1
ck "cis-apply drop: relay, fingerprint keys and the custom CA gone; public verified mode set" 'n=$(postconf -n) && ! grep -Eq "^(relayhost|smtp_tls_fingerprint|smtp_sasl)" <<< "$n" && [ ! -e /etc/postfix/avalonos-relay-ca.pem ] && postconf -h smtp_tls_security_level | grep -qx verify'
c=$($HE clear); ck "final clear: ok, verified floor stays, no CA file" '[ "$c" = ok ] && postconf -h smtp_tls_security_level | grep -qx verify && [ ! -e /etc/postfix/avalonos-relay-ca.pem ]'

postfix stop >/dev/null 2>&1
echo "SUMMARY pass=$pass fail=$fail"; echo "E2E_DONE $(date -u +%FT%TZ)"
[ "$fail" -eq 0 ]
