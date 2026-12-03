# ADR 0023: Email Alerts (one address, relay and optional login)

- Status: accepted
- Date: 2026-12-06
- Fedora: 44

## Decision

Add an "Email Alerts" page to the Rust network menu (waybar network
settings). An administrator sets one address that root's mail (including
the auditd space alerts) is forwarded to, an SMTP relay with port when required,
and an optional relay login, and can send a test email.

Master Chief, Dec 6 12:53 PM CT: "so we use postfix to send alerts to the
local root email right now. we should let users pick what email to send
alerts to. In the network settings, in waybar, add the option called "Email
Alerts" which lets the user decide where to send emails".

Master Chief, Dec 6 1:09 PM CT: "One address"; "Yes, relay and login go in
the Email Alerts dialog"; "Store it in a root-only file"; "Yes, add a test
email button"; "Admins only with a password prompt"; "Yes, keep the relay
through CIS apply". The 1:09 PM answer to the encryption question was
superseded at 4:47 PM CT (Master Chief, to Code Security): "require
encryption for smtp relay" and "we cant send plaintext".

Asked at 9:05 PM CT whether that rule also covers alert mail sent WITHOUT a
relay, Master Chief answered: "Yes, fix it in 0.3.2". Both halves of Security's
P-M9 option are used: a relay is required unless the address is on this machine,
and public-CA verified TLS settings stay set even with no relay.


Master Chief, Dec 6 9:15 PM CT: "Fix P-H5: verify relay certificates, with pin or custom CA for self-signed". The chosen design requires verification with public CA, fingerprint pin, or custom CA; it never falls back to weaker TLS.

## Design

- Root helper `/usr/libexec/avalonos/email-alerts-helper` (avalonos-cis),
  run by net-menu through `pkexec`. polkit action
  `com.avalonwave.avalonos.email-alerts` (`auth_admin`) and rule
  `50-avalonos-email-alerts.rules`: wheel gets `AUTH_ADMIN` (password every
  time), every other non-root user `NO`; same model as the Update Center.
- One address: `/etc/aliases` `root: <address>` and `newaliases`. auditd keeps
  `action_mail_acct = root`.
- Password: on the helper's stdin only; written only to
  `/etc/postfix/sasl_passwd` (root, `0600`) and its `postmap` map (`0600`).
  Not in argv, environment, logs, journal, helper output or the settings
  file `/etc/avalonos/email-alerts.conf` (address, relay, port, user).
- TLS and certificate verification are mandatory, without fallback or an
  opt-out. Public CA (default) sets `smtp_tls_security_level = verify`,
  `smtp_tls_CAfile = /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem` and
  `smtp_tls_verify_cert_match = hostname`; the certificate must chain to a
  public CA and match the relay name (Fedora 44 no longer ships
  `/etc/pki/tls/certs/ca-bundle.crt`, so the extracted bundle is named
  directly). Pin fingerprint sets
  `smtp_tls_security_level = fingerprint`, `smtp_tls_fingerprint_digest = sha256`
  and `smtp_tls_fingerprint_cert_match = <fingerprint>`. The administrator
  obtains the SHA-256 fingerprint from the relay administrator, not over the
  same network path. It accepts 64 hex characters or 32 hex pairs separated
  by single colons and stores uppercase colon-separated pairs. Custom CA sets
  `verify`, `smtp_tls_CAfile = /etc/postfix/avalonos-relay-ca.pem` and
  `smtp_tls_verify_cert_match = hostname`. The page reads the PEM as the
  signed-in user; the helper accepts at most 6000 bytes, exactly one
  certificate parsed by `openssl x509` and not expired, and installs it as
  root, mode `0644`. The avalonos-cis package requires `openssl`.
- The page offers a fixed Certificate check dropdown, a fingerprint field for
  Pin and a CA path with file chooser for Custom CA. All are hidden without a
  relay; the page validates the fingerprint and CA file before calling the
  helper. `set` accepts `tls_mode`, `tls_pin`, `tls_ca` (base64 PEM), and
  `keep_ca`; invalid values return `invalid: tls_mode|tls_pin|tls_ca`.
  `status` also prints `tls_mode=`, `tls_pin=`, and `tls_ca=`; other helper
  subcommand outputs are unchanged.
- Port 465 uses implicit TLS (`smtp_tls_wrappermode = yes`); 587 and 25 use
  STARTTLS. Relays without TLS are not supported. SASL options are
  `noanonymous`; `cyrus-sasl-plain` supports PLAIN/LOGIN over required TLS.
- A relay is required unless the address domain is in Postfix `mydestination`;
  otherwise Save returns `invalid: relay`. Public-CA settings remain without a
  relay and after Clear.
- If `smtp_tls_policy_maps` or `smtp_tls_per_site` is set, or master.cf has
  a `-o smtp_tls_security_level=` other than `verify`, `secure`, `fingerprint`
  or `dane-only`, or a `-o smtp_tls_policy_maps=` or
  `-o smtp_tls_per_site=` override, Save and Test return `failed: policy`.
  Any user can run `email-alerts-helper check-policy` to get `ok` or
  `override: <setting names>` (exit 1 for overrides).
- The helper reads the stdin payload into memory (deadline, size cap, no
  temporary files). `set` and `clear` are transactional: new aliases,
  `sasl_passwd` and `main.cf` are staged and renamed into place, and
  everything is restored if `postmap`, `postconf`, `newaliases` or the
  reload fails (a crash leaves a recovery directory that the next run
  rolls back under the lock).
- `cis-apply` keeps only the relay matching the helper's `managed-relay`.
  When dropping another relay it removes SASL settings and files,
  `smtp_tls_wrappermode`, `smtp_tls_fingerprint_digest`,
  `smtp_tls_fingerprint_cert_match`, `smtp_tls_verify_cert_match` and the
  custom CA file, and sets public-CA settings. Every run re-applies the
  managed mode, or public-CA settings without a relay, repairing hand-edited
  `may`, `none` or `encrypt`. It re-applies the 465 wrapper and SASL options
  for a kept relay. It warns about TLS overrides in
  `/var/log/avalonos-cis.log` and the journal (tag `avalonos-cis`), never
  deletes them, and an admin must remove them. It still forces
  `inet_interfaces = loopback-only` and `mynetworks_style = host`.
- The test button submits one message (unique Message-ID) to root and
  follows it through the root alias to its final status, from postfix's
  journal lines only (never the message text). It reports ok, or
  `failed: tls` (no TLS or handshake failure) / `failed: cert` (untrusted issuer, name mismatch or pin mismatch) / `failed: auth` / `failed`, and removes a failed test
  message from the queue. The UI maps these to readable text; a timeout is
  shown as "unknown", never as ok. Certificate failure is shown as "Test failed: the relay's certificate could not be verified ..."; mail waits in the queue. Save has a 90 s UI limit, Test 180 s.
- The UI empties the password entry after Test or Clear and on leaving the
  page. Test can say "Test not run: this machine has a Postfix TLS override
  ..." and Save can say "Not saved: ...". Save does not run a test; each
  helper call asks for the admin password.
- The polkit rule also requires a local, active session.

## CIS / SCAP

The AvalonOS Workstation L2 profile selects three mail-related rules:
`package_postfix_installed`, `postfix_network_listening_disabled`
(`inet_interfaces`) and `auditd_data_retention_action_mail_acct`. None looks
at relayhost, TLS or SASL settings or `/etc/aliases`, and the helper never
changes `inet_interfaces` or `action_mail_acct`, so all three are expected to
still pass (QA confirms with a live scan after a relay is set). The waiver
count stays at 4. CIS apply enforces the managed verified TLS mode, or public-CA settings without a relay, on every run and
warns about TLS policy overrides without removing them; an admin must remove
the overrides.

## Rollback

Remove the helper, polkit files and the net-menu page; `clear` (or deleting
the root alias, relay, SASL settings and files) returns to local root mail.
