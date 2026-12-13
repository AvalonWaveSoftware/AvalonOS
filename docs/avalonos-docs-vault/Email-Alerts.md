# Email Alerts

AvalonOS sends its alerts (audit log space warnings and other mail for
`root`) through postfix on the machine. By default they stay in root's
local mailbox. **Email Alerts** sends them to one email address you
choose instead.

## Open it

Click the network icon in the top bar, then **Email Alerts**. Only an
administrator (a member of `wheel`) can save, test or clear the
settings. Each of those asks for your password every time. Other users
are refused.

## Fields

- **Alert address**: the one address that gets the alerts, in the form
  `alerts@example.test`.
- **Relay host** and **Port**: A relay is required unless the address is on
  this machine: its domain must be one of Postfix `mydestination` (for
  example, an address at this machine's full hostname). Saving a non-local
  address without a relay returns `invalid: relay`. Port 587 and 25 use
  STARTTLS; port 465 uses TLS from the first byte. Relays without TLS are not supported.
- **Certificate check** (shown when a relay is set): choose **Public CA
  (default)**, **Pin fingerprint (self-signed relay)**, or **Custom CA file
  (private CA)**. Pin shows a fingerprint field. Custom CA shows a file path
  and chooser. The page validates the fingerprint or CA file before calling
  the helper.
- **Username** and **Password** (optional): the relay login. Leave the
  password empty to keep the saved one (same relay, port and username).

**Save** applies the settings. **Send test email** sends one message to
the alert address and tells you whether it was delivered. If the relay has
no TLS it says so ("Relays without TLS are not supported"); a refused login
and a timeout are reported too (a timeout is shown as "unknown", never as
sent). **Clear**
removes the address, relay and login; alerts go back to root's local
mailbox. Clear leaves the public-CA verified TLS settings in place.
The password entry is emptied after Test or Clear and when leaving the page.
Save does not automatically run a test; each helper call asks for the admin
password. A TLS override can cause Test to say "Test not run: this machine
has a Postfix TLS override ..." and Save to say "Not saved: ...".

## Security notes

- The password is stored only in `/etc/postfix/sasl_passwd` (and its
  lookup map), owned by root with mode `0600`. It is never written to a
  log, the journal, a command line or the settings file.
- TLS and certificate verification are required, with no fallback or setting
  to turn verification off. A relay without TLS or a failed handshake fails;
  untrusted issuers, wrong names and pin mismatches fail verification. Mail
  waits in the queue. Port 465 uses `smtp_tls_wrappermode = yes`; ports 587
  and 25 use STARTTLS. The login is offered only over TLS
  (`smtp_sasl_security_options` and `smtp_sasl_tls_security_options` are
  `noanonymous`).
- Public CA uses `smtp_tls_security_level = verify`,
  `smtp_tls_CAfile = /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem` and
  `smtp_tls_verify_cert_match = hostname`. The certificate must chain to a
  public CA and match the relay name. With no relay or after Clear these
  public-CA settings remain in place.
- For a self-signed relay, choose Pin fingerprint. Obtain its SHA-256
  fingerprint from the relay administrator, not over the same network path.
  On the relay host, the relay administrator can run
  `openssl x509 -noout -fingerprint -sha256 -in cert.pem`. Enter 64 hex
  characters or 32 hex pairs separated by single colons; the helper stores
  uppercase pairs with colons. The helper sets
  `smtp_tls_security_level = fingerprint`, `smtp_tls_fingerprint_digest = sha256`
  and `smtp_tls_fingerprint_cert_match = <fingerprint>`.
- For a private CA, choose Custom CA file. The page reads the PEM file as
  the signed-in user and sends it to the helper. The helper accepts at most
  6000 bytes containing exactly one certificate that `openssl x509` parses
  and that has not expired. It installs the public certificate as
  `/etc/postfix/avalonos-relay-ca.pem` (root, mode `0644`) and sets
  `smtp_tls_security_level = verify`, `smtp_tls_CAfile` to that path and
  `smtp_tls_verify_cert_match = hostname`.
- CIS apply re-applies the managed mode every run, or the public-CA settings
  without a relay, repairing hand-edited `may`, `none`, or `encrypt` levels.
- The helper refuses Save and Test with `failed: policy` if
  `smtp_tls_policy_maps` or `smtp_tls_per_site` is set, or master.cf has
  `-o smtp_tls_security_level=` other than `verify`, `secure`, `fingerprint`
  or `dane-only`, or a `-o smtp_tls_policy_maps=` or
  `-o smtp_tls_per_site=` override. Any user can run
  `email-alerts-helper check-policy`: it prints `ok` or
  `override: <setting names>` (exit 1 for overrides). CIS warns in
  `/var/log/avalonos-cis.log` and the journal (tag `avalonos-cis`) but never
  deletes overrides; an administrator must remove them.
- Postfix still listens only on the machine itself
  (`inet_interfaces = loopback-only`), and auditd still mails `root`
  (`action_mail_acct = root`); only the forwarding address changes.
- Every mail for `root` (not just audit alerts) goes to the address.
- The CIS apply step keeps the relay you set here (and re-applies the
  managed TLS settings); any other relay is removed along with
  `smtp_sasl_auth_enable`, `smtp_sasl_password_maps`,
  `smtp_sasl_security_options`, `smtp_sasl_tls_security_options`,
  `smtp_tls_wrappermode`, `smtp_tls_fingerprint_digest`,
  `smtp_tls_fingerprint_cert_match`, `smtp_tls_verify_cert_match`, the custom
  CA file, and the `sasl_passwd` file and map; public-CA settings are set.
- Clear removes the `root:` alias lines it finds, including one that
  existed before Email Alerts was first used; it does not restore an
  earlier alias. The test email goes to root, so it follows the saved
  address.

## What it changes

| File | Setting |
| --- | --- |
| `/etc/aliases` | `root: <address>` (then `newaliases`) |
| `/etc/postfix/main.cf` | Public CA settings without a relay or after Clear; refuses Save and Test if `smtp_tls_policy_maps` or `smtp_tls_per_site` is set |
| `/etc/postfix/master.cf` | Refuses Save and Test for the TLS overrides described above |
| `/etc/postfix/main.cf` | `relayhost = [host]:port`, the selected certificate-check settings (and `smtp_tls_wrappermode = yes` on port 465); with a login also `smtp_sasl_auth_enable = yes`, `smtp_sasl_password_maps`, `smtp_sasl_security_options = noanonymous`, `smtp_sasl_tls_security_options = noanonymous` |
| `/etc/postfix/avalonos-relay-ca.pem` | Custom CA certificate, root, mode `0644` |
| `/etc/postfix/sasl_passwd` | `[host]:port user:password`, mode `0600` |
| `/etc/avalonos/email-alerts.conf` | address, relay, port and username (no password) |

The changes are made by `/usr/libexec/avalonos/email-alerts-helper`,
run as root through `pkexec`. See also [Hardening](Hardening.md) and [Network](Network.md).

## Troubleshooting

- **Test failed: certificate**: the relay's certificate could not be verified.
  Check the issuer, relay name, or fingerprint with the relay administrator.
- A test reports sent, `failed: tls` for a relay without TLS or a failed
  handshake, `failed: cert` for a verification failure, `failed: auth` for
  a login failure, or unknown on timeout. The certificate message begins
  “Test failed: the relay's certificate could not be verified ...”.
