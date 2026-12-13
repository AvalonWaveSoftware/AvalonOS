# Network

The waybar network icon opens the AvalonOS network menu. It covers
Wi-Fi and IPsec VPN connections. Bluetooth is disabled by policy; see [Bluetooth](Bluetooth.md) for details and
unmasking steps. **Email Alerts** in the same menu sets where alert
emails go; see [Email-Alerts](Email-Alerts.md).

## Wi-Fi

The menu lists nearby networks and can join, forget, or reconnect to
them through iwd (via NetworkManager's iwd backend). Networks whose
names begin with a dash (for example `-h`) are supported.

If iwd is stopped or masked, a connect or forget is refused and the
menu does not start iwd behind your back.

## IPsec (libreswan)

The menu can create and start IPsec connections through
NetworkManager-libreswan. Pre-shared key (PSK) and certificate
authentication are supported. `ipsec.service` is not enabled at boot;
NetworkManager-libreswan starts pluto when you connect. The libreswan
packages stay installed.

**EAP username and password are not supported.** Fedora's libreswan
implements EAP-TLS only, not EAP-MSCHAPv2. The username/password
option is shown in the menu, labeled "EAP username/password
(unsupported)", and is refused. Certificate authentication (the
EAP-TLS path) is unchanged.

Third-party libreswan profiles that look like EAP (for example
`leftxauthuser`, `xauth*`, or `*username` keys) are also refused, so
the menu will not start those tunnels.
