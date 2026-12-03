# Bluetooth

Bluetooth is disabled by policy. `bluetooth.service` and `bluetooth.target` are masked. Their aliases under `/etc/systemd/system/` are symlinks to `/dev/null`. The `bluez` and `blueman` packages remain installed.

The net-menu Bluetooth action shows “Bluetooth is disabled by policy” and does not launch blueman-manager.

If local policy permits Bluetooth, an administrator can unmask and start it:

```sh
sudo systemctl unmask bluetooth.service bluetooth.target
sudo systemctl enable --now bluetooth.service
```

The net-menu action continues to show the policy notice. Use another authorized Bluetooth interface if needed.

The aliases are shipped by the AvalonOS RPM and may be restored on an RPM upgrade, remasking Bluetooth. An administrator must account for this and remove the aliases again if restored. A persistent policy change requires changing the package.
