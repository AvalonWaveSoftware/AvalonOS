# Night light and time

## Night light

Click the moon button in Waybar to turn the night light on or off. It uses `wlsunset` at a fixed warm temperature of 4000 K by default. It does not use sunset, sunrise, location or time-zone lookups. The button enables or disables a systemd user unit, so the setting stays on or off across logout and reboot.

To change the warm temperature, create `~/.config/avalonos/nightlight.conf` with one line, replacing the value with a temperature from 1000 to 25000 K:

```
TEMP_LOW=3500
```

Turn the night light off and on again to apply the change. Legacy `SUNRISE`, `SUNSET`, `LATITUDE`, `LONGITUDE` and `TEMP_HIGH` lines from 0.3.0 are ignored and may be deleted.

## Time zone

On first boot, the time zone prompt waits until hardening verification passes (and cannot interrupt hardening recovery), and then asks for your time zone before user creation (see [First-boot](First-boot.md) and [Boot-integrity-recovery](Boot-integrity-recovery.md)). It suggests a zone detected from your public IP address through `https://ipinfo.io`. That is one request, with no account or token. If you are offline, or detection takes longer than about 4 seconds, it suggests America/Chicago. Press Enter to accept, or `c` to choose another zone. To change the zone later: `sudo timedatectl set-timezone Area/City`.

## Time servers

chrony keeps Fedora's pool and also uses `time.nist.gov`. NIST asks clients not to poll faster than every 4 seconds, so AvalonOS does not use `iburst` for it. The source is in `/etc/chrony.d/avalonos-nist.conf`. Check sources with `chronyc sources`.
