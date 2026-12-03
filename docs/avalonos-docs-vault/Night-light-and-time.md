# Night light and time

## Night light

Click the moon button in Waybar to turn the night light on or off. It is off on a new install. Once you turn it on, it stays on at every login until you turn it off. It uses `wlsunset`: the screen turns warmer (4000 K) after sunset and goes back to normal (6500 K) after sunrise.

Sunrise and sunset come from your time zone's location in the Fedora time zone database, so no network is needed. If the zone is UTC or unknown, it uses 06:30 and 19:30. To change this, create `~/.config/avalonos/nightlight.conf` with any of these lines:

```
TEMP_LOW=3500
TEMP_HIGH=6500
LATITUDE=41.85
LONGITUDE=-87.65
SUNRISE=06:30
SUNSET=19:30
```

Lines that are not valid are ignored. Turn the night light off and on again to apply changes.

## Time zone

First boot asks for your time zone before it creates your user. It suggests a zone detected from your public IP address through `https://ipinfo.io`. That is one request, with no account or token. If you are offline, or detection takes longer than about 4 seconds, it suggests America/Chicago. Press Enter to accept, or `c` to choose another zone. To change the zone later: `sudo timedatectl set-timezone Area/City`.

## Time servers

chrony keeps Fedora's pool and also uses `time.nist.gov`. NIST asks clients not to poll faster than every 4 seconds, so AvalonOS does not use `iburst` for it. The source is in `/etc/chrony.d/avalonos-nist.conf`. Check sources with `chronyc sources`.
