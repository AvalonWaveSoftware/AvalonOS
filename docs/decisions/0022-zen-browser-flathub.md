# ADR 0022: Zen Browser from Flathub

- Status: accepted
- Date: 2026-12-06
- Fedora: 44

## Decision

Replace Firefox as the default browser with Zen Browser, Flatpak
`app.zen_browser.zen`, installed from Flathub on first boot when a
network route is up. This extends the first-boot Flathub exception in
ADR 0021 to Zen.

Master Chief, Dec 5 7:27 PM CT: "Replace Firefox with Zen, installed from Flathub at first boot".

Master Chief, Dec 6 12:50 PM CT: "No fallback browser, links wait for Zen"; "No browser keybind"; "Use Zen's own defaults and theme"; "Retire our Firefox package but leave the user's Firefox installed"; "Yes, ship Flathub's Zen even though it's labeled beta"; "Keep the first-boot upgrade".

## Alternatives

- Keep the Firefox RPM as the default: rejected by order.
- Preinstall Zen in the ISO: rejected, as in ADR 0021, because that
  would put unsigned Flathub content on the image.
- Provide a fallback browser: rejected by order.

## Consequences

`avalonos-flathub-zen.service` runs `/usr/libexec/avalonos/flathub-zen`
with its own stamp, `/var/lib/avalonos/zen-flatpak.done`. It retries every
120 seconds and does not block login. Offline, there is no browser until
the network is up and installation succeeds; links wait for Zen. There is
no browser keybind. AvalonOS drops its Firefox policies; Zen uses its own
defaults and theme. The meta-package obsoletes `avalonos-firefox`, while
an installed user Firefox remains installed.

Zen's Flatpak has access only to Downloads in the home filesystem. QA must
check whether the document portal permits opening other local files. The
Flathub release carries a "b" beta label, approved by Master Chief.

## Rollback

Reverse the default-browser association and package decisions, remove the
Zen first-boot unit and script, and reconsider the Flathub exception for
Zen. Preserve user-installed browsers and data.
