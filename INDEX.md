# AvalonOS documentation

Current description of the Fedora 44 AvalonOS desktop. Copied from the
AvalonOS source repository for the daily user.

| Path | What |
|---|---|
| `How-to-Install.md` | USB (BIOS + UEFI), first login, troubleshooting; **You need an internet connection to install AvalonOS** (net install) |
| `README.md` | stack, keybinds, overlay, ISO |
| `docs/decisions/` | ADRs (0020: repo rebuilt from the ISO; 0021: first-boot Flathub/Obsidian exception to 0009, extended to Zen by 0022) |
| `docs/packages/` | dnf logs on the reference box |
| `docs/hardware.md` | this laptop |
| `docs/configs.md` | overlay file map |
| `docs/iso.md` | netinst remaster, install-time signature checks, kickstart, QA test builds |
| `docs/dnf-repo.md` | GitHub Pages DNF repo layout, baseurl, signing (no publish) |
| `docs/avalonos-docs-vault/` | Admin Reference Manual (Obsidian vault) packaged at `/usr/share/avalonos/docs` |
| `docs/RELEASE-NOTES.md` | source notes for v0.2.0 (do not use to edit published v0.1.1, v0.1.0-7 or v0.1.0-8 notes; 0.1.1 and 0.1.0-9 are kept as history) |
| `kickstart/AvalonOS.ks` | kickstart **template** (placeholders, no credentials) |
| `kickstart/packages.inc` | ISO package list |
| `packaging/README.md` | golden tarball |

Install ISO from GitHub Releases of the AvalonOS repository
(`AvalonOS-netinst-x86_64.iso` + `.sha256`). The current release is
[v0.4.0](https://github.com/AvalonWaveSoftware/AvalonOS/releases/tag/v0.4.0).
Installed systems update from the signed DNF repository at
https://avalonwavesoftware.github.io/AvalonOS/ (see `docs/dnf-repo.md`).

Rebuild from the git tree: `scripts/build-iso.sh` (see README, ISO).

Not in this tree: no credentials or password hashes (the user is created at
first boot). `overlay/` (including vendored nvim plugins) is tracked. RPM
signing private key: build machine only (public key in `keys/`).
