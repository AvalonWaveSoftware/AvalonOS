# Updates

AvalonOS ships an enabled DNF repository file at
`/etc/yum.repos.d/avalonos.repo`. Package updates do not overwrite local
edits to that file. It points at
GitHub Pages on the AvalonOS repository itself:

```
https://avalonwavesoftware.github.io/AvalonOS/repo/$releasever/$basearch/
```

`$releasever` and `$basearch` are DNF variables. On AvalonOS,
`$releasever` is the Fedora release (for example 44) and `$basearch`
is the architecture (for example `x86_64`).

The repo is enabled and uses:

- `gpgcheck=1`
- `repo_gpgcheck=1`
- `sslverify=1`

The exact `gpgkey=` line is in `/etc/yum.repos.d/avalonos.repo`. The
AvalonOS signing key is installed under `/etc/pki/rpm-gpg/` by the
`avalonos` package.

The baseurl prefix is a single value in the `avalonos` RPM spec
(`avalonos_repo_baseurl`) and is substituted when the package is
built. Fedora and RPM Fusion repositories stay as they were; this
file only adds AvalonOS's own packages.

The same signed AvalonOS repo publishes `avalonos-scap-l2` SCAP content.
New package versions are picked up by `sudo dnf upgrade` and the Software Center.

## Installing updates

AvalonOS does not install updates in the background. Open the Software Center from the launcher; its entry is still named "Update Center". The terminal UI has Browse, Search, Installed, Categories, Updates, and Sources tabs for RPM and Flatpak software. Five privileged helpers each require an administrator polkit check. The center shows a banner when a restart is needed and keeps an action history. You can also run `sudo dnf upgrade` for system packages. AvalonOS does not restart by itself after updates.

## Known issue

Software Center 'Update all' refuses on stock installs (scanner warning treated as an error). Update with `sudo dnf upgrade --refresh` until the fix ships.

## Upgrading from 0.3.2

The tested path is 0.3.2 to 0.4.0. Before upgrading, if root has put `/var/lib/avalonos/hardening.ok` in a mode other than `0600`, remove it or change its mode to `0600`. A wrong-mode marker can lock you out after upgrading, and online `hardening-recovery` does not repair it. Stock 0.3.2 does not write that file. ISO rescue is another workaround, but the ISO-rescue recovery route is untested.

Run `sudo dnf upgrade --refresh` from the signed AvalonOS repository, then reboot. On a normal 0.3.2 system, the first boot into 0.4.0 sets a root-owned `/var/lib/avalonos` to mode `0700`, writes a non-empty root-owned mode `0600` marker beginning `avalonos-hardening v1`, and accepts a repository-policy warning (scanner exit 1). The greeter appears after `hardening-verify` and `boot-baseline verify` succeed.

`avalonos-update-center` is replaced by `avalonos-software-center`. Later updates come from the Software Center or `sudo dnf upgrade`.

