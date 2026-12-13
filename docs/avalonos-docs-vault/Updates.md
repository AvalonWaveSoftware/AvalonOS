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
New package versions are picked up by `sudo dnf upgrade --refresh` and the Update Center.

## Installing updates

After the one first-boot upgrade, automatic background updates are **off by
default**. Open the Update Center (Software Center) from the launcher for
system and Flatpak updates, or run `sudo dnf upgrade --refresh` for system
packages so DNF refreshes repository metadata before upgrading.

AvalonOS 0.4.5 adds an optional, user opt-in automatic update setting in
**Software Center > More > Settings** (**Off**, **Security updates only**, or
**All updates**); this restores an automatic patching option only when you
explicitly enable it (the old automatic security-patching service was removed
in 0.3.2). AvalonOS never restarts by itself after manual or automatic updates
— you will be told when a restart is needed. See [[Automatic-Updates]] for
details and how to undo an automatic update.
