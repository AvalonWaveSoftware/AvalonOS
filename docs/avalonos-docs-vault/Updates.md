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
New package versions are picked up by `sudo dnf upgrade --refresh` and the Software Center.

## Installing updates

After the one first-boot upgrade, automatic background updates are **off by
default**. Open the Software Center from the launcher (its entry is still named
"Update Center") for RPM and Flatpak software — the terminal UI has Browse,
Search, Installed, Categories, Updates, and Sources tabs, requires an
administrator polkit check for privileged operations, shows a banner when a
restart is needed, and keeps an action history — or run
`sudo dnf upgrade --refresh` for system packages so DNF refreshes repository
metadata before upgrading. The 0.4.0 Software Center 'Update all' issue was
fixed in 0.4.5.

AvalonOS provides an optional, user opt-in automatic update setting (introduced
in 0.4.5) — **Off** by default on fresh installs and upgrades — in
**Software Center > More > Settings** (**Off**, **Security updates only**, or
**All updates**; press `a` to apply, which requires administrator approval
through polkit). The old automatic security-patching service was removed in
0.3.2. AvalonOS never restarts by itself after manual or automatic updates — a
notice appears when a restart is needed. See
[Automatic-Updates](Automatic-Updates.md) for details and how to undo an
automatic update.

## Upgrading from 0.4.5 to 0.4.6

The current tested upgrade path is 0.4.5 to 0.4.6, verified in UEFI and BIOS virtual machines using a local copy of the signed 0.4.6 repository with `gpgcheck=1` and `repo_gpgcheck=1` (`dnf5 upgrade -y`, then reboot). For manual command-line upgrades from the published repository, run `sudo dnf upgrade --refresh`, then reboot (carried over from 0.4.5 so DNF refreshes repository metadata). Upgrading from the published GitHub release repository, upgrading through the Software Center, and `sudo dnf upgrade --refresh` were not separately tested for 0.4.6. Automatic updates remain **Off** by default on upgrade. Direct upgrades from versions other than 0.4.5 directly to 0.4.6 were not tested. A repair path for a machine already locked out on 0.4.5 was not tested. Confirmation on physical NVIDIA hardware is pending a user install. The greeter appears after `hardening-verify` and `boot-baseline verify` succeed. See [Boot-integrity-recovery](Boot-integrity-recovery.md) and the [v0.4.6 release notes](https://github.com/AvalonWaveSoftware/AvalonOS/releases/tag/v0.4.6).

## Earlier upgrades: 0.4.0 to 0.4.5 and 0.3.2 to 0.4.0

For historical reference, earlier tested upgrade paths were 0.4.0 to 0.4.5 (tested on UEFI and BIOS) and 0.3.2 to 0.4.0. Direct upgrades from versions other than 0.4.5 (such as 0.4.0 or 0.3.2) directly to 0.4.6 were not tested. Before upgrading from 0.3.2 to 0.4.0, if root has put `/var/lib/avalonos/hardening.ok` in a mode other than `0600`, remove it or change its mode to `0600`. A wrong-mode marker can lock you out after upgrading, and online `hardening-recovery` does not repair it on that path. Stock 0.3.2 does not write that file. ISO rescue is another workaround, but the pre-user-account / ISO-rescue recovery route was not directly demonstrated and remains untested.

Run `sudo dnf upgrade --refresh` from the signed AvalonOS repository, then reboot. On a normal 0.3.2 system, the first boot into 0.4.0 sets a root-owned `/var/lib/avalonos` to mode `0700`, writes a non-empty root-owned mode `0600` marker beginning `avalonos-hardening v1`, and accepts a repository-policy warning (scanner exit 1). The greeter appears after `hardening-verify` and `boot-baseline verify` succeed.

`avalonos-update-center` is replaced by `avalonos-software-center`. Later updates come from the Software Center or `sudo dnf upgrade --refresh`.
