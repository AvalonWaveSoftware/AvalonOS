# Staging the AvalonOS DNF repository

The production Pages site is hosted on the AvalonOS source repository itself,
at https://avalonwavesoftware.github.io/AvalonOS/. The installed DNF `.repo`
file uses this exact base URL:

```text
https://avalonwavesoftware.github.io/AvalonOS/repo/$releasever/$basearch/
```

The variables are expanded by DNF. For example, Fedora release 44 on x86_64
uses `repo/44/x86_64/` below the Pages root. That directory contains the RPMs
and `repodata/repomd.xml` plus its detached `repomd.xml.asc` signature. The
public key is copied into the Pages root using its input filename. `--pubkey`
must be an ASCII-armored public key matching the pinned fingerprint. Symlinks
and files containing private or secret material are rejected. TEST builds may
provide their own key fingerprint explicitly with `--fingerprint`.

QA can stage a production build locally on the build machine, using the key ID
QA provides for the existing AvalonOS RPM signing key:

```bash
scripts/publish-dnf-repo.sh --dry-run \
  --output /path/to/pages-root --rpms /path/to/rpms \
  --releasever 44 --basearch x86_64 \
  --key-id 'QA-provided-key-ID' --pubkey /path/to/RPM-GPG-KEY-avalonos
```

The destination for that release and architecture must not already exist.
The script requires `createrepo_c` and `gpg` to inspect the public key. For
signing, it also requires access to the
existing key through the caller's GPG environment and agent. A dry run without
`--key-id` stages unsigned metadata and reports that signing was skipped.
After reviewing the staged directory, QA publishes it to Pages using their
existing process outside this script. The script only writes local files; it
never enables Pages or pushes changes. TEST builds must not be published to the
production Pages URL.

The same signed AvalonOS repo publishes `avalonos-scap-l2` SCAP content.
New package versions are picked up by `sudo dnf upgrade --refresh` and the Software Center.
