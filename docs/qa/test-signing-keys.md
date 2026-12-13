# QA: TEST signing keys (not packaged)

This note is for QA and release engineering only. It is not part of
the Admin Reference Manual (the AvalonOS-Docs Obsidian vault) and must not be installed into any RPM.

QA test images use a separate TEST signing key, installed in the same
`/etc/pki/rpm-gpg/` directory as the production key on release images.
The exact `gpgkey=` line for a given image is always in that image's
`/etc/yum.repos.d/avalonos.repo`. TEST builds are not published to the
production Pages URL.

Do not name the key files, fingerprints, or key IDs in any document
that is packaged into an RPM (the Admin Reference Manual lives at
`docs/avalonos-docs-vault/` and is installed by avalonos-docs). The
ISO key-isolation check rejects the other build kind's key file name
in shipped payload text.
