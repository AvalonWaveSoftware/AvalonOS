# w9 Sources work

Added source-change review screens, protected-source typed confirmation, edit form navigation, real source identities in reviews, helper call attempts, bounded HTTPS preview fetching, and rendering/key tests. Existing list, details, validation and warning behavior was retained.

## Gaps

This task is not complete. The permitted files cannot repair the existing integration: `helper_client.rs` accepts `core-source-enable`/`core-source-disable`, whereas `sc-core-source` implements `core-on`/`core-off`; therefore the typed confirmation cannot invoke the core operation through that client. `sc-helper/src/lib.rs` rejects source mutation request schemas and returns `not-implemented`, so source mutation calls cannot succeed; their schemas must be defined and wired up with the corresponding helper implementation. The shell has no SourcesView construction or source inventory connection, and the Backend trait has no source or affected-app inventory. The real-name warnings are available within SourcesView but cannot be made persistent on other tabs within the allowed files. Flatpak on/off and edit lack helper verbs. The preview only checks that an HTTPS resource can be fetched; it does not calculate a fingerprint or SHA-256, parse a flatpakrepo key, or guarantee that the helper uses the same key. Removal cannot enumerate affected apps. The added request field names are provisional pending the helper contract. These issues need coordinated work outside the brief's permitted files.

## CERT self-check and verification

The preview uses an absolute curl path, a cleared environment, HTTPS-only protocol, a timeout and a bounded response; external displayed strings are escaped. Mutations use the existing helper client and check both its result and success flag. No shell, secrets, unsafe code, or filesystem writes were added in runtime paths. The helper client rejects core operations before launch. No Rust toolchain is installed here, so compilation and tests could not be run; the new UI tests require execution in a Rust-enabled environment. No privileged or network operations were run.
