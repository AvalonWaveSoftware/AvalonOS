Prebuilt AvalonOS-SCAP-content artifacts used to build `avalonos-scap-l2`
into the ISO local repo (`scripts/build-rpms.sh`).

Checksums are pinned in `packaging/rpm/scap-l2.sha256`. Refresh these
files from AvalonOS-SCAP-content (`out/` after a datastream rebuild)
when that content changes, then update the pin file.
