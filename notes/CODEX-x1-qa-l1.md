# x1-qa-l1 notes

- Changed the six chrony/CIS manifest paths to the lowercase locations specified in the brief, preserving their modes and mtimes, and added the lowercase parent directory (0755, epoch 0).
- Added an offline comparison gate covering manifest-only and overlay-only paths and unsupported special files. The packer's comparison has no identified defect responsible for the reported mismatch, so it was not changed.
- Checked the entire local overlay against the original manifest in both directions, including entry types and duplicate paths: no other differences were found. Fixture checks confirmed that the new gate accepts a matching tree and rejects extra, missing, and special entries. Bash syntax and git diff whitespace checks passed.

## CERT self-check

The new shell gate quotes paths, uses a private temporary directory with cleanup, checks command failures, and treats comparison errors as failures. It takes no external data or secrets and writes no persistent output. It uses the existing project's shell and utility conventions.

## Gaps

This checkout is on a case-insensitive macOS filesystem. More significantly, `git ls-tree HEAD:overlay/usr/share` contains `AvalonOS` but no `avalonos`, and the tracked chrony and CIS files are under `overlay/usr/share/AvalonOS/`. Therefore the corrected manifest and the provided overlay tree do not match here; the full gate fails with exactly those seven lowercase paths versus the six uppercase paths. A case-sensitive checkout of this same Git tree would also need the overlay paths corrected upstream to match the brief. Renaming overlay directories is explicitly out of scope. The Fedora/GNU tarball build and reproducibility check could not be run successfully against this checkout; re-run them with the intended lowercase overlay tree on Fedora.
