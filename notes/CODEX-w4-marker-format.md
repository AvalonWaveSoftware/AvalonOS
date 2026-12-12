# Marker format

The installer now invokes hardening-verify to write a versioned, timestamped marker. The shared marker module renders and validates the bounded format and uses the existing atomic writer. Verification checks the opened file's type, owner and permissions before reading at most 257 bytes and validating its contents. Invalid command-line arguments fail.

CERT self-check: FIO21-C, FIO45-C and FIO01-C use the existing exclusive same-directory temporary file, creation mode, file sync, rename and directory sync; POS35-C uses no-follow opens and descriptor metadata for the marker; ERR33-C propagates write and time errors and rejects read errors; STR02-C checks the complete marker syntax; INT30-C bounds marker reads and validation. Tests cover format rejection, installer wiring, marker creation and verification, mode and symlink rejection.

Gaps: Cargo is not available on this machine, so Rust tests could not be executed. The existing atomic writer assumes its parent directory and ancestors are trusted and private; the installer creates /var/lib/avalonos with mode 0700 before writing. Its path-based temporary creation and rename rely on that assumption.
