#!/usr/bin/env python3
"""Authenticate release assets and safely verify reproducible builds."""
from __future__ import annotations

import argparse
import hashlib
import hmac
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile

AV_PROD_PIN = "F0AA82E5FEB779364658A18D96508B1357FDAB48"
DEFAULT_MAX_MANIFEST_BYTES = 1048576
DEFAULT_MAX_UPSTREAM_ENV_BYTES = 16384
ALLOWED_UPSTREAM_KEYS = frozenset({
    "FEDORA_RELEASE", "UPSTREAM_ISO", "UPSTREAM_SIZE", "UPSTREAM_SHA256", "UPSTREAM_CHECKSUM",
    "UPSTREAM_URLS", "FEDORA_KEY_FPR", "VOLUME_ID", "OUTPUT_ISO",
})
SHELL_METACHARACTERS = frozenset("$`;|&<>()\\")
DEFAULT_MAX_TAR_MEMBERS = 1000
DEFAULT_MAX_TAR_BYTES = 1073741824
TAG_RE = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?", re.ASCII)
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*", re.ASCII)
LINE_RE = re.compile(r"([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._+-]*)", re.ASCII)


class VerificationError(Exception):
    pass


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise VerificationError(message)


def require(condition, message):
    if not condition:
        raise VerificationError(message)


def stat_identity(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def tag(value):
    require(len(value) <= 32 and ".." not in value and TAG_RE.fullmatch(value) is not None,
            f"invalid release tag: {ascii(value)}")
    return value


def safe_name(value):
    require(NAME_RE.fullmatch(value) is not None and ".." not in value,
            f"invalid asset name: {ascii(value)}")
    return value


def open_regular_readonly(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        require(stat.S_ISREG(os.fstat(fd).st_mode), f"not a regular file: {ascii(path)}")
        return fd
    except BaseException:
        os.close(fd)
        raise


def bounded_read(path, limit):
    require(limit > 0, "size limit must be positive")
    with os.fdopen(open_regular_readonly(path), "rb") as source:
        data = source.read(limit + 1)
    require(len(data) <= limit, f"file exceeds size limit: {ascii(path)}")
    return data


def verify_signature(data_path, sig, key, fingerprint, data_fd: int | None = None):
    require(re.fullmatch(r"[0-9A-Fa-f]{40}", fingerprint) is not None,
            "fingerprint must be 40 hexadecimal characters")
    require(sig and key, "signature or verification key is missing")
    key_data = bounded_read(key, DEFAULT_MAX_MANIFEST_BYTES)
    sig_data = bounded_read(sig, DEFAULT_MAX_MANIFEST_BYTES)
    require(key_data and sig_data, "signature or verification key is empty")
    header = b"-----BEGIN PGP SIGNATURE-----"
    footer = b"-----END PGP SIGNATURE-----"
    if b"-----BEGIN PGP " in sig_data or b"-----END PGP " in sig_data:
        require(sig_data.isascii(), "armored signature must contain only ASCII bytes")
        require(sig_data.count(b"-----BEGIN PGP ") == 1 and sig_data.count(b"-----END PGP ") == 1
                and sig_data.count(header) == 1 and sig_data.count(footer) == 1,
                "armored signature must contain exactly one PGP SIGNATURE armor block")
        before, remainder = sig_data.split(header)
        require(footer in remainder, "malformed armored signature block")
        _, after = remainder.split(footer)
        require(not before.strip(b"\r\n \t"), "unexpected data before armored signature")
        require(not after.strip(b"\r\n \t"), "trailing unsigned data after armored signature")
    with tempfile.TemporaryDirectory() as tmp:
        os.chmod(tmp, 0o700)
        keyring = os.path.join(tmp, "keyring.gpg")
        signature = os.path.join(tmp, "signature")
        env = {"PATH": os.environ.get("PATH", ""), "GNUPGHOME": tmp}
        with open(keyring, "xb") as output:
            if b"-----BEGIN PGP " in key_data:
                try:
                    result = subprocess.run(["gpg", "--batch", "--homedir", tmp, "--dearmor"],
                                            input=key_data, stdout=output, stderr=subprocess.PIPE,
                                            env=env, check=False, timeout=60)
                except subprocess.TimeoutExpired as exc:
                    raise VerificationError("gpg key import timed out") from exc
                require(result.returncode == 0, "failed to import verification key")
            else:
                output.write(key_data)
        with open(signature, "xb") as output:
            output.write(sig_data)
        verify_path = os.path.abspath(data_path)
        pass_fds = ()
        if data_fd is not None and os.path.exists(f"/proc/self/fd/{data_fd}"):
            os.lseek(data_fd, 0, os.SEEK_SET)
            verify_path = f"/proc/self/fd/{data_fd}"
            pass_fds = (data_fd,)
        try:
            result = subprocess.run(["gpgv", "--homedir", tmp, "--status-fd", "1", "--keyring", keyring,
                                     "--weak-digest", "SHA1", "--weak-digest", "RIPEMD160",
                                     "--weak-digest", "MD5", "--", os.path.abspath(signature),
                                     verify_path], stdin=subprocess.DEVNULL, pass_fds=pass_fds,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
                                    check=False, timeout=60)
        except subprocess.TimeoutExpired as exc:
            raise VerificationError("gpgv signature verification timed out") from exc
        statuses = result.stdout.decode("utf-8", "replace").split("\n")
        rejected = {"BADSIG", "ERRSIG", "EXPSIG", "EXPKEYSIG", "REVKEYSIG", "NO_PUBKEY",
                    "KEYEXPIRED", "SIGEXPIRED", "KEYREVOKED", "NODATA", "BADARMOR"}
        validsig_count = 0
        goodsig_count = 0
        for raw_line in statuses:
            line = raw_line.rstrip("\r")
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "[GNUPG:]":
                if parts[1] == "ERRSIG" and len(parts) > 4:
                    require(parts[4] in {"8", "9", "10"}, "weak or unsupported signature hash algorithm")
                require(parts[1] not in rejected, f"signature rejected: {ascii(parts[1])}")
                if parts[1] == "GOODSIG":
                    goodsig_count += 1
                if parts[1] == "VALIDSIG":
                    validsig_count += 1
                    require(len(parts) > 11, "incomplete VALIDSIG status")
                    require(parts[9] in {"8", "9", "10"}, "weak or unsupported signature hash algorithm")
                    require(parts[10] == "00", "unsupported signature class; text-mode signatures are rejected")
                    require(hmac.compare_digest(parts[11].upper(), fingerprint.upper()),
                            "signature primary fingerprint failed")
        require(result.returncode == 0 and validsig_count == 1 and goodsig_count == 1,
                "signature verification requires exactly one valid signature and one good signature")


def manifest(args, limit=DEFAULT_MAX_MANIFEST_BYTES):
    require(args.sig, "release has no signed SHA256SUMS.asc")
    try:
        st = os.lstat(args.sig)
    except FileNotFoundError as exc:
        raise VerificationError("release has no signed SHA256SUMS.asc") from exc
    require(not stat.S_ISLNK(st.st_mode), "signature file must not be a symlink")
    require(stat.S_ISREG(st.st_mode) and st.st_size > 0, "release has no signed SHA256SUMS.asc")
    data = bounded_read(args.manifest, limit)
    require(data, "manifest is empty")
    with tempfile.TemporaryDirectory() as tmp:
        snapshot = os.path.join(tmp, "SHA256SUMS")
        with open(snapshot, "wb") as output:
            output.write(data)
        verify_signature(snapshot, args.sig, args.key, args.fingerprint)
    text = data.decode("utf-8")
    lines = text.split("\n")
    if lines[-1] == "":
        lines.pop()
    require(lines and all(lines), "manifest contains an empty line")
    entries = {}
    for line in lines:
        match = LINE_RE.fullmatch(line)
        require(match is not None, f"invalid manifest line: {ascii(line)}")
        digest, name = match.groups()
        safe_name(name)
        require(name not in entries, f"duplicate manifest entry: {ascii(name)}")
        entries[name] = digest
    return entries


def digest_stream(source):
    result = hashlib.sha256()
    for block in iter(lambda: source.read(1024 * 1024), b""):
        result.update(block)
    return result.hexdigest()


def digest(path):
    with os.fdopen(open_regular_readonly(path), "rb") as source:
        return digest_stream(source)


def extract(args):
    dest = os.path.normpath(args.dest)
    require(dest not in ("", ".", "/") and
            not any(ord(c) < 32 or ord(c) == 127 for c in args.dest),
            "invalid destination")
    entries = manifest(args)
    name = safe_name(args.asset_name)
    require(name in entries, f"asset missing from signed manifest: {ascii(name)}")
    require(args.max_members > 0 and args.max_bytes > 0, "archive limits must be positive")
    require(not os.path.lexists(dest), f"destination already exists: {ascii(args.dest)}")
    created = False
    try:
        with os.fdopen(open_regular_readonly(args.tarball), "rb") as tf:
            hasher = hashlib.sha256()
            for block in iter(lambda: tf.read(1024 * 1024), b""):
                hasher.update(block)
            actual = hasher.hexdigest()
            require(hmac.compare_digest(actual, entries[name]),
                    f"tarball digest mismatch: expected {entries[name]}, actual {actual}")
            tf.seek(0)
            with tarfile.open(fileobj=tf, mode="r:") as archive:
                members = []
                seen = set()
                total = 0
                for member in archive:
                    require(len(members) < args.max_members, "too many archive members")
                    path = member.name
                    require(path and not path.startswith("/") and "\\" not in path
                            and not re.match(r"^[A-Za-z]:", path)
                            and not any(ord(c) < 32 or ord(c) == 127 for c in path)
                            and ".." not in path.split("/"), f"unsafe archive path: {ascii(path)}")
                    normalized = os.path.normpath(path)
                    require(normalized not in seen and (normalized != "." or member.isdir()),
                            f"duplicate or empty archive path: {ascii(path)}")
                    seen.add(normalized)
                    require(not member.issparse(), f"sparse archive member rejected: {ascii(path)}")
                    require(member.type in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE),
                            f"unsupported archive member: {ascii(path)}")
                    require(member.size >= 0 and not member.mode & 0o7000, f"unsafe archive metadata: {ascii(path)}")
                    if member.isfile():
                        total += member.size
                        require(total <= args.max_bytes, "archive exceeds size limit")
                    members.append((member, normalized))
                os.mkdir(dest, 0o700)
                created = True
                written = 0
                for member, path in members:
                    target = os.path.join(dest, path)
                    if member.isdir():
                        os.makedirs(target, mode=0o700, exist_ok=True)
                    else:
                        os.makedirs(os.path.dirname(target), mode=0o700, exist_ok=True)
                        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
                        with os.fdopen(fd, "wb") as output, archive.extractfile(member) as source:
                            count = 0
                            while True:
                                block = source.read(min(1024 * 1024, member.size - count + 1))
                                if not block:
                                    break
                                count += len(block)
                                written += len(block)
                                require(count <= member.size and written <= args.max_bytes,
                                        "archive file exceeds declared size")
                                output.write(block)
                            require(count == member.size, "archive file is truncated")
                root = os.path.abspath(dest)
                direct = os.path.join(root, "repodata", "repomd.xml")
                nested = os.path.join(root, "repo", "repodata", "repomd.xml")
                require(not (os.path.exists(direct) and os.path.exists(nested)),
                        "ambiguous repository layout: both flat and repo/ layouts present")
                if os.path.isfile(direct):
                    result = root
                elif os.listdir(root) == ["repo"] and os.path.isfile(nested):
                    result = os.path.join(root, "repo")
                else:
                    raise VerificationError("archive has invalid repository layout")
        print(result)
    except BaseException:
        if created:
            shutil.rmtree(dest)
        raise


def checksum_file(path, name):
    data = bounded_read(path, DEFAULT_MAX_MANIFEST_BYTES).decode("utf-8")
    match = re.fullmatch(r"([0-9a-fA-F]{64})  ([A-Za-z0-9][A-Za-z0-9._+-]*)\n?", data, re.ASCII)
    require(match is not None and match.group(2) == name, f"invalid checksum file: {ascii(path)}")
    return match.group(1).lower()


def parity(args):
    entries = manifest(args)
    name = safe_name(args.iso_name)
    require(name in entries, f"ISO missing from signed manifest: {ascii(name)}")
    with os.fdopen(open_regular_readonly(args.published_iso), "rb") as published:
        with os.fdopen(open_regular_readonly(args.rebuilt_iso), "rb") as rebuilt:
            st_pub = os.fstat(published.fileno())
            st_reb = os.fstat(rebuilt.fileno())
            require(not os.path.samestat(st_pub, st_reb), "published and rebuilt ISO are the same file or hardlink")
            require(st_pub.st_size == st_reb.st_size, "published and rebuilt ISO size mismatch")
            values = {"signed manifest": entries[name], "published ISO": digest_stream(published),
                      "published checksum": checksum_file(args.published_sha256, name),
                      "rebuilt ISO": digest_stream(rebuilt),
                      "rebuilt checksum": checksum_file(args.rebuilt_sha256, name)}
            expected = values["signed manifest"]
            require(all(hmac.compare_digest(expected, value) for value in values.values()),
                    "ISO digest mismatch: " + ", ".join(f"{label}={value}" for label, value in values.items()))
            if args.published_asc is not None:
                published_path = os.path.abspath(args.published_iso)
                require(stat_identity(os.stat(published_path, follow_symlinks=False)) == stat_identity(st_pub),
                        "published ISO changed before signature verification")
                verify_signature(published_path, args.published_asc, args.key, args.fingerprint, published.fileno())
                require(stat_identity(os.stat(published_path, follow_symlinks=False)) == stat_identity(st_pub)
                        and stat_identity(os.fstat(published.fileno())) == stat_identity(st_pub),
                        "published ISO changed during signature verification")
    print(expected)


def parse_upstream_env(path):
    text = bounded_read(path, DEFAULT_MAX_UPSTREAM_ENV_BYTES).decode("utf-8", "strict")
    require(not any((ord(ch) < 32 and ch != "\n") or ord(ch) == 127 for ch in text),
            "upstream environment contains an ASCII control character")
    values = {}
    for line in text.split("\n"):
        if not line or line.startswith("#"):
            continue
        require(not any(ch in SHELL_METACHARACTERS for ch in line), "shell metacharacter in upstream environment")
        match = re.fullmatch(r"([A-Z][A-Z0-9_]*)=(.*)", line, re.ASCII)
        require(match is not None, "invalid upstream environment line")
        key, value = match.groups()
        require(key in ALLOWED_UPSTREAM_KEYS, f"unknown upstream key: {ascii(key)}")
        require(key not in values, f"duplicate upstream key: {ascii(key)}")
        values[key] = value
    require("UPSTREAM_ISO" in values, "missing required UPSTREAM_ISO")
    require("UPSTREAM_SHA256" in values, "missing required UPSTREAM_SHA256")
    iso = values.get("UPSTREAM_ISO", "")
    sha256 = values.get("UPSTREAM_SHA256", "")
    require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*\.iso", iso, re.ASCII) is not None
            and ".." not in iso, "invalid upstream ISO")
    require(re.fullmatch(r"[0-9a-f]{64}", sha256, re.ASCII) is not None, "invalid upstream SHA256")
    for key, value in values.items():
        if key in {"UPSTREAM_ISO", "UPSTREAM_SHA256"}:
            continue
        if key == "UPSTREAM_URLS":
            require(re.fullmatch(r'"https://[^\s"\']+(?: https://[^\s"\']+)*"', value) is not None,
                    "invalid upstream URLs")
        else:
            require(value and not any(ch.isspace() or ch in "\"'" for ch in value),
                    f"invalid upstream value: {ascii(key)}")
    print(f"iso={iso}\nsha256={sha256}")


def main():
    parser = Parser(allow_abbrev=False)
    subs = parser.add_subparsers(dest="command", required=True, parser_class=Parser)
    p = subs.add_parser("validate-tag", allow_abbrev=False)
    p.add_argument("tag")
    p = subs.add_parser("select-repo-asset", allow_abbrev=False)
    p.add_argument("--tag", required=True)
    p.add_argument("--assets-file", required=True)
    p = subs.add_parser("parse-upstream-env", allow_abbrev=False)
    p.add_argument("--path", required=True)
    for command in ("verify-manifest", "verify-and-extract-repo", "verify-iso-parity"):
        p = subs.add_parser(command, allow_abbrev=False)
        for option in ("manifest", "sig", "key"):
            p.add_argument("--" + option, required=option != "sig")
        p.add_argument("--fingerprint", default=AV_PROD_PIN)
        if command == "verify-manifest":
            p.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_MANIFEST_BYTES)
        elif command == "verify-and-extract-repo":
            for option in ("tarball", "asset-name", "dest"):
                p.add_argument("--" + option, required=True)
            p.add_argument("--max-members", type=int, default=DEFAULT_MAX_TAR_MEMBERS)
            p.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_TAR_BYTES)
        else:
            for option in ("iso-name", "published-iso", "published-sha256", "rebuilt-iso", "rebuilt-sha256"):
                p.add_argument("--" + option, required=True)
            p.add_argument("--published-asc")
    args = parser.parse_args()
    if args.command == "validate-tag":
        print(tag(args.tag))
    elif args.command == "select-repo-asset":
        version = tag(args.tag)[1:]
        candidates = {f"avalonos-{version}-signed-repo.tar", "avalonos-signed-repo.tar"}
        lines = bounded_read(args.assets_file, DEFAULT_MAX_MANIFEST_BYTES).decode("utf-8").split("\n")
        require(not any(ord(ch) < 32 or ord(ch) == 127 for line in lines for ch in line),
                "asset list contains an ASCII control character")
        matches = [line for line in lines if line in candidates]
        require(len(matches) == 1, "signed repository asset missing, duplicated, or ambiguous")
        print(matches[0])
    elif args.command == "parse-upstream-env":
        parse_upstream_env(args.path)
    elif args.command == "verify-manifest":
        manifest(args, args.max_bytes)
    elif args.command == "verify-and-extract-repo":
        extract(args)
    else:
        parity(args)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"error: {ascii(str(exc))}", file=sys.stderr)
        sys.exit(1)
