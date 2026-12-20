#!/usr/bin/env python3
"""Authenticate release assets and safely verify reproducible builds."""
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


def tag(value):
    require(len(value) <= 32 and ".." not in value and TAG_RE.fullmatch(value) is not None,
            f"invalid release tag: {ascii(value)}")
    return value


def safe_name(value):
    require(NAME_RE.fullmatch(value) is not None and ".." not in value,
            f"invalid asset name: {ascii(value)}")
    return value


def bounded_read(path, limit):
    require(limit > 0, "size limit must be positive")
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        require(stat.S_ISREG(os.fstat(source.fileno()).st_mode), f"not a regular file: {ascii(path)}")
        data = source.read(limit + 1)
    require(len(data) <= limit, f"file exceeds size limit: {ascii(path)}")
    return data


def verify_signature(data_path, sig, key, fingerprint):
    require(re.fullmatch(r"[0-9A-Fa-f]{40}", fingerprint) is not None,
            "fingerprint must be 40 hexadecimal characters")
    require(sig and key, "signature or verification key is missing")
    key_data = bounded_read(key, DEFAULT_MAX_MANIFEST_BYTES)
    sig_data = bounded_read(sig, DEFAULT_MAX_MANIFEST_BYTES)
    require(key_data and sig_data, "signature or verification key is empty")
    with tempfile.TemporaryDirectory() as tmp:
        os.chmod(tmp, 0o700)
        keyring = os.path.join(tmp, "keyring.gpg")
        signature = os.path.join(tmp, "signature")
        env = {"PATH": os.environ.get("PATH", ""), "GNUPGHOME": tmp}
        with open(keyring, "xb") as output:
            if b"-----BEGIN PGP " in key_data:
                result = subprocess.run(["gpg", "--batch", "--homedir", tmp, "--dearmor"],
                                        input=key_data, stdout=output, stderr=subprocess.PIPE,
                                        env=env, check=False)
                require(result.returncode == 0, "failed to import verification key")
            else:
                output.write(key_data)
        with open(signature, "xb") as output:
            output.write(sig_data)
        result = subprocess.run(["gpgv", "--homedir", tmp, "--status-fd", "1", "--keyring", keyring,
                                 "--", signature, data_path], stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, env=env, check=False)
        statuses = result.stdout.decode("utf-8", "replace").splitlines()
        rejected = {"BADSIG", "ERRSIG", "EXPSIG", "EXPKEYSIG", "REVKEYSIG", "NO_PUBKEY",
                    "KEYEXPIRED", "SIGEXPIRED", "KEYREVOKED", "NODATA", "BADARMOR"}
        valid = False
        for line in statuses:
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "[GNUPG:]":
                require(parts[1] not in rejected, f"signature rejected: {ascii(parts[1])}")
                if parts[1] == "VALIDSIG":
                    require(len(parts) > 11 and hmac.compare_digest(parts[11].upper(), fingerprint.upper()),
                            "signature primary fingerprint failed")
                    valid = True
        require(result.returncode == 0 and valid, "signature verification or primary fingerprint failed")


def manifest(args, limit=DEFAULT_MAX_MANIFEST_BYTES):
    require(args.sig and os.path.isfile(args.sig) and os.path.getsize(args.sig) > 0,
            "release has no signed SHA256SUMS.asc")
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


def digest(path):
    result = hashlib.sha256()
    with open(path, "rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            result.update(block)
    return result.hexdigest()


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
        with open(args.tarball, "rb") as tf:
            require(stat.S_ISREG(os.fstat(tf.fileno()).st_mode), "tarball is not a regular file")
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
                    require(member.isfile() or member.isdir(), f"unsupported archive member: {ascii(path)}")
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
                                require(count <= member.size and written <= args.max_bytes, "archive file exceeds declared size")
                                output.write(block)
                            require(count == member.size, "archive file is truncated")
                root = os.path.abspath(dest)
                direct = os.path.join(root, "repodata", "repomd.xml")
                nested = os.path.join(root, "repo", "repodata", "repomd.xml")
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
    values = {"signed manifest": entries[name], "published ISO": digest(args.published_iso),
              "published checksum": checksum_file(args.published_sha256, name),
              "rebuilt ISO": digest(args.rebuilt_iso),
              "rebuilt checksum": checksum_file(args.rebuilt_sha256, name)}
    expected = values["signed manifest"]
    require(all(hmac.compare_digest(expected, value) for value in values.values()),
            "ISO digest mismatch: " + ", ".join(f"{label}={value}" for label, value in values.items()))
    if args.published_asc is not None:
        verify_signature(args.published_iso, args.published_asc, args.key, args.fingerprint)
    print(expected)


def main():
    parser = Parser()
    subs = parser.add_subparsers(dest="command", required=True, parser_class=Parser)
    p = subs.add_parser("validate-tag")
    p.add_argument("tag")
    p = subs.add_parser("select-repo-asset")
    p.add_argument("--tag", required=True)
    p.add_argument("--assets-file", required=True)
    for command in ("verify-manifest", "verify-and-extract-repo", "verify-iso-parity"):
        p = subs.add_parser(command)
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
        lines = bounded_read(args.assets_file, DEFAULT_MAX_MANIFEST_BYTES).decode("utf-8").splitlines()
        matches = [line for line in lines if line in candidates]
        require(len(matches) == 1, "signed repository asset missing, duplicated, or ambiguous")
        print(matches[0])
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
