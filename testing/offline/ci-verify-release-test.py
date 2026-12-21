#!/usr/bin/env python3
"""Offline security and regression test suite for AvalonOS release verification CI.

Exercises:
  1. scripts/ci-verify-release.py CLI subcommands via subprocess invocation
     using ephemeral GPG keys in a temporary 0700 GNUPGHOME (zero network
     access, zero persistent state, zero secrets).
  2. Static security contract of .github/workflows/release.yml.

Governing standards: NIST SSDF PW.4-PW.6, SP 800-53 SA-11/SI-10/SI-11.
"""

from __future__ import annotations

import ast
import atexit
import hashlib
import io
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REPO_ROOT = ROOT
VERIFIER = ROOT / "scripts" / "ci-verify-release.py"
WORKFLOW = ROOT / ".github" / "workflows" / "release.yml"
PROD_KEY = ROOT / "keys" / "RPM-GPG-KEY-avalonos"

EXPECTED_CHECKOUT_REF = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
EXPECTED_ACTION_REFS = (
    EXPECTED_CHECKOUT_REF,
    "actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9",
    "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
)
SHA40_USE_RE = re.compile(
    r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*@[0-9a-f]{40}$"
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class EphemeralGpgFixture:
    """Manages two ephemeral GPG keys (prod + rogue) inside a 0700 temp GNUPGHOME."""

    def __init__(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory(prefix="avalonos-ci-gpg-")
        self.base = Path(self._tmpdir.name)
        self.gnupghome = self.base / "gnupg"
        self.gnupghome.mkdir(mode=0o700)
        os.chmod(self.gnupghome, 0o700)
        self._env = dict(os.environ)
        self._env["GNUPGHOME"] = str(self.gnupghome)
        self._closed = False

        self.prod_uid = "AvalonOS Prod Sim <prod@example.invalid>"
        self.rogue_uid = "AvalonOS Rogue Test <rogue@example.invalid>"

        self.prod_fpr = self._generate_key(self.prod_uid)
        self.rogue_fpr = self._generate_key(self.rogue_uid)
        if self.prod_fpr == self.rogue_fpr:
            raise RuntimeError("ephemeral prod and rogue fingerprints unexpectedly collided")

        self.prod_pub = self.base / "prod-pubkey.asc"
        self.prod_pub_gpg = self.base / "prod-pubkey.gpg"
        self.rogue_pub = self.base / "rogue-pubkey.asc"
        self._export_pubkey(self.prod_fpr, self.prod_pub, armor=True)
        self._export_pubkey(self.prod_fpr, self.prod_pub_gpg, armor=False)
        self._export_pubkey(self.rogue_fpr, self.rogue_pub, armor=True)

    def _run_gpg(self, args: list[str]) -> subprocess.CompletedProcess[bytes]:
        proc = subprocess.run(
            ["gpg", *args],
            env=self._env,
            capture_output=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"gpg {' '.join(args)} failed ({proc.returncode}): "
                f"{proc.stderr.decode('utf-8', errors='replace')}"
            )
        return proc

    def _generate_key(self, uid: str) -> str:
        self._run_gpg(
            [
                "--batch",
                "--passphrase",
                "",
                "--quick-generate-key",
                uid,
                "default",
                "default",
                "never",
            ]
        )
        proc = self._run_gpg(["--batch", "--with-colons", "--fingerprint", uid])
        in_pub = False
        for line in proc.stdout.decode("utf-8", errors="replace").splitlines():
            parts = line.split(":")
            if not parts:
                continue
            if parts[0] == "pub":
                in_pub = True
            elif parts[0] == "fpr" and in_pub and len(parts) > 9:
                fpr = parts[9].strip().upper()
                if re.fullmatch(r"[0-9A-F]{40}", fpr):
                    return fpr
                in_pub = False
            elif parts[0] == "sub":
                in_pub = False
        raise RuntimeError(f"could not extract 40-hex primary fingerprint for {uid!r}")

    def _export_pubkey(self, fpr: str, dest: Path, *, armor: bool = True) -> None:
        args = ["--batch"]
        if armor:
            args.append("--armor")
        args.extend(["--export", fpr])
        proc = self._run_gpg(args)
        if not proc.stdout:
            raise RuntimeError(f"empty exported public key for {fpr}")
        dest.write_bytes(proc.stdout)

    def detach_sign(
        self,
        data_path: Path,
        sig_path: Path,
        *,
        signer_fpr: str,
        digest_algo: str | None = None,
        textmode: bool = False,
        armor: bool = True,
    ) -> None:
        args = [
            "--batch",
            "--yes",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "",
        ]
        if digest_algo is not None:
            args.extend(["--digest-algo", digest_algo])
        if textmode:
            args.append("--textmode")
        if armor:
            args.append("--armor")
        args.extend(
            [
                "--detach-sign",
                "--local-user",
                signer_fpr,
                "--output",
                str(sig_path),
                str(data_path),
            ]
        )
        self._run_gpg(args)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        gpgconf = shutil.which("gpgconf")
        if gpgconf:
            subprocess.run(
                [gpgconf, "--homedir", str(self.gnupghome), "--kill", "gpg-agent"],
                env=self._env,
                capture_output=True,
                check=False,
            )
        self._tmpdir.cleanup()


_GPG_FIXTURE: EphemeralGpgFixture | None = None


def get_gpg_fixture() -> EphemeralGpgFixture:
    global _GPG_FIXTURE
    if _GPG_FIXTURE is None:
        if not shutil.which("gpg") or not shutil.which("gpgv"):
            raise RuntimeError("gpg and gpgv are required to run ci-verify-release-test.py")
        _GPG_FIXTURE = EphemeralGpgFixture()
        atexit.register(_GPG_FIXTURE.close)
    return _GPG_FIXTURE


def tearDownModule() -> None:
    global _GPG_FIXTURE
    if _GPG_FIXTURE is not None:
        _GPG_FIXTURE.close()
        _GPG_FIXTURE = None


def run_verifier(
    args: list[str],
    *,
    cwd: Path | str | None = None,
    input_data: str | None = None,
    timeout: float | None = None,
) -> subprocess.CompletedProcess[str]:
    """Invoke scripts/ci-verify-release.py via subprocess with isolated GNUPGHOME."""
    if not VERIFIER.is_file():
        raise AssertionError(f"missing verifier script: {VERIFIER}")
    env = dict(os.environ)
    env.pop("GNUPGHOME", None)
    return subprocess.run(
        [sys.executable, str(VERIFIER), *args],
        env=env,
        cwd=str(cwd) if cwd is not None else None,
        input=input_data,
        timeout=timeout,
        capture_output=True,
        text=True,
        check=False,
    )


def build_tar(tar_path: Path, specs: list[tuple[tarfile.TarInfo, bytes | None]]) -> str:
    """Create an uncompressed tar archive with exact TarInfo entries and return its SHA-256."""
    with tarfile.open(tar_path, "w:") as tf:
        for info, data in specs:
            if data is not None:
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
            else:
                tf.addfile(info)
    return sha256_file(tar_path)


def dir_member(name: str, mode: int = 0o755) -> tuple[tarfile.TarInfo, None]:
    ti = tarfile.TarInfo(name)
    ti.type = tarfile.DIRTYPE
    ti.mode = mode
    return (ti, None)


def file_member(name: str, data: bytes, mode: int = 0o644) -> tuple[tarfile.TarInfo, bytes]:
    ti = tarfile.TarInfo(name)
    ti.type = tarfile.REGTYPE
    ti.mode = mode
    ti.size = len(data)
    return (ti, data)


class VerifierTestCase(unittest.TestCase):
    """Base test case providing a per-test temporary directory."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="avalonos-ci-test-")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)

    def assert_rejected(
        self,
        proc: subprocess.CompletedProcess[str],
        expected_pattern: str,
        *,
        expect_empty_stdout: bool = True,
        msg: str = "",
    ) -> None:
        """Assert non-zero exit with a domain-specific error and no usage/traceback crash."""
        context = f" ({msg})" if msg else ""
        self.assertNotEqual(
            proc.returncode,
            0,
            f"expected non-zero exit code{context}; stdout={proc.stdout!r} stderr={proc.stderr!r}",
        )
        if expect_empty_stdout:
            self.assertEqual(
                proc.stdout,
                "",
                f"expected empty stdout on failure{context}; "
                f"stdout={proc.stdout!r} stderr={proc.stderr!r}",
            )
        stderr_lower = proc.stderr.lower()
        self.assertNotIn(
            "usage:",
            stderr_lower,
            f"unexpected argparse usage output{context}; stderr={proc.stderr!r}",
        )
        self.assertNotIn(
            "traceback",
            stderr_lower,
            f"unexpected Python traceback{context}; stderr={proc.stderr!r}",
        )
        self.assertRegex(
            proc.stderr,
            re.compile(expected_pattern, re.IGNORECASE),
            f"stderr did not match expected error pattern {expected_pattern!r}{context}; "
            f"stderr={proc.stderr!r}",
        )

    def write_signed_manifest(
        self,
        content: str | bytes,
        *,
        signer_fpr: str | None = None,
        subdir: str = "",
        digest_algo: str | None = None,
        textmode: bool = False,
    ) -> tuple[Path, Path]:
        gpg = get_gpg_fixture()
        target_dir = self.tmp / subdir if subdir else self.tmp
        target_dir.mkdir(parents=True, exist_ok=True)
        manifest = target_dir / "SHA256SUMS"
        sig = target_dir / "SHA256SUMS.asc"
        if isinstance(content, str):
            manifest.write_text(content, encoding="utf-8")
        else:
            manifest.write_bytes(content)
        gpg.detach_sign(
            manifest,
            sig,
            signer_fpr=signer_fpr or gpg.prod_fpr,
            digest_algo=digest_algo,
            textmode=textmode,
        )
        return manifest, sig


# ---------------------------------------------------------------------------
# 1. Tag validation (validate-tag)
# ---------------------------------------------------------------------------
class TestValidateTag(VerifierTestCase):
    def test_valid_tags_accepted(self) -> None:
        valid_tags = [
            "v0.4.6",
            "v0.4.5",
            "v0.2.0-4",
            "v0.1.0-9",
            "v1.0.0-rc.1",
            "v1.2.3-" + ("a" * 25),  # exact 32-char boundary
        ]
        for tag in valid_tags:
            with self.subTest(tag=tag):
                proc = run_verifier(["validate-tag", tag])
                self.assertEqual(
                    proc.returncode,
                    0,
                    f"expected valid tag {tag!r} to pass, stderr={proc.stderr!r}",
                )
                self.assertEqual(proc.stdout.splitlines(), [tag])

    def test_invalid_tags_rejected_n6(self) -> None:
        invalid_tags = [
            "",
            "main",
            "v0.4.6; id",
            "$(id)",
            "v0.4.6\nfoo",
            "v0.4.6\n",
            "../v0.4.6",
            "v0.4.6-..",
            "v0.4.6-a..b",
            "--help",
            "v0.4",
            "v0.4.6/",
            "v1.2.3-aaaaaaaaaaaaaaaaaaaaaaaaaa",  # 33 chars (> max 32)
        ]
        for tag in invalid_tags:
            with self.subTest(tag=tag):
                # Use `--` when tag starts with `-` so argparse passes it as the positional tag.
                argv = ["validate-tag", "--", tag] if tag.startswith("-") else ["validate-tag", tag]
                proc = run_verifier(argv)
                self.assert_rejected(
                    proc,
                    r"invalid\s+(?:release\s+)?tag",
                    msg=f"tag={tag!r}",
                )


# ---------------------------------------------------------------------------
# 2. Asset selector (select-repo-asset)
# ---------------------------------------------------------------------------
class TestSelectRepoAsset(VerifierTestCase):
    def _write_assets(self, lines: list[str]) -> Path:
        assets_file = self.tmp / "assets.txt"
        assets_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return assets_file

    def test_selects_versioned_signed_repo_tar(self) -> None:
        assets = self._write_assets(
            [
                "AvalonOS-netinst-x86_64.iso",
                "AvalonOS-netinst-x86_64.iso.sha256",
                "SHA256SUMS",
                "SHA256SUMS.asc",
                "avalonos-0.4.6-signed-repo.tar",
            ]
        )
        proc = run_verifier(["select-repo-asset", "--tag", "v0.4.6", "--assets-file", str(assets)])
        self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr!r}")
        self.assertEqual(proc.stdout.strip(), "avalonos-0.4.6-signed-repo.tar")

    def test_selects_unversioned_signed_repo_tar(self) -> None:
        assets = self._write_assets(
            [
                "",
                "AvalonOS-netinst-x86_64.iso",
                "SHA256SUMS",
                "SHA256SUMS.asc",
                "avalonos-signed-repo.tar",
                "",
            ]
        )
        proc = run_verifier(["select-repo-asset", "--tag", "v0.4.6", "--assets-file", str(assets)])
        self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr!r}")
        self.assertEqual(proc.stdout.strip(), "avalonos-signed-repo.tar")

    def test_rejects_missing_repo_asset_n1(self) -> None:
        assets = self._write_assets(
            [
                "AvalonOS-netinst-x86_64.iso",
                "SHA256SUMS",
                "SHA256SUMS.asc",
            ]
        )
        proc = run_verifier(["select-repo-asset", "--tag", "v0.4.6", "--assets-file", str(assets)])
        self.assert_rejected(proc, r"missing|not\s+found|no\s+matching|expected\s+1")

    def test_rejects_ambiguous_both_repo_assets_n2(self) -> None:
        assets = self._write_assets(
            [
                "avalonos-0.4.6-signed-repo.tar",
                "avalonos-signed-repo.tar",
                "SHA256SUMS",
                "SHA256SUMS.asc",
            ]
        )
        proc = run_verifier(["select-repo-asset", "--tag", "v0.4.6", "--assets-file", str(assets)])
        self.assert_rejected(proc, r"ambiguous|multiple|both|more\s+than\s+one")

    def test_rejects_wrong_version_repo_asset_n2(self) -> None:
        assets = self._write_assets(
            [
                "avalonos-0.4.5-signed-repo.tar",
                "SHA256SUMS",
                "SHA256SUMS.asc",
            ]
        )
        proc = run_verifier(["select-repo-asset", "--tag", "v0.4.6", "--assets-file", str(assets)])
        self.assert_rejected(proc, r"missing|not\s+found|no\s+matching|mismatch|version")

    def test_rejects_duplicate_matching_asset_line(self) -> None:
        for asset in ("avalonos-0.4.6-signed-repo.tar", "avalonos-signed-repo.tar"):
            with self.subTest(asset=asset):
                assets = self._write_assets([asset, "SHA256SUMS", asset])
                proc = run_verifier(
                    ["select-repo-asset", "--tag", "v0.4.6", "--assets-file", str(assets)]
                )
                self.assert_rejected(
                    proc,
                    r"duplicat|multiple|more\s+than\s+one|ambiguous",
                    msg=f"asset={asset}",
                )

    def test_rejects_invalid_tag_in_selector(self) -> None:
        assets = self._write_assets(["avalonos-signed-repo.tar"])
        proc = run_verifier(["select-repo-asset", "--tag", "main", "--assets-file", str(assets)])
        self.assert_rejected(proc, r"invalid\s+(?:release\s+)?tag")

    def test_select_repo_asset_rejects_cr_and_control_chars_l1(self) -> None:
        cases = {
            "crlf_cr": b"AvalonOS-netinst-x86_64.iso\r\navalonos-0.4.6-signed-repo.tar\r\n",
            "bare_cr": b"AvalonOS-netinst-x86_64.iso\ravalonos-0.4.6-signed-repo.tar\n",
            "vertical_tab_x0b": b"AvalonOS-netinst-x86_64.iso\x0bavalonos-0.4.6-signed-repo.tar\n",
            "form_feed_x0c": b"AvalonOS-netinst-x86_64.iso\x0cavalonos-0.4.6-signed-repo.tar\n",
            "escape_x1b": b"AvalonOS-netinst-x86_64.iso\x1b[31m\navalonos-0.4.6-signed-repo.tar\n",
        }
        for label, payload in cases.items():
            with self.subTest(case=label):
                assets = self.tmp / f"assets_{label}.txt"
                assets.write_bytes(payload)
                proc = run_verifier(
                    ["select-repo-asset", "--tag", "v0.4.6", "--assets-file", str(assets)]
                )
                self.assert_rejected(
                    proc,
                    r"control|invalid\s+(?:asset|char|line|assets|byte)|unsafe|non-?printable|"
                    r"carriage|line\s+ending|forbidden",
                    msg=label,
                )


# ---------------------------------------------------------------------------
# 3. Manifest & GPG verification (verify-manifest)
# ---------------------------------------------------------------------------
class TestVerifyManifest(VerifierTestCase):
    def test_valid_manifest_and_signature_pass(self) -> None:
        gpg = get_gpg_fixture()
        h1 = sha256_bytes(b"iso-content")
        h2 = sha256_bytes(b"repo-content")
        manifest, sig = self.write_signed_manifest(
            f"{h1}  AvalonOS-netinst-x86_64.iso\n{h2}  avalonos-0.4.6-signed-repo.tar\n"
        )
        proc = run_verifier(
            [
                "verify-manifest",
                "--manifest",
                str(manifest),
                "--sig",
                str(sig),
                "--key",
                str(gpg.prod_pub),
                "--fingerprint",
                gpg.prod_fpr,
            ]
        )
        self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr!r}")

    def test_valid_manifest_with_binary_gpg_pubkey_passes(self) -> None:
        gpg = get_gpg_fixture()
        raw_key = gpg.prod_pub_gpg.read_bytes()
        self.assertTrue(raw_key, "exported binary .gpg key must be non-empty")
        self.assertFalse(
            raw_key.startswith(b"-----BEGIN PGP"),
            "expected binary dearmored .gpg key, not ASCII-armored key",
        )

        h1 = sha256_bytes(b"iso-content")
        h2 = sha256_bytes(b"repo-content")
        manifest, sig = self.write_signed_manifest(
            f"{h1}  AvalonOS-netinst-x86_64.iso\n{h2}  avalonos-0.4.6-signed-repo.tar\n"
        )
        proc = run_verifier(
            [
                "verify-manifest",
                "--manifest",
                str(manifest),
                "--sig",
                str(sig),
                "--key",
                str(gpg.prod_pub_gpg),
                "--fingerprint",
                gpg.prod_fpr,
            ]
        )
        self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr!r}")

    def test_missing_or_empty_sig_fails_closed_n11(self) -> None:
        gpg = get_gpg_fixture()
        h1 = sha256_bytes(b"iso-content")
        manifest = self.tmp / "SHA256SUMS"
        manifest.write_text(f"{h1}  AvalonOS-netinst-x86_64.iso\n", encoding="utf-8")

        missing_sig = self.tmp / "SHA256SUMS.asc"
        empty_sig = self.tmp / "empty.asc"
        empty_sig.write_bytes(b"")

        for label, sig_path in (("missing", missing_sig), ("empty", empty_sig)):
            with self.subTest(case=label):
                proc = run_verifier(
                    [
                        "verify-manifest",
                        "--manifest",
                        str(manifest),
                        "--sig",
                        str(sig_path),
                        "--key",
                        str(gpg.prod_pub),
                        "--fingerprint",
                        gpg.prod_fpr,
                    ]
                )
                self.assert_rejected(
                    proc,
                    r"release has no signed SHA256SUMS\.asc",
                    msg=label,
                )

    def test_tampered_manifest_bad_signature_n4(self) -> None:
        gpg = get_gpg_fixture()
        h1 = sha256_bytes(b"iso-content")
        manifest, sig = self.write_signed_manifest(f"{h1}  AvalonOS-netinst-x86_64.iso\n")
        # Tamper with manifest after signing.
        tampered = sha256_bytes(b"tampered-iso")
        manifest.write_text(f"{tampered}  AvalonOS-netinst-x86_64.iso\n", encoding="utf-8")

        proc = run_verifier(
            [
                "verify-manifest",
                "--manifest",
                str(manifest),
                "--sig",
                str(sig),
                "--key",
                str(gpg.prod_pub),
                "--fingerprint",
                gpg.prod_fpr,
            ]
        )
        self.assert_rejected(proc, r"signature|badsig|validsig|verif")

    def test_rogue_key_signature_rejected_n4(self) -> None:
        gpg = get_gpg_fixture()
        h1 = sha256_bytes(b"iso-content")
        manifest, sig = self.write_signed_manifest(
            f"{h1}  AvalonOS-netinst-x86_64.iso\n",
            signer_fpr=gpg.rogue_fpr,
        )
        # Verify against prod pubkey + prod fingerprint (key not in keyring)
        # AND against rogue pubkey + prod fingerprint (fingerprint pin check).
        cases = (
            ("prod_key", gpg.prod_pub, r"no_pubkey|signature|pubkey|unknown\s+key|verif"),
            ("rogue_key_wrong_fpr", gpg.rogue_pub, r"fingerprint|validsig|signer|key\s+pin"),
        )
        for label, key_path, pattern in cases:
            with self.subTest(case=label):
                proc = run_verifier(
                    [
                        "verify-manifest",
                        "--manifest",
                        str(manifest),
                        "--sig",
                        str(sig),
                        "--key",
                        str(key_path),
                        "--fingerprint",
                        gpg.prod_fpr,
                    ]
                )
                self.assert_rejected(proc, pattern, msg=label)

    def test_duplicate_filename_in_manifest_rejected(self) -> None:
        gpg = get_gpg_fixture()
        h1 = sha256_bytes(b"a")
        h2 = sha256_bytes(b"b")
        manifest, sig = self.write_signed_manifest(
            f"{h1}  AvalonOS-netinst-x86_64.iso\n{h2}  AvalonOS-netinst-x86_64.iso\n"
        )
        proc = run_verifier(
            [
                "verify-manifest",
                "--manifest",
                str(manifest),
                "--sig",
                str(sig),
                "--key",
                str(gpg.prod_pub),
                "--fingerprint",
                gpg.prod_fpr,
            ]
        )
        self.assert_rejected(proc, r"duplicate")

    def test_path_traversal_and_subdir_entries_rejected(self) -> None:
        gpg = get_gpg_fixture()
        h1 = sha256_bytes(b"payload")
        for bad_name in ("../foo", "repo/foo", "/abs/foo", "./foo"):
            with self.subTest(bad_name=bad_name):
                manifest, sig = self.write_signed_manifest(
                    f"{h1}  {bad_name}\n",
                    subdir=f"bad_{abs(hash(bad_name))}",
                )
                proc = run_verifier(
                    [
                        "verify-manifest",
                        "--manifest",
                        str(manifest),
                        "--sig",
                        str(sig),
                        "--key",
                        str(gpg.prod_pub),
                        "--fingerprint",
                        gpg.prod_fpr,
                    ]
                )
                self.assert_rejected(
                    proc,
                    r"invalid\s+manifest\s+line|invalid\s+asset\s+name|invalid\s+filename|"
                    r"traversal|path",
                    msg=f"bad_name={bad_name!r}",
                )

    def test_oversized_manifest_exceeding_max_bytes_rejected(self) -> None:
        gpg = get_gpg_fixture()
        lines = [
            f"{sha256_bytes(f'file-{i}'.encode())}  asset-{i}.rpm\n"
            for i in range(5)
        ]
        manifest, sig = self.write_signed_manifest("".join(lines))
        self.assertGreater(manifest.stat().st_size, 100)

        proc = run_verifier(
            [
                "verify-manifest",
                "--manifest",
                str(manifest),
                "--sig",
                str(sig),
                "--key",
                str(gpg.prod_pub),
                "--fingerprint",
                gpg.prod_fpr,
                "--max-bytes",
                "100",
            ]
        )
        self.assert_rejected(proc, r"exceeds\s+size\s+limit|size\s+limit|too\s+large|max.?bytes")

    def test_malformed_hex_and_single_space_separator_rejected(self) -> None:
        gpg = get_gpg_fixture()
        good_hex = sha256_bytes(b"ok")
        bad_manifests = {
            "uppercase_hex": (
                f"{good_hex.upper()}  AvalonOS-netinst-x86_64.iso\n",
                r"invalid\s+manifest\s+line|malformed|syntax|format|hex",
            ),
            "short_hex": (
                f"{good_hex[:-1]}  AvalonOS-netinst-x86_64.iso\n",
                r"invalid\s+manifest\s+line|malformed|syntax|format|hex",
            ),
            "non_hex": (
                f"{'g' * 64}  AvalonOS-netinst-x86_64.iso\n",
                r"invalid\s+manifest\s+line|malformed|syntax|format|hex",
            ),
            "single_space": (
                f"{good_hex} AvalonOS-netinst-x86_64.iso\n",
                r"invalid\s+manifest\s+line|malformed|syntax|format|separator",
            ),
            "three_spaces": (
                f"{good_hex}   AvalonOS-netinst-x86_64.iso\n",
                r"invalid\s+manifest\s+line|malformed|syntax|format|separator",
            ),
            "binary_star_mode": (
                f"{good_hex} *AvalonOS-netinst-x86_64.iso\n",
                r"invalid\s+manifest\s+line|malformed|syntax|format|binary",
            ),
            "empty_manifest": ("", r"empty"),
        }
        for label, (content, pattern) in bad_manifests.items():
            with self.subTest(case=label):
                manifest, sig = self.write_signed_manifest(content, subdir=label)
                proc = run_verifier(
                    [
                        "verify-manifest",
                        "--manifest",
                        str(manifest),
                        "--sig",
                        str(sig),
                        "--key",
                        str(gpg.prod_pub),
                        "--fingerprint",
                        gpg.prod_fpr,
                    ]
                )
                self.assert_rejected(proc, pattern, msg=label)

    def test_sha1_weak_digest_signature_rejected(self) -> None:
        gpg = get_gpg_fixture()
        h1 = sha256_bytes(b"iso-content")
        manifest, sig = self.write_signed_manifest(
            f"{h1}  AvalonOS-netinst-x86_64.iso\n",
            subdir="sha1_sig",
            digest_algo="SHA1",
        )
        proc = run_verifier(
            [
                "verify-manifest",
                "--manifest",
                str(manifest),
                "--sig",
                str(sig),
                "--key",
                str(gpg.prod_pub),
                "--fingerprint",
                gpg.prod_fpr,
            ]
        )
        self.assert_rejected(proc, r"weak|digest|hash|sha-?1|algo(?:rithm)?|validsig")

    def test_textmode_signature_rejected(self) -> None:
        gpg = get_gpg_fixture()
        h1 = sha256_bytes(b"iso-content")
        manifest, sig = self.write_signed_manifest(
            f"{h1}  AvalonOS-netinst-x86_64.iso\n",
            subdir="textmode_sig",
            digest_algo="SHA256",
            textmode=True,
        )
        proc = run_verifier(
            [
                "verify-manifest",
                "--manifest",
                str(manifest),
                "--sig",
                str(sig),
                "--key",
                str(gpg.prod_pub),
                "--fingerprint",
                gpg.prod_fpr,
            ]
        )
        self.assert_rejected(
            proc,
            r"text|binary|class|\b00\b|\b01\b",
        )

    def test_trailing_unsigned_garbage_after_armor_rejected(self) -> None:
        gpg = get_gpg_fixture()
        h1 = sha256_bytes(b"iso-content")
        manifest, sig = self.write_signed_manifest(
            f"{h1}  AvalonOS-netinst-x86_64.iso\n",
            subdir="trailing_garbage",
        )
        sig_text = sig.read_text(encoding="utf-8")
        self.assertIn("-----END PGP SIGNATURE-----", sig_text)
        sig.write_text(
            sig_text.rstrip("\r\n") + "\nARBITRARY UNSIGNED TRAILING GARBAGE\n",
            encoding="utf-8",
        )
        proc = run_verifier(
            [
                "verify-manifest",
                "--manifest",
                str(manifest),
                "--sig",
                str(sig),
                "--key",
                str(gpg.prod_pub),
                "--fingerprint",
                gpg.prod_fpr,
            ]
        )
        self.assert_rejected(
            proc,
            r"trailing|after\s+(?:armor|end\s+pgp|block)|must\s+end\s+with",
        )

    def test_leading_unsigned_garbage_before_armor_rejected(self) -> None:
        gpg = get_gpg_fixture()
        h1 = sha256_bytes(b"iso-content")
        manifest, sig = self.write_signed_manifest(
            f"{h1}  AvalonOS-netinst-x86_64.iso\n",
            subdir="leading_garbage",
        )
        sig_text = sig.read_text(encoding="utf-8")
        self.assertTrue(sig_text.startswith("-----BEGIN PGP SIGNATURE-----"))
        sig.write_text("LEADING GARBAGE\n" + sig_text, encoding="utf-8")
        proc = run_verifier(
            [
                "verify-manifest",
                "--manifest",
                str(manifest),
                "--sig",
                str(sig),
                "--key",
                str(gpg.prod_pub),
                "--fingerprint",
                gpg.prod_fpr,
            ]
        )
        self.assert_rejected(
            proc,
            r"before|leading|must\s+start\s+with",
        )

    def test_multiple_armor_blocks_rejected(self) -> None:
        gpg = get_gpg_fixture()
        h1 = sha256_bytes(b"iso-content")
        manifest, sig = self.write_signed_manifest(
            f"{h1}  AvalonOS-netinst-x86_64.iso\n",
            subdir="multi_armor",
        )
        sig2 = sig.parent / "SHA256SUMS.sig2.asc"
        gpg.detach_sign(manifest, sig2, signer_fpr=gpg.prod_fpr)
        combined = sig.read_text(encoding="utf-8").rstrip("\r\n") + "\n" + sig2.read_text(
            encoding="utf-8"
        )
        self.assertEqual(combined.count("-----BEGIN PGP SIGNATURE-----"), 2)
        self.assertEqual(combined.count("-----END PGP SIGNATURE-----"), 2)
        sig.write_text(combined, encoding="utf-8")

        proc = run_verifier(
            [
                "verify-manifest",
                "--manifest",
                str(manifest),
                "--sig",
                str(sig),
                "--key",
                str(gpg.prod_pub),
                "--fingerprint",
                gpg.prod_fpr,
            ]
        )
        self.assert_rejected(
            proc,
            r"multiple|exactly\s+one|more\s+than\s+one|single\s+(?:pgp\s+)?(?:armor|block)|armor",
        )

    def test_binary_concatenated_multi_signature_rejected_n4(self) -> None:
        gpg = get_gpg_fixture()
        case_dir = self.tmp / "binary_multi_sig"
        case_dir.mkdir(parents=True, exist_ok=True)
        h1 = sha256_bytes(b"iso-content")
        manifest = case_dir / "SHA256SUMS"
        manifest.write_text(f"{h1}  AvalonOS-netinst-x86_64.iso\n", encoding="utf-8")

        sig1 = case_dir / "SHA256SUMS.sig1.bin"
        sig2 = case_dir / "SHA256SUMS.sig2.bin"
        gpg.detach_sign(
            manifest,
            sig1,
            signer_fpr=gpg.prod_fpr,
            digest_algo="SHA256",
            armor=False,
        )
        gpg.detach_sign(
            manifest,
            sig2,
            signer_fpr=gpg.prod_fpr,
            digest_algo="SHA256",
            armor=False,
        )

        raw1 = sig1.read_bytes()
        raw2 = sig2.read_bytes()
        self.assertTrue(raw1, "first binary detached signature must be non-empty")
        self.assertTrue(raw2, "second binary detached signature must be non-empty")
        self.assertNotIn(b"-----BEGIN PGP ", raw1, "expected raw binary signature, not ASCII armor")
        self.assertNotIn(b"-----BEGIN PGP ", raw2, "expected raw binary signature, not ASCII armor")

        # Sanity-check: a single raw binary detached signature verifies cleanly.
        proc_single = run_verifier(
            [
                "verify-manifest",
                "--manifest",
                str(manifest),
                "--sig",
                str(sig1),
                "--key",
                str(gpg.prod_pub),
                "--fingerprint",
                gpg.prod_fpr,
            ]
        )
        self.assertEqual(
            proc_single.returncode,
            0,
            f"single binary detached signature should pass; stderr={proc_single.stderr!r}",
        )

        # Concatenate both raw binary signatures so gpgv emits two VALIDSIG records.
        combined = case_dir / "SHA256SUMS.multi.bin"
        combined_bytes = raw1 + raw2
        self.assertNotIn(b"-----BEGIN PGP ", combined_bytes)
        self.assertNotIn(b"-----END PGP ", combined_bytes)
        combined.write_bytes(combined_bytes)

        gpgv_home = case_dir / "gpgv_check"
        gpgv_home.mkdir(mode=0o700)
        os.chmod(gpgv_home, 0o700)
        gpgv_proc = subprocess.run(
            [
                "gpgv",
                "--homedir",
                str(gpgv_home),
                "--status-fd",
                "1",
                "--keyring",
                str(gpg.prod_pub_gpg),
                "--",
                str(combined),
                str(manifest),
            ],
            env={"PATH": os.environ.get("PATH", ""), "GNUPGHOME": str(gpgv_home)},
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        validsig_lines = [
            ln for ln in gpgv_proc.stdout.splitlines() if ln.startswith("[GNUPG:] VALIDSIG ")
        ]
        self.assertEqual(
            len(validsig_lines),
            2,
            f"expected gpgv to emit 2 VALIDSIG records for concatenated binary sigs, "
            f"got {len(validsig_lines)}: {gpgv_proc.stdout!r}",
        )

        proc = run_verifier(
            [
                "verify-manifest",
                "--manifest",
                str(manifest),
                "--sig",
                str(combined),
                "--key",
                str(gpg.prod_pub),
                "--fingerprint",
                gpg.prod_fpr,
            ]
        )
        self.assert_rejected(
            proc,
            r"exactly\s+one\s+valid\s+signature|validsig|multiple\s+signature|more\s+than\s+one",
            msg="concatenated binary multi-signature must trigger validsig_count == 1 rejection",
        )
        self.assertNotIn(
            "armor",
            proc.stderr.lower(),
            f"binary multi-signature must be rejected by validsig_count check, not armor check; "
            f"stderr={proc.stderr!r}",
        )

    def test_pgp_message_armor_header_bypass_rejected(self) -> None:
        gpg = get_gpg_fixture()
        h1 = sha256_bytes(b"iso-content")
        manifest, sig = self.write_signed_manifest(
            f"{h1}  AvalonOS-netinst-x86_64.iso\n",
            subdir="pgp_message_armor",
        )
        sig_text = sig.read_text(encoding="utf-8")
        self.assertIn("-----BEGIN PGP SIGNATURE-----", sig_text)
        self.assertIn("-----END PGP SIGNATURE-----", sig_text)
        mutated = (
            sig_text.replace("-----BEGIN PGP SIGNATURE-----", "-----BEGIN PGP MESSAGE-----", 1)
            .replace("-----END PGP SIGNATURE-----", "-----END PGP MESSAGE-----", 1)
            .rstrip("\r\n")
            + "\nARBITRARY UNSIGNED TRAILING GARBAGE\n"
        )
        self.assertIn("-----BEGIN PGP MESSAGE-----", mutated)
        self.assertIn("-----END PGP MESSAGE-----", mutated)
        sig.write_text(mutated, encoding="utf-8")

        proc = run_verifier(
            [
                "verify-manifest",
                "--manifest",
                str(manifest),
                "--sig",
                str(sig),
                "--key",
                str(gpg.prod_pub),
                "--fingerprint",
                gpg.prod_fpr,
            ]
        )
        self.assert_rejected(
            proc,
            r"armor|badarmor|begin\s+pgp\s+signature|end\s+pgp\s+signature|"
            r"pgp\s+signature\s+block|trailing",
        )

    def test_gpg_subprocess_hardening_contract_m2(self) -> None:
        self.assertTrue(VERIFIER.is_file(), f"missing verifier script: {VERIFIER}")
        tree = ast.parse(VERIFIER.read_text(encoding="utf-8"), filename=str(VERIFIER))

        module_ints: dict[str, int] = {}
        for stmt in tree.body:
            if isinstance(stmt, ast.Assign):
                if (
                    isinstance(stmt.value, ast.Constant)
                    and isinstance(stmt.value.value, int)
                    and not isinstance(stmt.value.value, bool)
                ):
                    for target in stmt.targets:
                        if isinstance(target, ast.Name):
                            module_ints[target.id] = stmt.value.value
            elif (
                isinstance(stmt, ast.AnnAssign)
                and isinstance(stmt.target, ast.Name)
                and isinstance(stmt.value, ast.Constant)
                and isinstance(stmt.value.value, int)
                and not isinstance(stmt.value.value, bool)
            ):
                module_ints[stmt.target.id] = stmt.value.value

        parent_map: dict[ast.AST, ast.AST] = {}
        for parent in ast.walk(tree):
            for child in ast.iter_child_nodes(parent):
                parent_map[child] = parent

        def _enclosing_scope(node: ast.AST) -> ast.AST:
            cur = parent_map.get(node)
            while cur is not None:
                if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Module)):
                    return cur
                cur = parent_map.get(cur)
            return tree

        def _kwarg_value(call: ast.Call, name: str) -> ast.AST | None:
            for kw in call.keywords:
                if kw.arg == name:
                    return kw.value
            return None

        def _is_subprocess_run(node: ast.Call) -> bool:
            func = node.func
            return (
                isinstance(func, ast.Attribute)
                and func.attr == "run"
                and isinstance(func.value, ast.Name)
                and func.value.id == "subprocess"
            )

        def _is_abspath_call(node: ast.AST) -> bool:
            if not isinstance(node, ast.Call):
                return False
            func = node.func
            if isinstance(func, ast.Name) and func.id == "abspath":
                return True
            return (
                isinstance(func, ast.Attribute)
                and func.attr == "abspath"
                and isinstance(func.value, ast.Attribute)
                and func.value.attr == "path"
                and isinstance(func.value.value, ast.Name)
                and func.value.value.id == "os"
            )

        def _resolve_cmd_elts(call: ast.Call, scope: ast.AST) -> list[ast.expr] | None:
            cmd_arg = call.args[0] if call.args else _kwarg_value(call, "args")
            if isinstance(cmd_arg, (ast.List, ast.Tuple)):
                return list(cmd_arg.elts)
            if isinstance(cmd_arg, ast.Name):
                resolved: list[ast.expr] | None = None
                for node in ast.walk(scope):
                    if (
                        isinstance(node, ast.Assign)
                        and node.lineno < call.lineno
                        and isinstance(node.value, (ast.List, ast.Tuple))
                        and any(
                            isinstance(t, ast.Name) and t.id == cmd_arg.id for t in node.targets
                        )
                    ):
                        resolved = list(node.value.elts)
                    elif (
                        isinstance(node, ast.AnnAssign)
                        and node.lineno < call.lineno
                        and isinstance(node.target, ast.Name)
                        and node.target.id == cmd_arg.id
                        and isinstance(node.value, (ast.List, ast.Tuple))
                    ):
                        resolved = list(node.value.elts)
                return resolved
            return None

        run_calls = [
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.Call) and _is_subprocess_run(node)
        ]
        self.assertGreaterEqual(
            len(run_calls),
            2,
            f"expected at least 2 subprocess.run calls in {VERIFIER.name}, found {len(run_calls)}",
        )

        gpg_calls: list[ast.Call] = []
        gpgv_calls: list[tuple[ast.Call, ast.AST, list[ast.expr]]] = []

        for call in run_calls:
            timeout_node = _kwarg_value(call, "timeout")
            self.assertIsNotNone(
                timeout_node,
                f"subprocess.run at line {call.lineno} must pass timeout=60",
            )
            assert timeout_node is not None
            timeout_val: int | None = None
            if (
                isinstance(timeout_node, ast.Constant)
                and isinstance(timeout_node.value, int)
                and not isinstance(timeout_node.value, bool)
            ):
                timeout_val = timeout_node.value
            elif isinstance(timeout_node, ast.Name) and timeout_node.id in module_ints:
                timeout_val = module_ints[timeout_node.id]
            self.assertEqual(
                timeout_val,
                60,
                f"subprocess.run at line {call.lineno} must pass timeout=60, got {timeout_val!r}",
            )

            scope = _enclosing_scope(call)
            elts = _resolve_cmd_elts(call, scope)
            if elts and isinstance(elts[0], ast.Constant) and isinstance(elts[0].value, str):
                if elts[0].value == "gpg":
                    gpg_calls.append(call)
                elif elts[0].value == "gpgv":
                    gpgv_calls.append((call, scope, elts))

        self.assertEqual(
            len(gpg_calls),
            1,
            f"expected 1 gpg subprocess.run call in {VERIFIER.name}, found {len(gpg_calls)}",
        )
        self.assertEqual(
            len(gpgv_calls),
            1,
            f"expected 1 gpgv subprocess.run call in {VERIFIER.name}, found {len(gpgv_calls)}",
        )

        def _catches_timeout_expired(exc_type: ast.AST | None) -> bool:
            if exc_type is None:
                return False
            if isinstance(exc_type, ast.Tuple):
                return any(_catches_timeout_expired(elt) for elt in exc_type.elts)
            if isinstance(exc_type, ast.Name) and exc_type.id == "TimeoutExpired":
                return True
            return (
                isinstance(exc_type, ast.Attribute)
                and exc_type.attr == "TimeoutExpired"
                and isinstance(exc_type.value, ast.Name)
                and exc_type.value.id == "subprocess"
            )

        self.assertTrue(
            any(
                isinstance(node, ast.ExceptHandler) and _catches_timeout_expired(node.type)
                for node in ast.walk(tree)
            ),
            f"{VERIFIER.name} must explicitly catch subprocess.TimeoutExpired",
        )

        gpgv_call, gpgv_scope, gpgv_elts = gpgv_calls[0]
        stdin_node = _kwarg_value(gpgv_call, "stdin")
        is_devnull = (
            isinstance(stdin_node, ast.Attribute)
            and stdin_node.attr == "DEVNULL"
            and isinstance(stdin_node.value, ast.Name)
            and stdin_node.value.id == "subprocess"
        ) or (isinstance(stdin_node, ast.Name) and stdin_node.id == "DEVNULL")
        self.assertTrue(
            is_devnull,
            f"gpgv subprocess.run at line {gpgv_call.lineno} must pass stdin=subprocess.DEVNULL",
        )

        def _is_proc_fd_expr(node: ast.AST) -> bool:
            if isinstance(node, ast.JoinedStr) and node.values:
                first = node.values[0]
                return (
                    isinstance(first, ast.Constant)
                    and isinstance(first.value, str)
                    and first.value.startswith("/proc/self/fd/")
                )
            if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
                return (
                    isinstance(node.left, ast.Constant)
                    and isinstance(node.left.value, str)
                    and node.left.value.startswith("/proc/self/fd/")
                )
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "format"
                and isinstance(node.func.value, ast.Constant)
                and isinstance(node.func.value.value, str)
                and node.func.value.value.startswith("/proc/self/fd/")
            ):
                return True
            return False

        def _is_safe_gpgv_path_expr(node: ast.AST) -> bool:
            if _is_abspath_call(node) or _is_proc_fd_expr(node):
                return True
            if isinstance(node, ast.IfExp):
                return _is_safe_gpgv_path_expr(node.body) and _is_safe_gpgv_path_expr(node.orelse)
            return False

        # QA-CI-L2: verify /proc/self/fd/ and pass_fds FD-passing hardening is present in code.
        has_proc_self_fd = any(
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and "/proc/self/fd/" in node.value
            for node in ast.walk(tree)
        )
        self.assertTrue(
            has_proc_self_fd,
            f"{VERIFIER.name} must pass opened file descriptors via `/proc/self/fd/` (QA-CI-L2)",
        )
        has_pass_fds = any(
            (isinstance(node, ast.keyword) and node.arg == "pass_fds")
            or (isinstance(node, ast.Constant) and node.value == "pass_fds")
            for node in ast.walk(tree)
        )
        self.assertTrue(
            has_pass_fds,
            f"{VERIFIER.name} must use `pass_fds` when passing file descriptors to subprocesses "
            "(QA-CI-L2)",
        )

        safe_path_var_assignments: dict[str, list[bool]] = {}
        for node in ast.walk(gpgv_scope):
            if isinstance(node, ast.Assign) and node.lineno < gpgv_call.lineno:
                is_safe = _is_safe_gpgv_path_expr(node.value)
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        safe_path_var_assignments.setdefault(target.id, []).append(is_safe)
            elif (
                isinstance(node, ast.AnnAssign)
                and node.lineno < gpgv_call.lineno
                and isinstance(node.target, ast.Name)
                and node.value is not None
            ):
                safe_path_var_assignments.setdefault(node.target.id, []).append(
                    _is_safe_gpgv_path_expr(node.value)
                )
        safe_path_vars = {
            var for var, checks in safe_path_var_assignments.items() if checks and all(checks)
        }

        dash_idx = next(
            (
                idx
                for idx, elt in enumerate(gpgv_elts)
                if isinstance(elt, ast.Constant) and elt.value == "--"
            ),
            None,
        )
        self.assertIsNotNone(
            dash_idx,
            f"gpgv command at line {gpgv_call.lineno} must include '--' option terminator",
        )
        assert dash_idx is not None
        file_path_elts = gpgv_elts[dash_idx + 1 :]
        self.assertEqual(
            len(file_path_elts),
            2,
            f"expected 2 gpgv file path arguments after '--', found {len(file_path_elts)}",
        )
        for pos, elt in enumerate(file_path_elts, start=1):
            uses_safe_path = _is_safe_gpgv_path_expr(elt) or (
                isinstance(elt, ast.Name) and elt.id in safe_path_vars
            )
            self.assertTrue(
                uses_safe_path,
                f"gpgv file path argument #{pos} at line {gpgv_call.lineno} must be wrapped "
                f"with os.path.abspath(...) or `/proc/self/fd/...`",
            )

    def test_manifest_named_dash_verified_without_reading_stdin_m2(self) -> None:
        gpg = get_gpg_fixture()
        dash_dir = self.tmp / "dash_manifest"
        dash_dir.mkdir(parents=True, exist_ok=True)
        h1 = sha256_bytes(b"iso-content")
        valid_content = f"{h1}  AvalonOS-netinst-x86_64.iso\n"

        manifest = dash_dir / "-"
        sig = dash_dir / "SHA256SUMS.asc"
        manifest.write_text(valid_content, encoding="utf-8")
        self.assertEqual(manifest.name, "-")
        gpg.detach_sign(manifest, sig, signer_fpr=gpg.prod_fpr)

        # Positive: verify-manifest on literal "-" verifies ./- without reading poisoned stdin.
        proc = run_verifier(
            [
                "verify-manifest",
                "--manifest",
                "-",
                "--sig",
                "SHA256SUMS.asc",
                "--key",
                str(gpg.prod_pub),
                "--fingerprint",
                gpg.prod_fpr,
            ],
            cwd=dash_dir,
            input_data="UNSIGNED STDIN POISON\n",
            timeout=15,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"verify-manifest should verify ./- without reading stdin; stderr={proc.stderr!r}",
        )

        # Negative: tampering ./- must be rejected even when valid signed manifest is on stdin.
        tampered = f"{sha256_bytes(b'tampered-iso')}  AvalonOS-netinst-x86_64.iso\n"
        manifest.write_text(tampered, encoding="utf-8")
        proc_tampered = run_verifier(
            [
                "verify-manifest",
                "--manifest",
                "-",
                "--sig",
                "SHA256SUMS.asc",
                "--key",
                str(gpg.prod_pub),
                "--fingerprint",
                gpg.prod_fpr,
            ],
            cwd=dash_dir,
            input_data=valid_content,
            timeout=15,
        )
        self.assert_rejected(
            proc_tampered,
            r"signature|badsig|validsig|verif",
            msg="tampered ./- with valid manifest on stdin must be rejected",
        )

    def test_av_prod_pin_matches_repo_gpg_key_i1(self) -> None:
        self.assertTrue(VERIFIER.is_file(), f"missing verifier script: {VERIFIER}")
        self.assertTrue(PROD_KEY.is_file(), f"missing repo signing key: {PROD_KEY}")

        tree = ast.parse(VERIFIER.read_text(encoding="utf-8"), filename=str(VERIFIER))
        pinned: str | None = None
        for node in tree.body:
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if (
                        isinstance(target, ast.Name)
                        and target.id == "AV_PROD_PIN"
                        and isinstance(node.value, ast.Constant)
                        and isinstance(node.value.value, str)
                    ):
                        pinned = node.value.value
            elif (
                isinstance(node, ast.AnnAssign)
                and isinstance(node.target, ast.Name)
                and node.target.id == "AV_PROD_PIN"
                and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)
            ):
                pinned = node.value.value

        self.assertIsNotNone(pinned, "AV_PROD_PIN constant not found in scripts/ci-verify-release.py")
        assert pinned is not None
        self.assertRegex(pinned, r"^[0-9A-F]{40}$")

        gpg_home = self.tmp / "pin_check_gnupg"
        gpg_home.mkdir(mode=0o700)
        os.chmod(gpg_home, 0o700)
        env = {"PATH": os.environ.get("PATH", ""), "GNUPGHOME": str(gpg_home)}
        proc = subprocess.run(
            [
                "gpg",
                "--batch",
                "--homedir",
                str(gpg_home),
                "--show-keys",
                "--with-colons",
                str(PROD_KEY),
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"gpg --show-keys failed ({proc.returncode}): {proc.stderr!r}",
        )

        primary_fprs: list[str] = []
        in_pub = False
        for line in proc.stdout.splitlines():
            parts = line.split(":")
            if not parts:
                continue
            if parts[0] == "pub":
                in_pub = True
            elif parts[0] == "fpr" and in_pub and len(parts) > 9:
                fpr = parts[9].strip().upper()
                if re.fullmatch(r"[0-9A-F]{40}", fpr):
                    primary_fprs.append(fpr)
                in_pub = False
            elif parts[0] == "sub":
                in_pub = False

        self.assertEqual(
            len(primary_fprs),
            1,
            f"expected exactly 1 primary key in {PROD_KEY.name}, got {primary_fprs!r}",
        )
        self.assertEqual(
            pinned.upper(),
            primary_fprs[0],
            f"AV_PROD_PIN ({pinned}) does not match primary fingerprint of {PROD_KEY.name} "
            f"({primary_fprs[0]})",
        )


# ---------------------------------------------------------------------------
# 4. Signed tarball verification, safe extraction & layout normalization
# ---------------------------------------------------------------------------
class TestVerifyAndExtractRepo(VerifierTestCase):
    ASSET_NAME = "avalonos-0.4.6-signed-repo.tar"

    def _prepare_signed_tar(
        self,
        specs: list[tuple[tarfile.TarInfo, bytes | None]],
        *,
        subdir: str = "case",
    ) -> tuple[Path, Path, Path, Path]:
        case_dir = self.tmp / subdir
        case_dir.mkdir(parents=True, exist_ok=True)
        tar_path = case_dir / self.ASSET_NAME
        digest = build_tar(tar_path, specs)
        manifest, sig = self.write_signed_manifest(
            f"{digest}  {self.ASSET_NAME}\n",
            subdir=subdir,
        )
        dest = case_dir / "extracted"
        return tar_path, manifest, sig, dest

    def _run_extract(
        self,
        tar_path: Path,
        manifest: Path,
        sig: Path,
        dest: Path | str,
        extra_args: list[str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        gpg = get_gpg_fixture()
        args = [
            "verify-and-extract-repo",
            "--tarball",
            str(tar_path),
            "--asset-name",
            self.ASSET_NAME,
            "--manifest",
            str(manifest),
            "--sig",
            str(sig),
            "--key",
            str(gpg.prod_pub),
            "--fingerprint",
            gpg.prod_fpr,
            "--dest",
            str(dest),
        ]
        if extra_args:
            args.extend(extra_args)
        return run_verifier(args)

    def test_positive_flat_layout_extracts_and_prints_dest(self) -> None:
        repomd = b"<repomd>flat</repomd>\n"
        rpm = b"fake-rpm-flat"
        tar_path, manifest, sig, dest = self._prepare_signed_tar(
            [
                dir_member("./repodata"),
                file_member("./repodata/repomd.xml", repomd),
                file_member("./pkg.rpm", rpm),
            ],
            subdir="flat",
        )
        proc = self._run_extract(tar_path, manifest, sig, dest)
        self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr!r}")
        self.assertEqual(proc.stdout.strip(), os.path.abspath(dest))
        self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o700)
        self.assertEqual((dest / "repodata" / "repomd.xml").read_bytes(), repomd)
        self.assertEqual((dest / "pkg.rpm").read_bytes(), rpm)

    def test_positive_flat_layout_with_dot_root_entry_extracts(self) -> None:
        repomd = b"<repomd>flat-dot-root</repomd>\n"
        rpm = b"fake-rpm-flat-dot-root"
        tar_path, manifest, sig, dest = self._prepare_signed_tar(
            [
                dir_member("./"),
                dir_member("./repodata/"),
                file_member("./repodata/repomd.xml", repomd),
                file_member("./pkg.rpm", rpm),
            ],
            subdir="flat_dot_root",
        )
        proc = self._run_extract(tar_path, manifest, sig, dest)
        self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr!r}")
        self.assertEqual(proc.stdout.strip(), os.path.abspath(dest))
        self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o700)
        self.assertEqual((dest / "repodata" / "repomd.xml").read_bytes(), repomd)
        self.assertEqual((dest / "pkg.rpm").read_bytes(), rpm)

    def test_positive_repo_subdir_layout_normalizes_path(self) -> None:
        repomd = b"<repomd>nested</repomd>\n"
        rpm = b"fake-rpm-nested"
        tar_path, manifest, sig, dest = self._prepare_signed_tar(
            [
                dir_member("repo"),
                dir_member("repo/repodata"),
                file_member("repo/repodata/repomd.xml", repomd),
                file_member("repo/pkg.rpm", rpm),
            ],
            subdir="nested",
        )
        proc = self._run_extract(tar_path, manifest, sig, dest)
        self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr!r}")
        self.assertEqual(proc.stdout.strip(), os.path.abspath(dest / "repo"))
        self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o700)
        self.assertEqual((dest / "repo" / "repodata" / "repomd.xml").read_bytes(), repomd)
        self.assertEqual((dest / "repo" / "pkg.rpm").read_bytes(), rpm)

    def test_tampered_tarball_fails_before_creating_dest_n3(self) -> None:
        tar_path, manifest, sig, dest = self._prepare_signed_tar(
            [
                dir_member("repodata"),
                file_member("repodata/repomd.xml", b"<repomd/>"),
                file_member("pkg.rpm", b"rpm-bytes"),
            ],
            subdir="tampered",
        )
        # Flip one byte in the tarball after signing SHA256SUMS.
        raw = bytearray(tar_path.read_bytes())
        raw[-1] ^= 0xFF
        tar_path.write_bytes(bytes(raw))

        proc = self._run_extract(tar_path, manifest, sig, dest)
        self.assert_rejected(proc, r"digest|mismatch|sha-?256|checksum")
        self.assertFalse(dest.exists(), "--dest must not be created when tarball SHA-256 mismatches")

    def test_path_traversal_member_rejected_and_dest_cleaned_n5(self) -> None:
        tar_path, manifest, sig, dest = self._prepare_signed_tar(
            [
                dir_member("repodata"),
                file_member("repodata/repomd.xml", b"<repomd/>"),
                file_member("../escape", b"escaped"),
            ],
            subdir="traversal",
        )
        proc = self._run_extract(tar_path, manifest, sig, dest)
        self.assert_rejected(proc, r"unsafe\s+archive\s+path|traversal|\.\.")
        self.assertFalse(dest.exists(), "--dest must be cleaned up on traversal rejection")
        self.assertFalse((dest.parent / "escape").exists())

    def test_absolute_path_member_rejected_n5(self) -> None:
        tar_path, manifest, sig, dest = self._prepare_signed_tar(
            [
                dir_member("repodata"),
                file_member("repodata/repomd.xml", b"<repomd/>"),
                file_member("/tmp/evil", b"evil"),
            ],
            subdir="abspath",
        )
        proc = self._run_extract(tar_path, manifest, sig, dest)
        self.assert_rejected(proc, r"unsafe\s+archive\s+path|absolute|/tmp/evil")
        self.assertFalse(dest.exists())

    def test_symlink_member_rejected_n5(self) -> None:
        sym = tarfile.TarInfo("evil_link")
        sym.type = tarfile.SYMTYPE
        sym.linkname = "/etc/passwd"
        tar_path, manifest, sig, dest = self._prepare_signed_tar(
            [
                dir_member("repodata"),
                file_member("repodata/repomd.xml", b"<repomd/>"),
                (sym, None),
            ],
            subdir="symlink",
        )
        proc = self._run_extract(tar_path, manifest, sig, dest)
        self.assert_rejected(
            proc,
            r"unsupported\s+archive\s+member|symlink|regular|member\s+type|forbidden.*type",
        )
        self.assertFalse(dest.exists())

    def test_hardlink_member_rejected_n5(self) -> None:
        lnk = tarfile.TarInfo("evil_hardlink")
        lnk.type = tarfile.LNKTYPE
        lnk.linkname = "repodata/repomd.xml"
        tar_path, manifest, sig, dest = self._prepare_signed_tar(
            [
                dir_member("repodata"),
                file_member("repodata/repomd.xml", b"<repomd/>"),
                (lnk, None),
            ],
            subdir="hardlink",
        )
        proc = self._run_extract(tar_path, manifest, sig, dest)
        self.assert_rejected(
            proc,
            r"unsupported\s+archive\s+member|hardlink|link|regular|member\s+type|forbidden.*type",
        )
        self.assertFalse(dest.exists())

    def test_fifo_member_rejected_n5(self) -> None:
        fifo = tarfile.TarInfo("evil_fifo")
        fifo.type = tarfile.FIFOTYPE
        fifo.mode = 0o644
        tar_path, manifest, sig, dest = self._prepare_signed_tar(
            [
                dir_member("repodata"),
                file_member("repodata/repomd.xml", b"<repomd/>"),
                (fifo, None),
            ],
            subdir="fifo",
        )
        proc = self._run_extract(tar_path, manifest, sig, dest)
        self.assert_rejected(
            proc,
            r"unsupported\s+archive\s+member|fifo|special|regular|member\s+type|forbidden.*type",
        )
        self.assertFalse(dest.exists())

    def test_control_char_in_filename_rejected_n5(self) -> None:
        tar_path, manifest, sig, dest = self._prepare_signed_tar(
            [
                dir_member("repodata"),
                file_member("repodata/repomd.xml", b"<repomd/>"),
                file_member("evil\x07pkg.rpm", b"rpm"),
            ],
            subdir="ctrlchar",
        )
        proc = self._run_extract(tar_path, manifest, sig, dest)
        self.assert_rejected(proc, r"unsafe\s+archive\s+path|control|non-?printable|\\x07")
        self.assertFalse(dest.exists())

    def test_duplicate_tar_member_rejected_n5(self) -> None:
        tar_path, manifest, sig, dest = self._prepare_signed_tar(
            [
                dir_member("repodata"),
                file_member("repodata/repomd.xml", b"<repomd/>"),
                file_member("pkg.rpm", b"first"),
                file_member("./pkg.rpm", b"second"),
            ],
            subdir="dup",
        )
        proc = self._run_extract(tar_path, manifest, sig, dest)
        self.assert_rejected(proc, r"duplicate")
        self.assertFalse(dest.exists())

    def test_extra_top_level_dir_alongside_repo_rejected_n5(self) -> None:
        tar_path, manifest, sig, dest = self._prepare_signed_tar(
            [
                dir_member("repo"),
                dir_member("repo/repodata"),
                file_member("repo/repodata/repomd.xml", b"<repomd/>"),
                file_member("repo/pkg.rpm", b"rpm"),
                dir_member("extra"),
                file_member("extra/sneaky.txt", b"sneaky"),
            ],
            subdir="extra_top",
        )
        proc = self._run_extract(tar_path, manifest, sig, dest)
        self.assert_rejected(proc, r"layout|unexpected\s+top-?level|ambiguous|invalid\s+repository")
        self.assertFalse(dest.exists())

    def test_missing_repomd_xml_rejected(self) -> None:
        tar_path, manifest, sig, dest = self._prepare_signed_tar(
            [
                file_member("pkg.rpm", b"orphan-rpm"),
            ],
            subdir="no_repomd",
        )
        proc = self._run_extract(tar_path, manifest, sig, dest)
        self.assert_rejected(proc, r"layout|repomd\.xml|invalid\s+repository|missing")
        self.assertFalse(dest.exists())

    def test_member_count_exceeding_max_members_rejected(self) -> None:
        specs = [file_member("repodata/repomd.xml", b"<repomd/>")]
        specs.extend(file_member(f"pkg-{i}.rpm", b"rpm") for i in range(5))
        self.assertEqual(len(specs), 6)
        tar_path, manifest, sig, dest = self._prepare_signed_tar(specs, subdir="max_members")

        proc = self._run_extract(tar_path, manifest, sig, dest, extra_args=["--max-members", "5"])
        self.assert_rejected(proc, r"too\s+many.*member|member.*limit|max.?members|exceeds.*member")
        self.assertFalse(dest.exists())

    def test_total_bytes_exceeding_max_bytes_rejected(self) -> None:
        tar_path, manifest, sig, dest = self._prepare_signed_tar(
            [
                file_member("repodata/repomd.xml", b"<repomd/>"),
                file_member("big.rpm", b"A" * 2048),
            ],
            subdir="max_bytes",
        )
        proc = self._run_extract(tar_path, manifest, sig, dest, extra_args=["--max-bytes", "1024"])
        self.assert_rejected(proc, r"size\s+limit|exceeds.*(?:size|byte|limit)|max.?bytes|too\s+large")
        self.assertFalse(dest.exists())

    def test_existing_dest_directory_rejected(self) -> None:
        tar_path, manifest, sig, dest = self._prepare_signed_tar(
            [
                dir_member("repodata"),
                file_member("repodata/repomd.xml", b"<repomd/>"),
            ],
            subdir="existing_dest",
        )
        dest.mkdir(mode=0o700)
        proc = self._run_extract(tar_path, manifest, sig, dest)
        self.assert_rejected(proc, r"already\s+exists|exists|destination")

    def test_trailing_slash_dangling_symlink_dest_rejected(self) -> None:
        tar_path, manifest, sig, _ = self._prepare_signed_tar(
            [
                dir_member("repodata"),
                file_member("repodata/repomd.xml", b"<repomd/>"),
            ],
            subdir="dangling_symlink_dest",
        )
        case_dir = tar_path.parent
        target = case_dir / "target_nonexistent"
        link = case_dir / "out"
        link.symlink_to("target_nonexistent")
        self.assertTrue(link.is_symlink())
        self.assertFalse(target.exists())

        proc = self._run_extract(tar_path, manifest, sig, f"{link}/")
        self.assert_rejected(
            proc,
            r"already\s+exists|symlink|exists|destination",
            msg="trailing-slash dangling symlink --dest",
        )
        self.assertFalse(
            target.exists(),
            "dangling symlink target must not be created when --dest has a trailing slash",
        )

    def test_setuid_mode_member_rejected(self) -> None:
        tar_path, manifest, sig, dest = self._prepare_signed_tar(
            [
                dir_member("repodata"),
                file_member("repodata/repomd.xml", b"<repomd/>"),
                file_member("suid.rpm", b"rpm", mode=0o4755),
            ],
            subdir="suid",
        )
        proc = self._run_extract(tar_path, manifest, sig, dest)
        self.assert_rejected(
            proc,
            r"unsafe\s+archive\s+metadata|setuid|special\s+mode|mode\s+bits|permission|suid",
        )
        self.assertFalse(dest.exists())

    def test_setgid_mode_member_rejected(self) -> None:
        tar_path, manifest, sig, dest = self._prepare_signed_tar(
            [
                dir_member("repodata"),
                file_member("repodata/repomd.xml", b"<repomd/>"),
                file_member("sgid.rpm", b"rpm", mode=0o2644),
            ],
            subdir="sgid",
        )
        proc = self._run_extract(tar_path, manifest, sig, dest)
        self.assert_rejected(
            proc,
            r"unsafe\s+archive\s+metadata|setgid|special\s+mode|mode\s+bits|permission|sgid",
        )
        self.assertFalse(dest.exists())

    def test_sticky_mode_member_rejected(self) -> None:
        tar_path, manifest, sig, dest = self._prepare_signed_tar(
            [
                dir_member("repodata", mode=0o1755),
                file_member("repodata/repomd.xml", b"<repomd/>"),
                file_member("pkg.rpm", b"rpm"),
            ],
            subdir="sticky",
        )
        proc = self._run_extract(tar_path, manifest, sig, dest)
        self.assert_rejected(
            proc,
            r"unsafe\s+archive\s+metadata|sticky|special\s+mode|mode\s+bits|permission",
        )
        self.assertFalse(dest.exists())

    def test_dual_flat_and_repo_layout_rejected_m3(self) -> None:
        tar_path, manifest, sig, dest = self._prepare_signed_tar(
            [
                dir_member("repodata"),
                file_member("repodata/repomd.xml", b"<repomd>flat</repomd>\n"),
                file_member("pkg-flat.rpm", b"flat-rpm"),
                dir_member("repo"),
                dir_member("repo/repodata"),
                file_member("repo/repodata/repomd.xml", b"<repomd>nested</repomd>\n"),
                file_member("repo/pkg-nested.rpm", b"nested-rpm"),
            ],
            subdir="dual_layout",
        )
        proc = self._run_extract(tar_path, manifest, sig, dest)
        self.assert_rejected(proc, r"ambiguous|layout|both|dual|invalid\s+repository")
        self.assertFalse(dest.exists(), "--dest must be cleaned up on ambiguous layout rejection")

    def test_sparse_or_conttype_tar_member_rejected_m3(self) -> None:
        cases = (
            ("CONTTYPE", tarfile.CONTTYPE),
            ("GNUTYPE_SPARSE", tarfile.GNUTYPE_SPARSE),
        )
        for label, member_type in cases:
            with self.subTest(member_type=label):
                special = tarfile.TarInfo("special.rpm")
                special.type = member_type
                special.mode = 0o644
                payload = b"special-member-payload"
                special.size = len(payload)
                tar_path, manifest, sig, dest = self._prepare_signed_tar(
                    [
                        dir_member("repodata"),
                        file_member("repodata/repomd.xml", b"<repomd/>"),
                        (special, payload),
                    ],
                    subdir=f"special_{label.lower()}",
                )
                proc = self._run_extract(tar_path, manifest, sig, dest)
                self.assert_rejected(
                    proc,
                    r"sparse|conttype|contiguous|unsupported\s+archive\s+member|"
                    r"member\s+type|regular|not\s+a\s+regular",
                    msg=label,
                )
                self.assertFalse(dest.exists(), f"--dest must be cleaned up for {label}")


# ---------------------------------------------------------------------------
# 5. ISO parity & signature verification (verify-iso-parity)
# ---------------------------------------------------------------------------
class TestVerifyIsoParity(VerifierTestCase):
    ISO_NAME = "AvalonOS-netinst-x86_64.iso"

    def _prepare_iso_fixture(self, subdir: str = "iso") -> dict[str, Path | str]:
        gpg = get_gpg_fixture()
        base = self.tmp / subdir
        pub_dir = base / "published"
        out_dir = base / "out"
        pub_dir.mkdir(parents=True, exist_ok=True)
        out_dir.mkdir(parents=True, exist_ok=True)

        payload = b"AvalonOS-reproducible-iso-fixture-payload-0.4.6\n" * 64
        digest = sha256_bytes(payload)

        published_iso = pub_dir / self.ISO_NAME
        published_iso.write_bytes(payload)
        published_sha = pub_dir / f"{self.ISO_NAME}.sha256"
        published_sha.write_text(f"{digest}  {self.ISO_NAME}\n", encoding="utf-8")
        published_asc = pub_dir / f"{self.ISO_NAME}.asc"
        gpg.detach_sign(published_iso, published_asc, signer_fpr=gpg.prod_fpr)

        rebuilt_iso = out_dir / self.ISO_NAME
        rebuilt_iso.write_bytes(payload)
        rebuilt_sha = out_dir / f"{self.ISO_NAME}.sha256"
        rebuilt_sha.write_text(f"{digest}  {self.ISO_NAME}\n", encoding="utf-8")

        manifest, sig = self.write_signed_manifest(
            f"{digest}  {self.ISO_NAME}\n",
            subdir=f"{subdir}/published",
        )
        return {
            "digest": digest,
            "published_iso": published_iso,
            "published_sha": published_sha,
            "published_asc": published_asc,
            "rebuilt_iso": rebuilt_iso,
            "rebuilt_sha": rebuilt_sha,
            "manifest": manifest,
            "sig": sig,
        }

    def _run_parity(
        self,
        fx: dict[str, Path | str],
        *,
        include_published_asc: bool = True,
        timeout: float | None = None,
    ) -> subprocess.CompletedProcess[str]:
        gpg = get_gpg_fixture()
        args = [
            "verify-iso-parity",
            "--iso-name",
            self.ISO_NAME,
            "--published-iso",
            str(fx["published_iso"]),
            "--published-sha256",
            str(fx["published_sha"]),
            "--rebuilt-iso",
            str(fx["rebuilt_iso"]),
            "--rebuilt-sha256",
            str(fx["rebuilt_sha"]),
            "--manifest",
            str(fx["manifest"]),
            "--sig",
            str(fx["sig"]),
            "--key",
            str(gpg.prod_pub),
            "--fingerprint",
            gpg.prod_fpr,
        ]
        if include_published_asc:
            args.extend(["--published-asc", str(fx["published_asc"])])
        return run_verifier(args, timeout=timeout)

    def test_positive_all_five_digests_and_signatures_match(self) -> None:
        fx = self._prepare_iso_fixture("parity_ok")
        proc = self._run_parity(fx)
        self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr!r}")
        self.assertEqual(proc.stdout.strip(), fx["digest"])

    def test_published_iso_atime_invariance_with_asc(self) -> None:
        fx = self._prepare_iso_fixture("parity_atime_invariance")
        pub_iso = fx["published_iso"]
        assert isinstance(pub_iso, Path)

        st_before = pub_iso.stat()
        new_atime_ns = max(0, st_before.st_mtime_ns - 2 * 86_400 * 1_000_000_000)
        os.utime(pub_iso, ns=(new_atime_ns, st_before.st_mtime_ns))

        st_after = pub_iso.stat()
        self.assertEqual(st_after.st_mtime_ns, st_before.st_mtime_ns)
        self.assertNotEqual(st_after.st_atime_ns, st_before.st_atime_ns)

        proc = self._run_parity(fx, include_published_asc=True)
        self.assertEqual(
            proc.returncode,
            0,
            f"verify-iso-parity must succeed when only published_iso st_atime changes; "
            f"stderr={proc.stderr!r}",
        )
        self.assertEqual(proc.stdout.strip(), fx["digest"])

    def test_positive_omitted_published_asc_succeeds(self) -> None:
        fx = self._prepare_iso_fixture("parity_no_asc")
        pub_asc = fx["published_asc"]
        assert isinstance(pub_asc, Path)
        pub_asc.unlink()
        proc = self._run_parity(fx, include_published_asc=False)
        self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr!r}")
        self.assertEqual(proc.stdout.strip(), fx["digest"])

    def test_explicit_missing_or_empty_published_asc_fails_closed(self) -> None:
        fx = self._prepare_iso_fixture("parity_bad_asc")
        pub_asc = fx["published_asc"]
        assert isinstance(pub_asc, Path)

        missing_asc = pub_asc.parent / "nonexistent.iso.asc"
        empty_asc = pub_asc.parent / "empty.iso.asc"
        empty_asc.write_bytes(b"")

        cases = (
            ("nonexistent", missing_asc, r"no\s+such\s+file|not\s+found|missing|signature|does\s+not\s+exist"),
            ("empty", empty_asc, r"empty|signature|missing|no\s+signed"),
        )
        for label, asc_path, pattern in cases:
            with self.subTest(case=label):
                case_fx = dict(fx)
                case_fx["published_asc"] = asc_path
                proc = self._run_parity(case_fx, include_published_asc=True)
                self.assert_rejected(proc, pattern, msg=f"{label} --published-asc")

    def test_rebuilt_iso_differs_by_one_byte_fails_with_digests_n8(self) -> None:
        for sync_rebuilt_sha in (True, False):
            with self.subTest(sync_rebuilt_sha=sync_rebuilt_sha):
                fx = self._prepare_iso_fixture(f"n8_{sync_rebuilt_sha}")
                rebuilt_iso = fx["rebuilt_iso"]
                assert isinstance(rebuilt_iso, Path)
                data = bytearray(rebuilt_iso.read_bytes())
                data[0] ^= 0x01
                rebuilt_iso.write_bytes(bytes(data))
                actual_rebuilt = sha256_bytes(bytes(data))
                if sync_rebuilt_sha:
                    rebuilt_sha = fx["rebuilt_sha"]
                    assert isinstance(rebuilt_sha, Path)
                    rebuilt_sha.write_text(
                        f"{actual_rebuilt}  {self.ISO_NAME}\n", encoding="utf-8"
                    )

                proc = self._run_parity(fx)
                self.assert_rejected(
                    proc,
                    r"mismatch|digest",
                    msg=f"sync_rebuilt_sha={sync_rebuilt_sha}",
                )
                self.assertIn(str(fx["digest"]), proc.stderr)
                self.assertIn(actual_rebuilt, proc.stderr)

    def test_published_iso_tampered_vs_signed_manifest_rejected(self) -> None:
        fx = self._prepare_iso_fixture("pub_tampered")
        pub_iso = fx["published_iso"]
        assert isinstance(pub_iso, Path)
        data = bytearray(pub_iso.read_bytes())
        data[-1] ^= 0x01
        pub_iso.write_bytes(bytes(data))

        proc = self._run_parity(fx)
        self.assert_rejected(proc, r"mismatch|digest")

    def test_published_sha256_disagrees_rejected(self) -> None:
        fx = self._prepare_iso_fixture("pub_sha_bad")
        pub_sha = fx["published_sha"]
        assert isinstance(pub_sha, Path)
        pub_sha.write_text(f"{'0' * 64}  {self.ISO_NAME}\n", encoding="utf-8")

        proc = self._run_parity(fx)
        self.assert_rejected(proc, r"mismatch|digest")

    def test_rebuilt_sha256_disagrees_rejected(self) -> None:
        fx = self._prepare_iso_fixture("rebuilt_sha_bad")
        rebuilt_sha = fx["rebuilt_sha"]
        assert isinstance(rebuilt_sha, Path)
        rebuilt_sha.write_text(f"{'f' * 64}  {self.ISO_NAME}\n", encoding="utf-8")

        proc = self._run_parity(fx)
        self.assert_rejected(proc, r"mismatch|digest")

    def test_iso_asc_signed_by_rogue_key_rejected(self) -> None:
        gpg = get_gpg_fixture()
        fx = self._prepare_iso_fixture("iso_rogue_asc")
        pub_iso = fx["published_iso"]
        pub_asc = fx["published_asc"]
        assert isinstance(pub_iso, Path) and isinstance(pub_asc, Path)
        gpg.detach_sign(pub_iso, pub_asc, signer_fpr=gpg.rogue_fpr)

        proc = self._run_parity(fx)
        self.assert_rejected(proc, r"signature|no_pubkey|fingerprint|validsig|verif")

    def test_symlink_input_rejected_m1(self) -> None:
        gpg = get_gpg_fixture()
        symlink_err_pat = (
            r"symlink|symbolic\s+link|eloop|nofollow|not\s+a\s+regular|regular\s+file"
        )

        with self.subTest(input_arg="--manifest"):
            h1 = sha256_bytes(b"iso-content")
            manifest, sig = self.write_signed_manifest(
                f"{h1}  {self.ISO_NAME}\n",
                subdir="symlink_manifest",
            )
            manifest_link = manifest.parent / "SHA256SUMS.symlink"
            manifest_link.symlink_to(manifest)
            proc = run_verifier(
                [
                    "verify-manifest",
                    "--manifest",
                    str(manifest_link),
                    "--sig",
                    str(sig),
                    "--key",
                    str(gpg.prod_pub),
                    "--fingerprint",
                    gpg.prod_fpr,
                ]
            )
            self.assert_rejected(proc, symlink_err_pat, msg="symlink --manifest")

        with self.subTest(input_arg="--tarball"):
            case_dir = self.tmp / "symlink_tarball"
            case_dir.mkdir(parents=True, exist_ok=True)
            asset_name = "avalonos-0.4.6-signed-repo.tar"
            tar_path = case_dir / asset_name
            digest = build_tar(
                tar_path,
                [
                    dir_member("repodata"),
                    file_member("repodata/repomd.xml", b"<repomd/>"),
                    file_member("pkg.rpm", b"rpm"),
                ],
            )
            manifest, sig = self.write_signed_manifest(
                f"{digest}  {asset_name}\n",
                subdir="symlink_tarball",
            )
            tar_link = case_dir / "repo.tar.symlink"
            tar_link.symlink_to(tar_path)
            dest = case_dir / "extracted"
            proc = run_verifier(
                [
                    "verify-and-extract-repo",
                    "--tarball",
                    str(tar_link),
                    "--asset-name",
                    asset_name,
                    "--manifest",
                    str(manifest),
                    "--sig",
                    str(sig),
                    "--key",
                    str(gpg.prod_pub),
                    "--fingerprint",
                    gpg.prod_fpr,
                    "--dest",
                    str(dest),
                ]
            )
            self.assert_rejected(proc, symlink_err_pat, msg="symlink --tarball")
            self.assertFalse(dest.exists(), "--dest must not be created for symlink --tarball")

        with self.subTest(input_arg="--published-iso"):
            fx = self._prepare_iso_fixture("symlink_published_iso")
            pub_iso = fx["published_iso"]
            assert isinstance(pub_iso, Path)
            iso_link = pub_iso.parent / "published.iso.symlink"
            iso_link.symlink_to(pub_iso)
            case_fx = dict(fx)
            case_fx["published_iso"] = iso_link
            proc = self._run_parity(case_fx)
            self.assert_rejected(proc, symlink_err_pat, msg="symlink --published-iso")

    def test_fifo_input_rejected_without_hanging_n4(self) -> None:
        gpg = get_gpg_fixture()

        with self.subTest(input_arg="--manifest"):
            h1 = sha256_bytes(b"iso-content")
            manifest, sig = self.write_signed_manifest(
                f"{h1}  {self.ISO_NAME}\n",
                subdir="fifo_manifest",
            )
            manifest_fifo = manifest.parent / "SHA256SUMS.fifo"
            os.mkfifo(manifest_fifo)
            self.assertTrue(stat.S_ISFIFO(manifest_fifo.stat().st_mode))
            try:
                proc = run_verifier(
                    [
                        "verify-manifest",
                        "--manifest",
                        str(manifest_fifo),
                        "--sig",
                        str(sig),
                        "--key",
                        str(gpg.prod_pub),
                        "--fingerprint",
                        gpg.prod_fpr,
                    ],
                    timeout=5,
                )
            except subprocess.TimeoutExpired:
                self.fail("verify-manifest hung on FIFO --manifest input (missing O_NONBLOCK?)")
            self.assert_rejected(
                proc,
                r"regular\s+file",
                msg="FIFO --manifest must fail closed immediately without hanging",
            )

        with self.subTest(input_arg="--published-iso"):
            fx = self._prepare_iso_fixture("fifo_published_iso")
            pub_iso = fx["published_iso"]
            assert isinstance(pub_iso, Path)
            iso_fifo = pub_iso.parent / "published.iso.fifo"
            os.mkfifo(iso_fifo)
            self.assertTrue(stat.S_ISFIFO(iso_fifo.stat().st_mode))
            case_fx = dict(fx)
            case_fx["published_iso"] = iso_fifo
            try:
                proc = self._run_parity(case_fx, timeout=5)
            except subprocess.TimeoutExpired:
                self.fail(
                    "verify-iso-parity hung on FIFO --published-iso input (missing O_NONBLOCK?)"
                )
            self.assert_rejected(
                proc,
                r"regular\s+file",
                msg="FIFO --published-iso must fail closed immediately without hanging",
            )

    def test_same_inode_hardlink_iso_rejected_m1(self) -> None:
        fx = self._prepare_iso_fixture("same_inode_iso")
        pub_iso = fx["published_iso"]
        rebuilt_iso = fx["rebuilt_iso"]
        assert isinstance(pub_iso, Path) and isinstance(rebuilt_iso, Path)
        rebuilt_iso.unlink()
        os.link(pub_iso, rebuilt_iso)
        self.assertTrue(os.path.samefile(pub_iso, rebuilt_iso))

        proc = self._run_parity(fx)
        self.assert_rejected(
            proc,
            r"same\s+file|same.?inode|inode|hardlink|identical\s+file|distinct",
        )


# ---------------------------------------------------------------------------
# 6. Safe upstream.env parsing (parse-upstream-env, QA-CI-H1) & CLI hardening (QA-CI-L1)
# ---------------------------------------------------------------------------
class TestParseUpstreamEnv(VerifierTestCase):
    VALID_ISO = "Fedora-Everything-netinst-x86_64-44-1.7.iso"
    VALID_SHA256 = "bd285201494dd0ba09b54d05ac707de1401668b8512a573edb5922dcf9d7067e"

    def _write_env(self, content: str | bytes, name: str = "upstream.env") -> Path:
        path = self.tmp / name
        if isinstance(content, str):
            path.write_text(content, encoding="utf-8")
        else:
            path.write_bytes(content)
        return path

    def test_real_repo_upstream_env_parses_cleanly(self) -> None:
        repo_env = REPO_ROOT / "upstream.env"
        self.assertTrue(repo_env.is_file(), f"missing repository upstream.env: {repo_env}")
        proc = run_verifier(["parse-upstream-env", "--path", str(repo_env)])
        self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr!r}")
        self.assertEqual(
            proc.stdout,
            "iso=Fedora-Everything-netinst-x86_64-44-1.7.iso\n"
            "sha256=bd285201494dd0ba09b54d05ac707de1401668b8512a573edb5922dcf9d7067e\n",
        )

    def test_minimal_valid_upstream_env_passes(self) -> None:
        env_file = self._write_env(
            "# Minimal upstream.env fixture\n"
            "\n"
            f"UPSTREAM_ISO={self.VALID_ISO}\n"
            "# Digest of upstream ISO\n"
            f"UPSTREAM_SHA256={self.VALID_SHA256}\n"
            "\n"
        )
        proc = run_verifier(["parse-upstream-env", "--path", str(env_file)])
        self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr!r}")
        self.assertEqual(
            proc.stdout,
            f"iso={self.VALID_ISO}\nsha256={self.VALID_SHA256}\n",
        )

    def test_shell_injection_rejected(self) -> None:
        cases = {
            "command_substitution": (
                f"UPSTREAM_ISO=$(id).iso\nUPSTREAM_SHA256={self.VALID_SHA256}\n"
            ),
            "backticks": (
                f"UPSTREAM_ISO=`id`.iso\nUPSTREAM_SHA256={self.VALID_SHA256}\n"
            ),
            "semicolon_injection": (
                f"UPSTREAM_ISO=a.iso; id\nUPSTREAM_SHA256={self.VALID_SHA256}\n"
            ),
            "pipe_injection": (
                f"UPSTREAM_ISO=a.iso | id\nUPSTREAM_SHA256={self.VALID_SHA256}\n"
            ),
            "urls_and_command_injection": (
                f"UPSTREAM_ISO={self.VALID_ISO}\n"
                f"UPSTREAM_SHA256={self.VALID_SHA256}\n"
                'UPSTREAM_URLS="https://x.test" && id\n'
            ),
        }
        pattern = (
            r"invalid\s+(?:upstream(?:\.env)?\s+line|line|value|iso|asset\s+name|filename|"
            r"file\s+name|url|urls|upstream_iso|upstream_urls|assignment|syntax|char)|"
            r"malformed|shell|metachar|substitut|forbidden|unsafe|unexpected|unquoted|quote"
        )
        for label, payload in cases.items():
            with self.subTest(case=label):
                env_file = self._write_env(payload, name=f"inject_{label}.env")
                proc = run_verifier(["parse-upstream-env", "--path", str(env_file)])
                self.assert_rejected(proc, pattern, msg=label)

    def test_cr_nul_and_control_chars_rejected(self) -> None:
        sha_b = self.VALID_SHA256.encode("ascii")
        iso_b = self.VALID_ISO.encode("ascii")
        cases = {
            "crlf": b"UPSTREAM_ISO=" + iso_b + b"\r\nUPSTREAM_SHA256=" + sha_b + b"\r\n",
            "bare_cr": b"UPSTREAM_ISO=" + iso_b + b"\rUPSTREAM_SHA256=" + sha_b + b"\n",
            "nul_byte": b"UPSTREAM_ISO=" + iso_b + b"\x00\nUPSTREAM_SHA256=" + sha_b + b"\n",
            "bel_x07": b"UPSTREAM_ISO=" + iso_b + b"\x07\nUPSTREAM_SHA256=" + sha_b + b"\n",
            "vt_x0b": b"UPSTREAM_ISO=" + iso_b + b"\x0b\nUPSTREAM_SHA256=" + sha_b + b"\n",
            "esc_x1b": b"# header\x1b[31m\nUPSTREAM_ISO=" + iso_b + b"\nUPSTREAM_SHA256=" + sha_b + b"\n",
            "del_x7f": b"UPSTREAM_ISO=" + iso_b + b"\x7f\nUPSTREAM_SHA256=" + sha_b + b"\n",
        }
        pattern = (
            r"control|nul(?:l)?|carriage|crlf|line\s+ending|non-?printable|unsafe|forbidden|"
            r"invalid\s+(?:upstream(?:\.env)?|line|byte|char|value|iso|asset\s+name|upstream_iso)"
        )
        for label, payload in cases.items():
            with self.subTest(case=label):
                env_file = self._write_env(payload, name=f"ctrl_{label}.env")
                proc = run_verifier(["parse-upstream-env", "--path", str(env_file)])
                self.assert_rejected(proc, pattern, msg=label)

    def test_bad_upstream_iso_filenames_rejected(self) -> None:
        bad_isos = (
            "../foo.iso",
            "/etc/passwd",
            "sub/foo.iso",
            "foo..bar.iso",
            "not-an-iso.tar",
        )
        pattern = (
            r"invalid\s+(?:upstream[\s_]iso|iso|asset\s+name|filename|file\s+name|name|value|"
            r"upstream(?:\.env)?\s+line|line)|traversal|path|must\s+end\s+with\s+['\"]?\.iso|"
            r"\.iso|extension|unsafe"
        )
        for idx, bad_iso in enumerate(bad_isos):
            with self.subTest(upstream_iso=bad_iso):
                env_file = self._write_env(
                    f"UPSTREAM_ISO={bad_iso}\nUPSTREAM_SHA256={self.VALID_SHA256}\n",
                    name=f"bad_iso_{idx}.env",
                )
                proc = run_verifier(["parse-upstream-env", "--path", str(env_file)])
                self.assert_rejected(proc, pattern, msg=f"UPSTREAM_ISO={bad_iso!r}")

    def test_bad_upstream_sha256_rejected(self) -> None:
        cases = {
            "too_short_63": self.VALID_SHA256[:-1],
            "too_long_65": self.VALID_SHA256 + "a",
            "empty": "",
            "uppercase_hex": self.VALID_SHA256.upper(),
            "mixed_case_hex": "B" + self.VALID_SHA256[1:],
            "non_hex_chars": "g" * 64,
        }
        pattern = (
            r"invalid\s+(?:upstream_sha256|sha-?256|digest|hash|hex|checksum|value|"
            r"upstream(?:\.env)?\s+line|line)|sha-?256|digest|hex|64|lowercase|malformed|empty"
        )
        for label, bad_sha in cases.items():
            with self.subTest(case=label):
                env_file = self._write_env(
                    f"UPSTREAM_ISO={self.VALID_ISO}\nUPSTREAM_SHA256={bad_sha}\n",
                    name=f"bad_sha_{label}.env",
                )
                proc = run_verifier(["parse-upstream-env", "--path", str(env_file)])
                self.assert_rejected(proc, pattern, msg=label)

    def test_unknown_duplicate_missing_and_export_rejected(self) -> None:
        cases = {
            "unknown_key": (
                f"UPSTREAM_ISO={self.VALID_ISO}\n"
                f"UPSTREAM_SHA256={self.VALID_SHA256}\n"
                "EVIL_KEY=1\n",
                r"unknown\s+(?:upstream\s+)?key|unexpected\s+key|unsupported\s+key|disallowed\s+key|"
                r"unrecognized\s+key|forbidden\s+key|invalid\s+key|not\s+allowed|"
                r"unknown\s+variable|unexpected\s+variable|evil_key",
            ),
            "duplicate_upstream_iso": (
                f"UPSTREAM_ISO={self.VALID_ISO}\n"
                f"UPSTREAM_ISO={self.VALID_ISO}\n"
                f"UPSTREAM_SHA256={self.VALID_SHA256}\n",
                r"duplicate|repeated|defined\s+more\s+than\s+once|already\s+(?:defined|set|seen)",
            ),
            "duplicate_upstream_sha256": (
                f"UPSTREAM_ISO={self.VALID_ISO}\n"
                f"UPSTREAM_SHA256={self.VALID_SHA256}\n"
                f"UPSTREAM_SHA256={self.VALID_SHA256}\n",
                r"duplicate|repeated|defined\s+more\s+than\s+once|already\s+(?:defined|set|seen)",
            ),
            "missing_upstream_iso": (
                f"UPSTREAM_SHA256={self.VALID_SHA256}\n",
                r"missing|required|upstream_iso",
            ),
            "missing_upstream_sha256": (
                f"UPSTREAM_ISO={self.VALID_ISO}\n",
                r"missing|required|upstream_sha256",
            ),
            "export_shell_syntax": (
                f"export UPSTREAM_ISO={self.VALID_ISO}\n"
                f"UPSTREAM_SHA256={self.VALID_SHA256}\n",
                r"invalid\s+(?:upstream(?:\.env|\s+environment)?\s+line|line|key|syntax|assignment)|"
                r"export|shell|malformed|unknown\s+key|unexpected",
            ),
        }
        for label, (payload, pattern) in cases.items():
            with self.subTest(case=label):
                env_file = self._write_env(payload, name=f"schema_{label}.env")
                proc = run_verifier(["parse-upstream-env", "--path", str(env_file)])
                self.assert_rejected(proc, pattern, msg=label)

    def test_symlink_upstream_env_rejected(self) -> None:
        real_env = self._write_env(
            f"UPSTREAM_ISO={self.VALID_ISO}\nUPSTREAM_SHA256={self.VALID_SHA256}\n",
            name="real_upstream.env",
        )
        link_env = self.tmp / "upstream.env.symlink"
        link_env.symlink_to(real_env)
        self.assertTrue(link_env.is_symlink())

        proc = run_verifier(["parse-upstream-env", "--path", str(link_env)])
        self.assert_rejected(
            proc,
            r"symlink|symbolic\s+link|eloop|nofollow|not\s+a\s+regular|regular\s+file",
            msg="symlink upstream.env must be rejected via O_NOFOLLOW",
        )

    def test_fifo_upstream_env_rejected_without_hanging(self) -> None:
        fifo_env = self.tmp / "upstream.env.fifo"
        os.mkfifo(fifo_env)
        self.assertTrue(stat.S_ISFIFO(fifo_env.stat().st_mode))
        try:
            proc = run_verifier(
                ["parse-upstream-env", "--path", str(fifo_env)],
                timeout=5,
            )
        except subprocess.TimeoutExpired:
            self.fail("parse-upstream-env hung on FIFO input (missing O_NONBLOCK?)")
        self.assert_rejected(
            proc,
            r"regular\s+file|fifo|not\s+a\s+regular",
            msg="FIFO upstream.env must fail closed immediately without hanging",
        )

    def test_oversized_upstream_env_rejected(self) -> None:
        padding = ("# " + ("a" * 77) + "\n") * 220  # 220 * 80 = 17,600 bytes (> 16 KiB)
        env_file = self._write_env(
            padding
            + f"UPSTREAM_ISO={self.VALID_ISO}\n"
            + f"UPSTREAM_SHA256={self.VALID_SHA256}\n",
            name="oversized.env",
        )
        self.assertGreater(env_file.stat().st_size, 16384)

        proc = run_verifier(["parse-upstream-env", "--path", str(env_file)])
        self.assert_rejected(
            proc,
            r"exceeds\s+size\s+limit|size\s+limit|too\s+large|max.?bytes|oversized|16\s*kib|16384",
            msg="upstream.env exceeding 16 KiB must be rejected",
        )


class TestCliAllowAbbrevDisabled(VerifierTestCase):
    def test_abbreviated_options_rejected_l1(self) -> None:
        assets = self.tmp / "assets.txt"
        assets.write_text("avalonos-0.4.6-signed-repo.tar\n", encoding="utf-8")
        repo_env = REPO_ROOT / "upstream.env"
        self.assertTrue(repo_env.is_file(), f"missing repository upstream.env: {repo_env}")

        cases = (
            (
                "select_repo_asset_abbreviated_tag",
                ["select-repo-asset", "--ta", "v0.4.6", "--assets-file", str(assets)],
            ),
            (
                "select_repo_asset_abbreviated_assets_file",
                ["select-repo-asset", "--tag", "v0.4.6", "--assets", str(assets)],
            ),
            (
                "parse_upstream_env_abbreviated_path",
                ["parse-upstream-env", "--pa", str(repo_env)],
            ),
        )
        for label, argv in cases:
            with self.subTest(case=label):
                proc = run_verifier(argv)
                self.assert_rejected(
                    proc,
                    r"unrecognized\s+(?:arguments?|options?)|arguments?\s+(?:are|is)\s+required|"
                    r"unknown\s+(?:arguments?|options?)",
                    msg=f"{label} must fail closed when allow_abbrev=False",
                )


# ---------------------------------------------------------------------------
# 7. Static security contract checks on .github/workflows/release.yml
# ---------------------------------------------------------------------------
def _strip_yaml_comment(line: str) -> str:
    """Strip an unquoted YAML comment (starting with `#` at SOL or after whitespace)."""
    in_single = False
    in_double = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if ch == "'" and not in_double:
            if in_single and i + 1 < n and line[i + 1] == "'":
                i += 2
                continue
            in_single = not in_single
        elif ch == '"' and not in_single:
            if in_double and ch == '"':
                in_double = False
            elif not in_double:
                in_double = True
        elif ch == "\\" and in_double:
            i += 2
            continue
        elif ch == "#" and not in_single and not in_double:
            if i == 0 or line[i - 1] in (" ", "\t"):
                return line[:i].rstrip()
        i += 1
    return line.rstrip()


def _indent_of(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _extract_yaml_block(lines: list[str], start_idx: int, key_indent: int) -> list[str]:
    """Return lines strictly more indented than key_indent starting after start_idx."""
    block: list[str] = []
    for line in lines[start_idx + 1 :]:
        if not line.strip():
            block.append(line)
            continue
        stripped_no_comment = _strip_yaml_comment(line)
        if not stripped_no_comment.strip():
            # Keep comment-only lines only if indented inside the block.
            if _indent_of(line) > key_indent:
                block.append(line)
                continue
            break
        if _indent_of(line) <= key_indent:
            break
        block.append(line)
    return block


def _extract_run_blocks(lines: list[str]) -> list[tuple[int, int, str]]:
    """Extract all step `run:` block bodies as (start_line, end_line, raw_body)."""
    blocks: list[tuple[int, int, str]] = []
    i = 0
    n = len(lines)
    while i < n:
        line = lines[i]
        code = _strip_yaml_comment(line)
        m = re.match(r"^(?P<prefix>\s*(?:-\s+)?)(?P<key>run)\s*:\s*(?P<rest>.*)$", code)
        if not m:
            i += 1
            continue
        key_col = m.start("key")
        rest = m.group("rest").strip()
        if re.fullmatch(r"[|>][+-]?[0-9]*", rest):
            # Block scalar: include EVERY raw line (even `#` lines) until indent <= key_col.
            body_lines: list[str] = []
            j = i + 1
            while j < n:
                nxt = lines[j]
                if not nxt.strip():
                    body_lines.append(nxt)
                    j += 1
                    continue
                if _indent_of(nxt) <= key_col:
                    break
                body_lines.append(nxt)
                j += 1
            blocks.append((i + 1, j, "\n".join(body_lines)))
            i = j
            continue
        if rest:
            # Inline single-line `run: <command>`
            blocks.append((i + 1, i + 1, rest))
        # Empty `rest` (e.g. `defaults:\n  run:\n    shell: bash`) is a mapping, not a script.
        i += 1
    return blocks


def _extract_yaml_scalar(
    lines: list[str],
    idx: int,
    rest: str,
    key_indent: int,
) -> str:
    """Extract an inline or block-scalar YAML value starting at lines[idx]."""
    rest = rest.strip()
    if re.fullmatch(r"[|>][+-]?[0-9]*", rest):
        block = _extract_yaml_block(lines, idx, key_indent)
        cleaned = [ln.strip() for ln in block if ln.strip()]
        sep = " " if rest.startswith(">") else "\n"
        return sep.join(cleaned)
    return rest.strip("\"'")


def _extract_step_uses(step: list[str]) -> str | None:
    """Return the stripped `uses:` value for a step block, if any."""
    for raw in step:
        code = _strip_yaml_comment(raw)
        m = re.match(r"^\s*(?:-\s+)?uses\s*:\s*(?P<ref>.+?)\s*$", code)
        if m:
            return m.group("ref").strip().strip("\"'")
    return None


def _extract_step_name(step: list[str]) -> str | None:
    """Return the top-level `name:` value for a step block, if any."""
    if not step:
        return None
    first_code = _strip_yaml_comment(step[0])
    m0 = re.match(r"^(?P<lead>\s*-\s+)(?P<rest>.*)$", first_code)
    if not m0:
        return None
    prop_indent = len(m0.group("lead"))
    nm0 = re.match(r"^name\s*:\s*(?P<name>.+?)\s*$", m0.group("rest"))
    if nm0:
        return nm0.group("name").strip().strip("\"'")
    for raw in step[1:]:
        code = _strip_yaml_comment(raw)
        if not code.strip() or _indent_of(raw) != prop_indent:
            continue
        nm = re.match(r"^\s*name\s*:\s*(?P<name>.+?)\s*$", code)
        if nm:
            return nm.group("name").strip().strip("\"'")
    return None


def _extract_step_cmd_lines(step: list[str]) -> list[str]:
    """Return non-empty, non-comment command lines from a step's `run:` blocks."""
    cmd_lines: list[str] = []
    for _, _, body in _extract_run_blocks(step):
        joined = re.sub(r"\\\n[ \t]*", " ", body)
        for cmd_line in joined.splitlines():
            stripped = cmd_line.strip()
            if stripped and not stripped.startswith("#"):
                cmd_lines.append(stripped)
    return cmd_lines


def _extract_if_blocks(lines: list[str]) -> list[tuple[str, str, str]]:
    """Extract shell `if ... then ... [else ...] fi` blocks from command lines."""
    blocks: list[tuple[str, str, str]] = []
    state: str | None = None
    cond_parts: list[str] = []
    then_parts: list[str] = []
    else_parts: list[str] = []
    single_line_if_re = re.compile(
        r"^\s*(?P<cond>if\b.+?);\s*then\s+(?P<rest>.+?);?\s*\bfi\b;?\s*$"
    )
    for ln in lines:
        s = ln.strip()
        if state is None:
            sm = single_line_if_re.match(s)
            if sm:
                rest = sm.group("rest")
                if re.search(r"(?:^|;)\s*else\b", rest):
                    t_part, e_part = re.split(r"(?:^|;)\s*else\b", rest, maxsplit=1)
                    blocks.append((sm.group("cond"), t_part, e_part))
                else:
                    blocks.append((sm.group("cond"), rest, ""))
                continue
            if re.match(r"^if\b", s):
                if re.search(r";\s*then(?:\s|$)", s):
                    c_part, t_part = re.split(r";\s*then(?:\s|$)", s, maxsplit=1)
                    cond_parts = [c_part]
                    then_parts = [t_part] if t_part.strip() else []
                    else_parts = []
                    state = "then"
                else:
                    cond_parts = [s]
                    then_parts = []
                    else_parts = []
                    state = "cond"
        elif state == "cond":
            if re.match(r"^then(?:\s|$)", s):
                after = re.sub(r"^then\s*", "", s)
                if after:
                    then_parts.append(after)
                state = "then"
            else:
                cond_parts.append(s)
        elif state == "then":
            if s == "fi" or re.match(r"^fi(?:\s|;|$)", s):
                blocks.append(("\n".join(cond_parts), "\n".join(then_parts), ""))
                state = None
            elif re.match(r"^else(?:\s|$)", s):
                after = re.sub(r"^else\s*", "", s)
                if after:
                    else_parts.append(after)
                state = "else"
            else:
                then_parts.append(s)
        elif state == "else":
            if s == "fi" or re.match(r"^fi(?:\s|;|$)", s):
                blocks.append(
                    ("\n".join(cond_parts), "\n".join(then_parts), "\n".join(else_parts))
                )
                state = None
            else:
                else_parts.append(s)
    return blocks


def _extract_loop_blocks(lines: list[str]) -> list[tuple[str, list[str]]]:
    """Extract shell `for ... do ... done` and `while ... do ... done` blocks."""
    blocks: list[tuple[str, list[str]]] = []
    stack: list[dict[str, object]] = []
    single_line_loop_re = re.compile(
        r"^\s*(?P<header>(?:for|while)\b.+?);\s*do\s+(?P<body>.+?);?\s*\bdone\b;?\s*$"
    )
    for ln in lines:
        s = ln.strip()
        sm = single_line_loop_re.match(s)
        if sm:
            if stack and stack[-1]["in_body"]:
                body_list = stack[-1]["body"]
                assert isinstance(body_list, list)
                body_list.append(s)
            blocks.append((sm.group("header"), [sm.group("body")]))
            continue
        if re.match(r"^(?:for|while)\b", s):
            if stack and stack[-1]["in_body"]:
                body_list = stack[-1]["body"]
                assert isinstance(body_list, list)
                body_list.append(s)
            if re.search(r";\s*do(?:\s|$)", s):
                hdr, rest = re.split(r";\s*do(?:\s|$)", s, maxsplit=1)
                stack.append(
                    {
                        "header": [hdr],
                        "body": [rest] if rest.strip() else [],
                        "in_body": True,
                    }
                )
            else:
                stack.append({"header": [s], "body": [], "in_body": False})
            continue
        if not stack:
            continue
        top = stack[-1]
        if not top["in_body"]:
            if re.match(r"^do(?:\s|$)", s):
                after = re.sub(r"^do\s*", "", s)
                if after:
                    body_list = top["body"]
                    assert isinstance(body_list, list)
                    body_list.append(after)
                top["in_body"] = True
            else:
                hdr_list = top["header"]
                assert isinstance(hdr_list, list)
                hdr_list.append(s)
        else:
            if s == "done" or re.match(r"^done(?:\s|;|$)", s):
                popped = stack.pop()
                hdr_list = popped["header"]
                body_list = popped["body"]
                assert isinstance(hdr_list, list) and isinstance(body_list, list)
                blocks.append(("\n".join(hdr_list), body_list))
                if stack and stack[-1]["in_body"]:
                    outer_body = stack[-1]["body"]
                    assert isinstance(outer_body, list)
                    outer_body.append(s)
            else:
                body_list = top["body"]
                assert isinstance(body_list, list)
                body_list.append(s)
    return blocks


def _scope_checks_expr_fail_closed(scope_lines: list[str], expr_pat: str) -> bool:
    neg_f_re = re.compile(rf"!\s*(?:test\s+|\[\s*|\[\[\s*)?-f\s+{expr_pat}(?=[\s\]);&|]|$)")
    any_f_re = re.compile(rf"(?:^|[\s(\[!&|;])-f\s+{expr_pat}(?=[\s\]);&|]|$)")
    neg_l_re = re.compile(rf"!\s*(?:test\s+|\[\s*|\[\[\s*)?-L\s+{expr_pat}(?=[\s\]);&|]|$)")
    any_l_re = re.compile(rf"(?:^|[\s(\[!&|;])-L\s+{expr_pat}(?=[\s\]);&|]|$)")
    swallow_re = re.compile(r"\|\|\s*(?:true|:)(?:\s|$|;)")
    exit_nonzero_re = re.compile(r"\bexit\s+[1-9][0-9]*\b")

    has_f = False
    has_not_l = False
    for ln in scope_lines:
        if re.match(r"^(?:if|elif|while)\b", ln) or swallow_re.search(ln):
            continue
        if any_f_re.search(ln) and not neg_f_re.search(ln):
            has_f = True
        if neg_l_re.search(ln):
            has_not_l = True

    for cond, then_body, else_body in _extract_if_blocks(scope_lines):
        negated_group = bool(re.search(r"(?:^if\s+!|\[\[\s*!\s*\(|!\s*\()", cond))
        if exit_nonzero_re.search(then_body):
            if neg_f_re.search(cond):
                has_f = True
            if any_l_re.search(cond) and not neg_l_re.search(cond):
                has_not_l = True
            if negated_group:
                if any_f_re.search(cond) and not neg_f_re.search(cond):
                    has_f = True
                if neg_l_re.search(cond):
                    has_not_l = True
        if exit_nonzero_re.search(else_body):
            if any_f_re.search(cond) and not neg_f_re.search(cond):
                has_f = True
            if neg_l_re.search(cond):
                has_not_l = True
    return has_f and has_not_l


def _segment_checks_target_fail_closed(seg_lines: list[str], target_path: str) -> bool:
    path_pat = (
        r"""['"]?(?:\$GITHUB_WORKSPACE/|\$\{GITHUB_WORKSPACE\}/)?"""
        + re.escape(target_path)
        + r"""['"]?"""
    )
    if _scope_checks_expr_fail_closed(seg_lines, path_pat):
        return True
    assign_re = re.compile(
        rf"^(?:local\s+|readonly\s+)?(?P<var>[A-Za-z_][A-Za-z0-9_]*)={path_pat}(?:\s|$|;)"
    )
    for ln in seg_lines:
        am = assign_re.match(ln)
        if am:
            var = am.group("var")
            var_pat = rf"""['"]?\$(?:\{{{re.escape(var)}\}}|{re.escape(var)})['"]?"""
            if _scope_checks_expr_fail_closed(seg_lines, var_pat):
                return True
    seg_text = "\n".join(seg_lines)
    for_loop_re = re.compile(
        r"\bfor\s+(?P<var>[A-Za-z_][A-Za-z0-9_]*)\s+in\s+(?P<items>[^\n;]+)"
        r"(?:;|\n)\s*do\b(?P<body>.*?)\bdone\b",
        re.DOTALL,
    )
    for lm in for_loop_re.finditer(seg_text):
        if re.search(path_pat, lm.group("items")):
            var = lm.group("var")
            var_pat = rf"""['"]?\$(?:\{{{re.escape(var)}\}}|{re.escape(var)})['"]?"""
            body_lines = [bl.strip() for bl in lm.group("body").splitlines() if bl.strip()]
            if _scope_checks_expr_fail_closed(body_lines, var_pat):
                return True
    return False


def _extract_exit_trap_commands(cmd_lines: list[str]) -> list[str]:
    """Extract shell commands registered to execute on an `EXIT` trap."""
    functions: dict[str, list[str]] = {}
    i = 0
    while i < len(cmd_lines):
        ln = cmd_lines[i]
        fm_single = re.match(
            r"^(?:function\s+)?(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*(?:\(\s*\))?\s*"
            r"\{\s*(?P<body>.+?)\s*\}\s*;?$",
            ln,
        )
        if fm_single:
            functions[fm_single.group("name")] = [fm_single.group("body")]
            i += 1
            continue
        fm_open = re.match(
            r"^(?:function\s+)?(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*(?:\(\s*\))?\s*\{\s*$",
            ln,
        )
        if fm_open:
            fname = fm_open.group("name")
            body: list[str] = []
            j = i + 1
            while j < len(cmd_lines):
                if cmd_lines[j].strip() in ("}", "};"):
                    break
                body.append(cmd_lines[j])
                j += 1
            functions[fname] = body
            i = j + 1
            continue
        i += 1

    trap_cmds: list[str] = []
    trap_single_re = re.compile(
        r"""(?:^|[;&|]\s*)trap\s+(?:--\s+)?'(?P<action>[^']*)'(?P<sigs>(?:\s+[A-Za-z0-9_]+)+)(?:\s*$|;|\s*&&|\s*\|\|)"""
    )
    trap_double_re = re.compile(
        r"""(?:^|[;&|]\s*)trap\s+(?:--\s+)?"(?P<action>(?:\\.|[^"\\])*)"(?P<sigs>(?:\s+[A-Za-z0-9_]+)+)(?:\s*$|;|\s*&&|\s*\|\|)"""
    )
    trap_ident_re = re.compile(
        r"""(?:^|[;&|]\s*)trap\s+(?:--\s+)?(?P<action>[A-Za-z_][A-Za-z0-9_]*)(?P<sigs>(?:\s+[A-Za-z0-9_]+)+)(?:\s*$|;|\s*&&|\s*\|\|)"""
    )

    for ln in cmd_lines:
        if "trap" not in ln:
            continue
        m = trap_single_re.search(ln)
        if m:
            sigs = m.group("sigs").split()
            if "EXIT" in sigs or "0" in sigs:
                action = m.group("action")
                trap_cmds.append(action)
                if action.strip() in functions:
                    trap_cmds.extend(functions[action.strip()])
            continue
        m = trap_double_re.search(ln)
        if m:
            sigs = m.group("sigs").split()
            if "EXIT" in sigs or "0" in sigs:
                action = m.group("action").replace('\\"', '"')
                trap_cmds.append(action)
                if action.strip() in functions:
                    trap_cmds.extend(functions[action.strip()])
            continue
        m = trap_ident_re.search(ln)
        if m:
            sigs = m.group("sigs").split()
            if "EXIT" in sigs or "0" in sigs:
                fn_name = m.group("action")
                if fn_name in functions:
                    trap_cmds.extend(functions[fn_name])
                else:
                    trap_cmds.append(fn_name)
    return trap_cmds


def _parse_step_with(step: list[str]) -> dict[str, str]:
    """Parse a step's `with:` mapping into {key: value}, handling block scalars."""
    result: dict[str, str] = {}
    for idx, raw in enumerate(step):
        code = _strip_yaml_comment(raw)
        m = re.match(r"^(?P<prefix>\s*(?:-\s+)?)with\s*:\s*$", code)
        if not m:
            continue
        with_indent = len(m.group("prefix"))
        block = _extract_yaml_block(step, idx, with_indent)
        i = 0
        while i < len(block):
            b_code = _strip_yaml_comment(block[i])
            km = re.match(
                r"^(?P<indent>\s+)(?P<key>[A-Za-z0-9_.-]+)\s*:\s*(?P<rest>.*)$",
                b_code,
            )
            if not km:
                i += 1
                continue
            key_indent = len(km.group("indent"))
            key = km.group("key")
            rest = km.group("rest").strip()
            if re.fullmatch(r"[|>][+-]?[0-9]*", rest):
                sub = _extract_yaml_block(block, i, key_indent)
                cleaned = [ln.strip() for ln in sub if ln.strip()]
                sep = " " if rest.startswith(">") else "\n"
                result[key] = sep.join(cleaned)
                i += 1 + len(sub)
            else:
                result[key] = rest.strip("\"'")
                i += 1
        break
    return result


def _extract_steps(lines: list[str]) -> list[list[str]]:
    """Extract step blocks (each starting at `- ` under a `steps:` key)."""
    steps: list[list[str]] = []
    i = 0
    n = len(lines)
    while i < n:
        code = _strip_yaml_comment(lines[i])
        m = re.match(r"^(?P<indent>\s*)steps\s*:\s*$", code)
        if not m:
            i += 1
            continue
        steps_indent = len(m.group("indent"))
        j = i + 1
        current: list[str] | None = None
        item_indent: int | None = None
        while j < n:
            raw = lines[j]
            stripped = _strip_yaml_comment(raw)
            if not raw.strip() or not stripped.strip():
                if current is not None:
                    current.append(raw)
                j += 1
                continue
            ind = _indent_of(raw)
            if ind <= steps_indent:
                break
            if re.match(r"^\s*-\s+", stripped) and (item_indent is None or ind == item_indent):
                if current is not None:
                    steps.append(current)
                item_indent = ind
                current = [raw]
            elif current is not None:
                current.append(raw)
            j += 1
        if current is not None:
            steps.append(current)
        i = j
    return steps


class TestReleaseWorkflowStaticContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not WORKFLOW.is_file():
            raise AssertionError(f"missing workflow file: {WORKFLOW}")
        cls.raw_text = WORKFLOW.read_text(encoding="utf-8")
        cls.lines = cls.raw_text.splitlines()
        cls.stripped_lines = [_strip_yaml_comment(line) for line in cls.lines]
        cls.run_blocks = _extract_run_blocks(cls.lines)
        cls.steps = _extract_steps(cls.lines)

    def _top_level_block(self, key: str) -> tuple[int, str, list[str]]:
        pattern = re.compile(rf"""^['"]?{re.escape(key)}['"]?\s*:(?P<rest>.*)$""")
        for idx, line in enumerate(self.stripped_lines):
            m = pattern.match(line)
            if m:
                block = _extract_yaml_block(self.lines, idx, 0)
                return idx, m.group("rest").strip(), block
        self.fail(f"top-level key '{key}:' not found in {WORKFLOW.name}")

    def test_permissions_least_privilege(self) -> None:
        # Top-level must be `permissions: {}` with no nested keys.
        _, rest, block = self._top_level_block("permissions")
        self.assertEqual(
            rest,
            "{}",
            f"top-level permissions must be '{{}}', got {rest!r}",
        )
        non_empty_children = [
            _strip_yaml_comment(ln).strip() for ln in block if _strip_yaml_comment(ln).strip()
        ]
        self.assertEqual(
            non_empty_children,
            [],
            f"top-level permissions: {{}} must not have nested entries: {non_empty_children!r}",
        )

        # Job-level must grant `contents: read`.
        _, _, jobs_block = self._top_level_block("jobs")
        jobs_stripped = [_strip_yaml_comment(ln) for ln in jobs_block]
        has_job_contents_read = False
        for idx, ln in enumerate(jobs_stripped):
            m = re.match(r"^(?P<indent>\s+)permissions\s*:\s*(?P<rest>.*)$", ln)
            if not m:
                continue
            perm_rest = m.group("rest").strip()
            if re.search(r"\bcontents\s*:\s*['\"]?read['\"]?\b", perm_rest):
                has_job_contents_read = True
                continue
            sub = _extract_yaml_block(jobs_block, idx, len(m.group("indent")))
            if any(
                re.match(r"^\s+contents\s*:\s*['\"]?read['\"]?\s*$", _strip_yaml_comment(s))
                for s in sub
            ):
                has_job_contents_read = True
        self.assertTrue(
            has_job_contents_read,
            "expected job-level permissions with `contents: read`",
        )

        # NO `: write` or `write-all` permission anywhere in the workflow (outside comments).
        for lineno, ln in enumerate(self.stripped_lines, start=1):
            self.assertNotRegex(
                ln,
                re.compile(r":\s*['\"]?write(?:-all)?['\"]?(?:\s|,|\}|$)", re.IGNORECASE),
                f"forbidden write permission found on line {lineno}: {ln!r}",
            )
            self.assertNotRegex(
                ln,
                re.compile(r"\bwrite-all\b", re.IGNORECASE),
                f"forbidden `write-all` permission found on line {lineno}: {ln!r}",
            )

    def test_triggers_no_push_has_release_published_and_required_dispatch(self) -> None:
        _, on_rest, on_block = self._top_level_block("on")
        on_stripped = [_strip_yaml_comment(ln) for ln in on_block]

        # No push trigger (neither inline `on: push` / `[push]` nor nested `push:`).
        self.assertNotRegex(on_rest, r"\bpush\b", "workflow must not trigger on `push`")
        for ln in on_stripped:
            self.assertNotRegex(
                ln,
                r"^\s+push\s*:",
                f"workflow must not contain a `push:` trigger: {ln!r}",
            )

        # Must have `release:` with `published`.
        release_idx = next(
            (i for i, ln in enumerate(on_stripped) if re.match(r"^\s+release\s*:", ln)),
            None,
        )
        self.assertIsNotNone(release_idx, "workflow `on:` must define a `release:` trigger")
        assert release_idx is not None
        rel_indent = _indent_of(on_block[release_idx])
        rel_block = [
            _strip_yaml_comment(ln)
            for ln in _extract_yaml_block(on_block, release_idx, rel_indent)
        ]
        rel_text = "\n".join(rel_block)
        has_published = bool(
            re.search(r"^\s+types\s*:\s*\[[^\]]*\bpublished\b[^\]]*\]", rel_text, re.M)
            or (
                re.search(r"^\s+types\s*:\s*$", rel_text, re.M)
                and re.search(r"^\s+-\s+['\"]?published['\"]?\s*$", rel_text, re.M)
            )
        )
        self.assertTrue(
            has_published,
            f"`release:` trigger must specify `published` in `types`, got:\n{rel_text}",
        )

        # Must have `workflow_dispatch:` with `required: true`.
        wd_idx = next(
            (i for i, ln in enumerate(on_stripped) if re.match(r"^\s+workflow_dispatch\s*:", ln)),
            None,
        )
        self.assertIsNotNone(wd_idx, "workflow `on:` must define `workflow_dispatch:`")
        assert wd_idx is not None
        wd_indent = _indent_of(on_block[wd_idx])
        wd_block = [
            _strip_yaml_comment(ln)
            for ln in _extract_yaml_block(on_block, wd_idx, wd_indent)
        ]
        self.assertTrue(
            any(re.match(r"^\s+required\s*:\s*true\s*$", ln) for ln in wd_block),
            "workflow_dispatch input must set `required: true`",
        )

    def test_hardening_defaults_and_step_options(self) -> None:
        # Every actions/checkout step must set `persist-credentials: false`.
        checkout_steps = [
            step
            for step in self.steps
            if any(
                re.search(r"\buses\s*:\s*['\"]?actions/checkout@", _strip_yaml_comment(ln))
                for ln in step
            )
        ]
        self.assertTrue(checkout_steps, "expected at least one actions/checkout step")
        for step in checkout_steps:
            self.assertTrue(
                any(
                    re.match(
                        r"^\s+persist-credentials\s*:\s*false\s*$",
                        _strip_yaml_comment(ln),
                    )
                    for ln in step
                ),
                "actions/checkout step must set `persist-credentials: false`",
            )

        # Every actions/upload-artifact step must set `if-no-files-found: error`.
        upload_steps = [
            step
            for step in self.steps
            if any(
                re.search(r"\buses\s*:\s*['\"]?actions/upload-artifact@", _strip_yaml_comment(ln))
                for ln in step
            )
        ]
        self.assertTrue(upload_steps, "expected at least one actions/upload-artifact step")
        for step in upload_steps:
            self.assertTrue(
                any(
                    re.match(
                        r"^\s+if-no-files-found\s*:\s*['\"]?error['\"]?\s*$",
                        _strip_yaml_comment(ln),
                    )
                    for ln in step
                ),
                "actions/upload-artifact step must set `if-no-files-found: error`",
            )

        # Must configure `defaults:` -> `run:` -> `shell: bash`.
        has_defaults_bash = False
        for idx, ln in enumerate(self.stripped_lines):
            m = re.match(r"^(?P<indent>\s*)defaults\s*:\s*$", ln)
            if not m:
                continue
            def_block = _extract_yaml_block(self.lines, idx, len(m.group("indent")))
            for r_idx, r_ln in enumerate(def_block):
                r_code = _strip_yaml_comment(r_ln)
                rm = re.match(r"^(?P<indent>\s+)run\s*:\s*$", r_code)
                if not rm:
                    continue
                run_sub = _extract_yaml_block(def_block, r_idx, len(rm.group("indent")))
                if any(
                    re.match(
                        r"^\s+shell\s*:\s*['\"]?bash(?:\s+[^'\"]*)?['\"]?\s*$",
                        _strip_yaml_comment(s),
                    )
                    for s in run_sub
                ):
                    has_defaults_bash = True
        self.assertTrue(
            has_defaults_bash,
            "workflow must configure `defaults:` with `run:` `shell: bash`",
        )

        # Must pin AVALONOS_TEST_BUILD: "0".
        self.assertTrue(
            any(
                re.match(r"""^\s+AVALONOS_TEST_BUILD\s*:\s*["']0["']\s*$""", ln)
                for ln in self.stripped_lines
            ),
            'workflow must set `AVALONOS_TEST_BUILD: "0"`',
        )

    def test_node24_action_shas_and_all_uses_pinned(self) -> None:
        uses_refs: list[tuple[int, str]] = []
        run_line_ranges: set[int] = set()
        for start_line, end_line, _ in self.run_blocks:
            run_line_ranges.update(range(start_line, end_line + 1))

        for lineno, ln in enumerate(self.stripped_lines, start=1):
            if lineno in run_line_ranges:
                continue
            m = re.match(r"^\s*(?:-\s+)?uses\s*:\s*(?P<ref>.+?)\s*$", ln)
            if m:
                ref = m.group("ref").strip().strip("\"'")
                uses_refs.append((lineno, ref))

        self.assertTrue(uses_refs, "expected `uses:` entries in release.yml")

        # Every `uses:` must be pinned to a 40-hex SHA.
        for lineno, ref in uses_refs:
            self.assertRegex(
                ref,
                SHA40_USE_RE,
                f"`uses:` on line {lineno} is not pinned to a 40-hex SHA: {ref!r}",
            )

        # All 3 exact Node 24 action SHAs must be present, and no stale SHA for those actions.
        ref_strings = [ref for _, ref in uses_refs]
        for expected_ref in EXPECTED_ACTION_REFS:
            self.assertIn(
                expected_ref,
                ref_strings,
                f"missing required Node 24 pinned action: {expected_ref}",
            )
            action_prefix = expected_ref.split("@", 1)[0] + "@"
            for lineno, ref in uses_refs:
                if ref.startswith(action_prefix):
                    self.assertEqual(
                        ref,
                        expected_ref,
                        f"unexpected SHA for {action_prefix} on line {lineno}: {ref}",
                    )

    def test_no_forbidden_release_mutation_or_download_artifact(self) -> None:
        # No actions/download-artifact anywhere outside comments.
        for lineno, ln in enumerate(self.stripped_lines, start=1):
            self.assertNotIn(
                "actions/download-artifact",
                ln,
                f"forbidden `actions/download-artifact` found on line {lineno}",
            )

        # No `gh release create`, `gh release upload`, or `--clobber` in non-comment lines.
        forbidden_patterns = (
            ("gh release create", re.compile(r"\bgh\s+release\s+create\b")),
            ("gh release upload", re.compile(r"\bgh\s+release\s+upload\b")),
            ("--clobber", re.compile(r"(?:^|\s)--clobber(?:\s|$|=)")),
        )
        for lineno, ln in enumerate(self.stripped_lines, start=1):
            for label, pat in forbidden_patterns:
                self.assertIsNone(
                    pat.search(ln),
                    f"forbidden `{label}` found on line {lineno}: {ln!r}",
                )

    def test_zero_expression_interpolation_inside_run_blocks(self) -> None:
        self.assertTrue(
            self.run_blocks,
            "expected at least one `run:` block in release.yml",
        )
        for start_line, _, body in self.run_blocks:
            self.assertNotIn(
                "${{",
                body,
                f"forbidden `${{{{` interpolation inside `run:` block starting at line {start_line}",
            )

    def test_container_image_pinned_by_sha256_digest(self) -> None:
        _, _, jobs_block = self._top_level_block("jobs")
        images: list[str] = []
        for idx, raw in enumerate(jobs_block):
            code = _strip_yaml_comment(raw)
            m = re.match(r"^(?P<indent>\s+)container\s*:\s*(?P<rest>.*)$", code)
            if not m:
                continue
            rest = m.group("rest").strip()
            if rest:
                images.append(rest.strip("\"'"))
                continue
            c_block = _extract_yaml_block(jobs_block, idx, len(m.group("indent")))
            for c_idx, c_raw in enumerate(c_block):
                c_code = _strip_yaml_comment(c_raw)
                im = re.match(r"^(?P<indent>\s+)image\s*:\s*(?P<rest>.*)$", c_code)
                if im:
                    img = _extract_yaml_scalar(
                        c_block,
                        c_idx,
                        im.group("rest"),
                        len(im.group("indent")),
                    )
                    images.append(img)

        self.assertTrue(images, "expected at least one container image in release.yml")
        for img in images:
            self.assertRegex(
                img,
                r"^\S+@sha256:[0-9a-f]{64}$",
                f"container image must be pinned with @sha256:<64-hex>, got {img!r}",
            )

    def test_job_if_gates_out_draft_and_prerelease(self) -> None:
        _, _, jobs_block = self._top_level_block("jobs")
        job_indents = [
            _indent_of(raw)
            for raw in jobs_block
            if _strip_yaml_comment(raw).strip()
        ]
        self.assertTrue(job_indents, "expected at least one job under `jobs:`")
        job_level_indent = min(job_indents)

        jobs_found = 0
        for idx, raw in enumerate(jobs_block):
            code = _strip_yaml_comment(raw)
            if not code.strip() or _indent_of(raw) != job_level_indent:
                continue
            jm = re.match(r"^\s+(?P<name>[A-Za-z0-9_-]+)\s*:\s*$", code)
            if not jm:
                continue
            jobs_found += 1
            job_name = jm.group("name")
            j_block = _extract_yaml_block(jobs_block, idx, job_level_indent)
            prop_indents = [
                _indent_of(ln) for ln in j_block if _strip_yaml_comment(ln).strip()
            ]
            self.assertTrue(prop_indents, f"job {job_name!r} has no properties")
            prop_indent = min(prop_indents)

            job_if: str | None = None
            for p_idx, p_raw in enumerate(j_block):
                p_code = _strip_yaml_comment(p_raw)
                if not p_code.strip() or _indent_of(p_raw) != prop_indent:
                    continue
                im = re.match(r"^\s+if\s*:\s*(?P<rest>.*)$", p_code)
                if im:
                    job_if = _extract_yaml_scalar(
                        j_block,
                        p_idx,
                        im.group("rest"),
                        prop_indent,
                    )
                    break

            self.assertIsNotNone(
                job_if,
                f"job {job_name!r} must define a job-level `if:` guard",
            )
            assert job_if is not None
            self.assertRegex(
                job_if,
                r"!\s*github\.event\.release\.draft\b|\bgithub\.event\.release\.draft\s*==\s*false\b",
                f"job {job_name!r} `if:` must gate out `github.event.release.draft`, got {job_if!r}",
            )
            self.assertRegex(
                job_if,
                r"!\s*github\.event\.release\.prerelease\b|\bgithub\.event\.release\.prerelease\s*==\s*false\b",
                f"job {job_name!r} `if:` must gate out `github.event.release.prerelease`, got {job_if!r}",
            )

        self.assertGreaterEqual(jobs_found, 1, "expected at least one job in release.yml")

    def _find_single_step_by_name(self, target_name: str) -> int:
        matches = [
            idx
            for idx, step in enumerate(self.steps)
            if _extract_step_name(step) == target_name
        ]
        self.assertEqual(
            len(matches),
            1,
            f"expected exactly 1 step named {target_name!r}, found {len(matches)} (indices={matches})",
        )
        return matches[0]

    def _assert_trusted_verifier_checkout_step(
        self,
        uses: str,
        with_map: dict[str, str],
        *,
        label: str,
    ) -> None:
        self.assertEqual(
            uses,
            EXPECTED_CHECKOUT_REF,
            f"{label} `.verifier` checkout must use exact pinned `{EXPECTED_CHECKOUT_REF}`, "
            f"got {uses!r}",
        )
        self.assertEqual(
            with_map.get("persist-credentials"),
            "false",
            f"{label} `.verifier` checkout must set `persist-credentials: false`",
        )
        self.assertEqual(
            with_map.get("clean"),
            "true",
            f"{label} `.verifier` checkout must set `clean: true`",
        )
        self.assertEqual(
            with_map.get("sparse-checkout-cone-mode"),
            "false",
            f"{label} `.verifier` checkout must set `sparse-checkout-cone-mode: false`",
        )
        ver_ref = with_map.get("ref", "").strip()
        self.assertNotRegex(
            ver_ref,
            r"^\$\{\{\s*github\.sha\s*\}\}$",
            f"{label} `.verifier` checkout must NOT pin `ref` to `${{{{ github.sha }}}}`, "
            f"got {ver_ref!r}",
        )
        self.assertNotIn(
            "github.sha",
            ver_ref,
            f"{label} `.verifier` checkout must NOT reference `github.sha`, got {ver_ref!r}",
        )
        self.assertNotIn(
            "steps.tag.outputs.tag",
            ver_ref,
            f"{label} `.verifier` checkout must NOT reference `steps.tag.outputs.tag`, "
            f"got {ver_ref!r}",
        )
        self.assertRegex(
            ver_ref,
            r"^(?:\$\{\{\s*format\(\s*'refs/heads/\{0\}'\s*,\s*"
            r"github\.event\.repository\.default_branch\s*\)\s*\}\}|refs/heads/main)$",
            f"{label} `.verifier` checkout must pin `ref` to the protected default branch "
            "`${{ format('refs/heads/{0}', github.event.repository.default_branch) }}` "
            f"or `refs/heads/main`, got {ver_ref!r}",
        )
        sparse_entries = [
            entry.strip().removeprefix("./").strip("/")
            for entry in re.split(r"[\s,]+", with_map.get("sparse-checkout", ""))
            if entry.strip()
        ]
        self.assertTrue(
            sparse_entries,
            f"{label} `.verifier` checkout must configure `sparse-checkout:`",
        )
        self.assertTrue(
            any(e in ("scripts", "scripts/ci-verify-release.py") for e in sparse_entries),
            f"{label} `.verifier` sparse-checkout must include verifier script, "
            f"got {sparse_entries!r}",
        )
        self.assertTrue(
            any(e in ("keys", "keys/RPM-GPG-KEY-avalonos") for e in sparse_entries),
            f"{label} `.verifier` sparse-checkout must include signing key, "
            f"got {sparse_entries!r}",
        )

    def test_trusted_verifier_sparse_checkout_and_invocations_h1(self) -> None:
        tag_checkouts: list[tuple[int, str, dict[str, str]]] = []
        verifier_checkouts: list[tuple[int, str, dict[str, str]]] = []

        for idx, step in enumerate(self.steps):
            uses = _extract_step_uses(step)
            if not uses or not uses.startswith("actions/checkout@"):
                continue
            with_map = _parse_step_with(step)
            if with_map.get("path") == ".verifier":
                verifier_checkouts.append((idx, uses, with_map))
            elif "refs/tags/" in with_map.get("ref", "") or "steps.tag.outputs.tag" in with_map.get(
                "ref", ""
            ):
                tag_checkouts.append((idx, uses, with_map))

        self.assertEqual(
            len(tag_checkouts),
            1,
            f"expected exactly 1 tag checkout step, found {len(tag_checkouts)}",
        )
        self.assertEqual(
            len(verifier_checkouts),
            2,
            f"expected exactly 2 trusted `.verifier` sparse-checkout steps (initial + post-build), "
            f"found {len(verifier_checkouts)}",
        )
        tag_idx, _, _ = tag_checkouts[0]
        ver_idx_1, ver_uses_1, ver_with_1 = verifier_checkouts[0]
        ver_idx_2, ver_uses_2, ver_with_2 = verifier_checkouts[1]
        build_idx = self._find_single_step_by_name("Build ISO")
        rpmlint_idx = self._find_single_step_by_name("rpmlint AvalonOS RPMs")
        compare_iso_idx = self._find_single_step_by_name(
            "Compare rebuilt ISO against published signed ISO"
        )
        upload_idx = self._find_single_step_by_name("Upload ISO as a workflow artifact")

        self.assertGreater(
            ver_idx_1,
            tag_idx,
            "initial `.verifier` checkout must occur AFTER the release tag checkout so it is not wiped",
        )
        self.assertGreater(
            rpmlint_idx,
            build_idx,
            "`rpmlint AvalonOS RPMs` must occur AFTER `Build ISO`",
        )
        self.assertGreater(
            ver_idx_2,
            rpmlint_idx,
            "post-build `.verifier` re-checkout must occur AFTER `rpmlint AvalonOS RPMs`",
        )
        self.assertGreater(
            compare_iso_idx,
            ver_idx_2,
            "`Compare rebuilt ISO against published signed ISO` must occur AFTER post-build "
            "`.verifier` re-checkout",
        )
        self.assertEqual(
            upload_idx,
            compare_iso_idx + 1,
            f"expected ZERO steps between `Compare rebuilt ISO against published signed ISO` "
            f"(step {compare_iso_idx}) and `Upload ISO as a workflow artifact` (step {upload_idx})",
        )

        # `rm -rf -- .verifier` must run before BOTH `.verifier` checkouts.
        rm_verifier_re = re.compile(
            r"""(?:^|[;&|]\s*)rm\s+-rf\s+--\s+['"]?(?:\$GITHUB_WORKSPACE/|\$\{GITHUB_WORKSPACE\}/)?\.verifier['"]?(?:\s|$|;|&&|\|\|)"""
        )

        def _has_direct_rm_verifier(start_exclusive: int, end_exclusive: int) -> bool:
            for step in self.steps[start_exclusive:end_exclusive]:
                for stripped in _extract_step_cmd_lines(step):
                    if stripped.startswith("trap "):
                        continue
                    if rm_verifier_re.search(stripped):
                        return True
            return False

        self.assertTrue(
            _has_direct_rm_verifier(tag_idx + 1, ver_idx_1),
            "expected `rm -rf -- .verifier` to run between tag checkout and initial `.verifier` checkout",
        )
        self.assertTrue(
            _has_direct_rm_verifier(rpmlint_idx + 1, ver_idx_2),
            "expected `rm -rf -- .verifier` to run between `rpmlint AvalonOS RPMs` and post-build "
            "`.verifier` re-checkout",
        )

        self._assert_trusted_verifier_checkout_step(ver_uses_1, ver_with_1, label="initial")
        self._assert_trusted_verifier_checkout_step(ver_uses_2, ver_with_2, label="post-build")

        # Every ci-verify-release.py invocation across all run blocks must use
        # `.verifier/scripts/ci-verify-release.py` and `--key .verifier/keys/RPM-GPG-KEY-avalonos`.
        verifier_path_re = re.compile(
            r"^(?:\$GITHUB_WORKSPACE/|\$\{GITHUB_WORKSPACE\}/)?\.verifier/scripts/ci-verify-release\.py$"
        )
        python_verifier_inv_re = re.compile(
            r"""\bpython3(?:\s+-\S+)*\s+['"]?(?:\$GITHUB_WORKSPACE/|\$\{GITHUB_WORKSPACE\}/)?\.verifier/scripts/ci-verify-release\.py['"]?(?:\s|$)"""
        )
        pure_log_cmd_re = re.compile(r"^(?:echo|printf)\s+")
        file_test_cmd_re = re.compile(r"^(?:for\s+|if\s+|elif\s+|test\s+|\[\s|\[\[\s)")
        trusted_key_arg_re = re.compile(
            r"""--key(?:\s+|=)['"]?(?:\$GITHUB_WORKSPACE/|\$\{GITHUB_WORKSPACE\}/)?\.verifier/keys/RPM-GPG-KEY-avalonos['"]?(?:\s|\)|$|;|&&|\|\|)"""
        )
        keyed_subcommands = {"verify-manifest", "verify-and-extract-repo", "verify-iso-parity"}
        seen_keyed_subcommands: set[str] = set()
        seen_all_subcommands: set[str] = set()
        invocation_count = 0
        first_python_inv: tuple[int, int] | None = None
        first_post_build_inv: tuple[int, int] | None = None
        step_cmd_lines: dict[int, list[str]] = {}

        for step_idx, step in enumerate(self.steps):
            cmd_lines = _extract_step_cmd_lines(step)
            step_cmd_lines[step_idx] = cmd_lines

            for line_idx, stripped in enumerate(cmd_lines):
                if "ci-verify-release.py" not in stripped:
                    continue
                if pure_log_cmd_re.match(stripped) and "$(" not in stripped and "`" not in stripped:
                    continue
                self.assertGreater(
                    step_idx,
                    ver_idx_1,
                    f"ci-verify-release.py referenced at step {step_idx} before initial `.verifier` "
                    f"checkout at step {ver_idx_1}: {stripped!r}",
                )
                tokens = re.findall(r"""[^\s"'`();&|]*ci-verify-release\.py""", stripped)
                self.assertTrue(
                    tokens,
                    f"could not parse ci-verify-release.py path in step {step_idx}: {stripped!r}",
                )
                for tok in tokens:
                    self.assertRegex(
                        tok,
                        verifier_path_re,
                        f"ci-verify-release.py invocation must use "
                        f"`.verifier/scripts/ci-verify-release.py`, got {tok!r}",
                    )
                if python_verifier_inv_re.search(stripped):
                    if first_python_inv is None:
                        first_python_inv = (step_idx, line_idx)
                    if step_idx > build_idx and first_post_build_inv is None:
                        first_post_build_inv = (step_idx, line_idx)
                if not file_test_cmd_re.match(stripped):
                    invocation_count += len(tokens)
                sub_match = re.search(
                    r"\b(validate-tag|select-repo-asset|parse-upstream-env|verify-manifest|"
                    r"verify-and-extract-repo|verify-iso-parity)\b",
                    stripped,
                )
                subcommand = sub_match.group(1) if sub_match else None
                if subcommand is not None:
                    seen_all_subcommands.add(subcommand)
                if subcommand == "verify-iso-parity":
                    self.assertGreater(
                        step_idx,
                        ver_idx_2,
                        f"verify-iso-parity at step {step_idx} must run after post-build "
                        f"`.verifier` re-checkout at step {ver_idx_2}",
                    )
                if subcommand in keyed_subcommands:
                    seen_keyed_subcommands.add(subcommand)
                if subcommand in keyed_subcommands or re.search(
                    r"(?:^|\s)--key(?:\s|=)", stripped
                ):
                    self.assertRegex(
                        stripped,
                        trusted_key_arg_re,
                        f"ci-verify-release.py invocation ({subcommand}) must pass "
                        f"`--key .verifier/keys/RPM-GPG-KEY-avalonos`: {stripped!r}",
                    )

        self.assertGreaterEqual(
            invocation_count,
            6,
            f"expected at least 6 ci-verify-release.py invocations, found {invocation_count}",
        )
        self.assertEqual(
            seen_keyed_subcommands,
            keyed_subcommands,
            f"expected all keyed verifier subcommands {sorted(keyed_subcommands)}, "
            f"found {sorted(seen_keyed_subcommands)}",
        )
        self.assertIn(
            "parse-upstream-env",
            seen_all_subcommands,
            "expected workflow to invoke `parse-upstream-env` via trusted verifier",
        )
        self.assertIsNotNone(
            first_python_inv,
            "expected at least one `python3 .verifier/scripts/ci-verify-release.py` invocation",
        )
        assert first_python_inv is not None
        first_inv_step_idx, first_inv_line_idx = first_python_inv
        self.assertGreater(
            first_inv_step_idx,
            ver_idx_1,
            "first `python3 .verifier/scripts/ci-verify-release.py` invocation must occur after "
            "initial `.verifier` checkout",
        )

        # Fail-closed existence (-f) and non-symlink (! -L) check for BOTH
        # `.verifier/scripts/ci-verify-release.py` and `.verifier/keys/RPM-GPG-KEY-avalonos`
        # must appear AFTER initial `.verifier` checkout and BEFORE the first invocation,
        # AND again AFTER post-build `.verifier` re-checkout and BEFORE post-build verification.
        pre_inv_segments: list[list[str]] = []
        for step_idx in range(ver_idx_1 + 1, first_inv_step_idx):
            lines_for_step = step_cmd_lines.get(step_idx, [])
            if lines_for_step:
                pre_inv_segments.append(lines_for_step)
        pre_lines_in_inv_step = step_cmd_lines.get(first_inv_step_idx, [])[:first_inv_line_idx]
        if pre_lines_in_inv_step:
            pre_inv_segments.append(pre_lines_in_inv_step)

        for required_verifier_file in (
            ".verifier/scripts/ci-verify-release.py",
            ".verifier/keys/RPM-GPG-KEY-avalonos",
        ):
            self.assertTrue(
                any(
                    _segment_checks_target_fail_closed(seg, required_verifier_file)
                    for seg in pre_inv_segments
                ),
                f"expected a fail-closed regular-file (`-f`) and non-symlink (`! -L`) check for "
                f"`{required_verifier_file}` after the initial `.verifier` checkout and before the "
                "first `python3 .verifier/scripts/ci-verify-release.py` invocation",
            )

        # The rpmlint step must run after `Build ISO` and BEFORE the post-build `.verifier`
        # re-checkout (QA-CI-M1), and import the trusted `.verifier/keys/RPM-GPG-KEY-avalonos` key.
        rpmlint_cmd_re = re.compile(r"(?:^|[;&|]\s*)rpmlint(?:\s|$)")
        rpmkeys_trusted_import_re = re.compile(
            r"""\brpmkeys\s+--import\s+['"]?(?:\$GITHUB_WORKSPACE/|\$\{GITHUB_WORKSPACE\}/)?\.verifier/keys/RPM-GPG-KEY-avalonos['"]?(?:\s|$|;|&&|\|\|)"""
        )
        rpmlint_indices: list[int] = []
        for step_idx, step in enumerate(self.steps):
            run_lines = step_cmd_lines.get(step_idx, [])
            if not any(rpmlint_cmd_re.search(ln) for ln in run_lines):
                continue
            rpmlint_indices.append(step_idx)
            self.assertGreater(
                step_idx,
                build_idx,
                f"rpmlint step at index {step_idx} must run after `Build ISO` at {build_idx}",
            )
            self.assertLess(
                step_idx,
                ver_idx_2,
                f"rpmlint step at index {step_idx} must run before post-build `.verifier` "
                f"re-checkout at {ver_idx_2} (QA-CI-M1)",
            )
            import_lines = [ln for ln in run_lines if re.search(r"\brpmkeys\s+--import\b", ln)]
            self.assertTrue(
                import_lines,
                "rpmlint step must invoke `rpmkeys --import .verifier/keys/RPM-GPG-KEY-avalonos`",
            )
            for ln in import_lines:
                self.assertRegex(
                    ln,
                    rpmkeys_trusted_import_re,
                    f"rpmlint step must import `.verifier/keys/RPM-GPG-KEY-avalonos`, got {ln!r}",
                )
        self.assertGreaterEqual(
            len(rpmlint_indices),
            1,
            "expected at least one rpmlint step in release.yml",
        )

        # Post-build fail-closed `-f` and `! -L` re-check must occur after `ver_idx_2` and
        # immediately before `Compare rebuilt ISO against published signed ISO` with ZERO
        # intervening steps (QA-CI-M1).
        self.assertIsNotNone(
            first_post_build_inv,
            "expected post-build `python3 .verifier/scripts/ci-verify-release.py` invocation",
        )
        assert first_post_build_inv is not None
        self.assertEqual(
            first_post_build_inv[0],
            compare_iso_idx,
            f"expected first post-build verifier invocation in `Compare rebuilt ISO` "
            f"(step {compare_iso_idx}), got step {first_post_build_inv[0]}",
        )
        post_recheck_indices = [
            idx
            for idx in range(ver_idx_2 + 1, compare_iso_idx)
            if _segment_checks_target_fail_closed(
                step_cmd_lines.get(idx, []), ".verifier/scripts/ci-verify-release.py"
            )
            and _segment_checks_target_fail_closed(
                step_cmd_lines.get(idx, []), ".verifier/keys/RPM-GPG-KEY-avalonos"
            )
        ]
        self.assertEqual(
            len(post_recheck_indices),
            1,
            f"expected exactly 1 post-build fail-closed `-f` and `! -L` re-check step for "
            f"`.verifier/scripts/ci-verify-release.py` and `.verifier/keys/RPM-GPG-KEY-avalonos` "
            f"between post-build `.verifier` re-checkout (step {ver_idx_2}) and "
            f"`Compare rebuilt ISO` (step {compare_iso_idx}), found {post_recheck_indices}",
        )
        self.assertEqual(
            compare_iso_idx,
            post_recheck_indices[0] + 1,
            f"expected ZERO steps between `Re-check trusted verifier files` "
            f"(step {post_recheck_indices[0]}) and `Compare rebuilt ISO against published signed ISO` "
            f"(step {compare_iso_idx})",
        )

    def test_no_sourcing_upstream_env_h1(self) -> None:
        source_upstream_re = re.compile(
            r"""(?:^|[;&|()]\s*)(?:\.|source)\s+['"]?(?:\./|\$GITHUB_WORKSPACE/|\$\{GITHUB_WORKSPACE\}/)?upstream\.env['"]?(?:\s|$|;|&&|\|\|)"""
        )
        # Check non-comment YAML lines outside run blocks.
        run_line_ranges: set[int] = set()
        for start_line, end_line, _ in self.run_blocks:
            run_line_ranges.update(range(start_line, end_line + 1))
        for lineno, ln in enumerate(self.stripped_lines, start=1):
            if lineno in run_line_ranges:
                continue
            self.assertIsNone(
                source_upstream_re.search(ln),
                f"forbidden sourcing of upstream.env on line {lineno}: {ln!r}",
            )
            self.assertNotIn(
                ". ./upstream.env",
                ln,
                f"forbidden `. ./upstream.env` on line {lineno}: {ln!r}",
            )
            self.assertNotIn(
                "source ./upstream.env",
                ln,
                f"forbidden `source ./upstream.env` on line {lineno}: {ln!r}",
            )

        # Check all non-comment shell command lines inside every `run:` block.
        for start_line, _, body in self.run_blocks:
            joined = re.sub(r"\\\n[ \t]*", " ", body)
            for cmd_line in joined.splitlines():
                stripped = cmd_line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                self.assertIsNone(
                    source_upstream_re.search(stripped),
                    f"forbidden sourcing of upstream.env in run block at line {start_line}: "
                    f"{stripped!r}",
                )
                self.assertNotIn(
                    ". ./upstream.env",
                    stripped,
                    f"forbidden `. ./upstream.env` in run block at line {start_line}: {stripped!r}",
                )
                self.assertNotIn(
                    "source ./upstream.env",
                    stripped,
                    f"forbidden `source ./upstream.env` in run block at line {start_line}: "
                    f"{stripped!r}",
                )

    def test_strict_step_ordering_h1_m1(self) -> None:
        tag_checkout_indices: list[int] = []
        verifier_checkouts: list[tuple[int, str, dict[str, str]]] = []
        for idx, step in enumerate(self.steps):
            uses = _extract_step_uses(step)
            if not uses or not uses.startswith("actions/checkout@"):
                continue
            with_map = _parse_step_with(step)
            if with_map.get("path") == ".verifier":
                verifier_checkouts.append((idx, uses, with_map))
            elif "refs/tags/" in with_map.get("ref", "") or "steps.tag.outputs.tag" in with_map.get(
                "ref", ""
            ):
                tag_checkout_indices.append(idx)

        self.assertEqual(len(tag_checkout_indices), 1, "expected exactly 1 tag checkout step")
        self.assertEqual(
            len(verifier_checkouts),
            2,
            f"expected exactly 2 `.verifier` checkout steps, found {len(verifier_checkouts)}",
        )
        tag_idx = tag_checkout_indices[0]
        ver_idx_1, ver_uses_1, ver_with_1 = verifier_checkouts[0]
        ver_idx_2, ver_uses_2, ver_with_2 = verifier_checkouts[1]

        self._assert_trusted_verifier_checkout_step(ver_uses_1, ver_with_1, label="initial")
        self._assert_trusted_verifier_checkout_step(ver_uses_2, ver_with_2, label="post-build")

        verify_tag_idx = self._find_single_step_by_name(
            "Verify tag binding and release publication"
        )
        fetch_repo_idx = self._find_single_step_by_name(
            "Fetch, authenticate, and extract signed AvalonOS repo"
        )
        read_upstream_idx = self._find_single_step_by_name("Read upstream.env")
        cache_iso_idx = self._find_single_step_by_name("Cache upstream ISO")
        build_idx = self._find_single_step_by_name("Build ISO")
        rpmlint_idx = self._find_single_step_by_name("rpmlint AvalonOS RPMs")
        compare_iso_idx = self._find_single_step_by_name(
            "Compare rebuilt ISO against published signed ISO"
        )
        upload_idx = self._find_single_step_by_name("Upload ISO as a workflow artifact")

        # Locate initial and post-build `.verifier` prep steps (`rm -rf -- .verifier`).
        rm_verifier_re = re.compile(
            r"""(?:^|[;&|]\s*)rm\s+-rf\s+--\s+['"]?(?:\$GITHUB_WORKSPACE/|\$\{GITHUB_WORKSPACE\}/)?\.verifier['"]?(?:\s|$|;|&&|\|\|)"""
        )

        def _find_prep_step(start_idx: int, end_idx: int, label: str) -> int:
            matches = [
                idx
                for idx in range(start_idx, end_idx)
                if any(
                    not ln.startswith("trap ") and rm_verifier_re.search(ln)
                    for ln in _extract_step_cmd_lines(self.steps[idx])
                )
            ]
            self.assertEqual(
                len(matches),
                1,
                f"expected exactly 1 {label} `.verifier` prep step (`rm -rf -- .verifier`) "
                f"between steps {start_idx} and {end_idx}, found {matches}",
            )
            return matches[0]

        prep_idx_1 = _find_prep_step(tag_idx + 1, ver_idx_1, "initial")
        prep_idx_2 = _find_prep_step(rpmlint_idx + 1, ver_idx_2, "post-build")

        # Locate initial and post-build trusted-verifier file-check steps.
        def _is_verifier_check_step(step_idx: int) -> bool:
            cmd_lines = _extract_step_cmd_lines(self.steps[step_idx])
            return _segment_checks_target_fail_closed(
                cmd_lines, ".verifier/scripts/ci-verify-release.py"
            ) and _segment_checks_target_fail_closed(
                cmd_lines, ".verifier/keys/RPM-GPG-KEY-avalonos"
            )

        check_matches_1 = [
            idx for idx in range(ver_idx_1 + 1, verify_tag_idx) if _is_verifier_check_step(idx)
        ]
        self.assertEqual(
            len(check_matches_1),
            1,
            f"expected exactly 1 initial `Check trusted verifier files` step between "
            f"step {ver_idx_1} and step {verify_tag_idx}, found {check_matches_1}",
        )
        check_idx_1 = check_matches_1[0]

        check_matches_2 = [
            idx for idx in range(ver_idx_2 + 1, compare_iso_idx) if _is_verifier_check_step(idx)
        ]
        self.assertEqual(
            len(check_matches_2),
            1,
            f"expected exactly 1 post-build `Re-check trusted verifier files` step between "
            f"step {ver_idx_2} and step {compare_iso_idx}, found {check_matches_2}",
        )
        check_idx_2 = check_matches_2[0]

        # `Read upstream.env` must invoke `.verifier/scripts/ci-verify-release.py parse-upstream-env`.
        read_up_cmds = _extract_step_cmd_lines(self.steps[read_upstream_idx])
        parse_upstream_re = re.compile(
            r"""\bpython3(?:\s+-\S+)*\s+['"]?(?:\$GITHUB_WORKSPACE/|\$\{GITHUB_WORKSPACE\}/)?"""
            r"""\.verifier/scripts/ci-verify-release\.py['"]?\s+parse-upstream-env\b"""
        )
        self.assertTrue(
            any(parse_upstream_re.search(ln) for ln in read_up_cmds),
            "`Read upstream.env` step must invoke "
            "`.verifier/scripts/ci-verify-release.py parse-upstream-env`",
        )

        # Assert strict monotonic ordering across all required workflow stages (QA-CI-M1).
        ordered_stages = [
            ("tag checkout", tag_idx),
            ("initial .verifier prep", prep_idx_1),
            ("initial .verifier checkout", ver_idx_1),
            ("initial Check trusted verifier files", check_idx_1),
            ("Verify tag binding and release publication", verify_tag_idx),
            ("Fetch, authenticate, and extract signed AvalonOS repo", fetch_repo_idx),
            ("Read upstream.env", read_upstream_idx),
            ("Cache upstream ISO", cache_iso_idx),
            ("Build ISO", build_idx),
            ("rpmlint AvalonOS RPMs", rpmlint_idx),
            ("Prepare post-build trusted verifier checkout", prep_idx_2),
            ("Re-checkout trusted verifier from default branch", ver_idx_2),
            ("Re-check trusted verifier files", check_idx_2),
            ("Compare rebuilt ISO against published signed ISO", compare_iso_idx),
            ("Upload ISO as a workflow artifact", upload_idx),
        ]
        for (name_a, idx_a), (name_b, idx_b) in zip(ordered_stages, ordered_stages[1:]):
            self.assertLess(
                idx_a,
                idx_b,
                f"workflow step ordering violated: {name_a!r} (step {idx_a}) must precede "
                f"{name_b!r} (step {idx_b})",
            )

        # Confirm ZERO steps between `Re-check trusted verifier files` and `Compare rebuilt ISO`,
        # and ZERO steps between `Compare rebuilt ISO` and `Upload ISO`.
        self.assertEqual(
            compare_iso_idx,
            check_idx_2 + 1,
            f"expected ZERO steps between `Re-check trusted verifier files` (step {check_idx_2}) "
            f"and `Compare rebuilt ISO against published signed ISO` (step {compare_iso_idx})",
        )
        self.assertEqual(
            upload_idx,
            compare_iso_idx + 1,
            f"expected ZERO steps between `Compare rebuilt ISO against published signed ISO` "
            f"(step {compare_iso_idx}) and `Upload ISO as a workflow artifact` (step {upload_idx})",
        )

    def test_verify_tag_binding_bounded_dereference_loop_l3(self) -> None:
        verify_tag_idx = self._find_single_step_by_name(
            "Verify tag binding and release publication"
        )
        cmd_lines = _extract_step_cmd_lines(self.steps[verify_tag_idx])
        self.assertTrue(
            cmd_lines,
            "`Verify tag binding and release publication` step must have a non-empty `run:` block",
        )

        loops = _extract_loop_blocks(cmd_lines)
        tag_deref_loops = [
            (hdr, body)
            for hdr, body in loops
            if re.search(r"\bgh\s+api\b.*git/tags/", "\n".join(body))
        ]
        self.assertTrue(
            tag_deref_loops,
            "`Verify tag binding and release publication` must dereference annotated tags "
            "via a bounded loop calling `gh api .../git/tags/...` (QA-CI-L3)",
        )

        five_vars = [
            m.group("var")
            for ln in cmd_lines
            for m in [re.match(r"^(?:(?:local|readonly)\s+)?(?P<var>[A-Za-z_][A-Za-z0-9_]*)=['\"]?5['\"]?(?:\s|$|;)", ln)]
            if m
        ]
        five_ref_alts = ["5"] + [
            rf"\$?(?:\{{{re.escape(v)}\}}|{re.escape(v)})" for v in five_vars
        ]
        five_pat = "(?:" + "|".join(five_ref_alts) + ")"

        bounded_5_hop_found = False
        for hdr, body in tag_deref_loops:
            full_loop = hdr + "\n" + "\n".join(body)
            checks_tag_type = bool(
                re.search(r"\bOBJ_TYPE\b", full_loop)
                and re.search(r"""['"]?tag['"]?""", full_loop)
            )
            if not checks_tag_type:
                continue
            if re.match(r"^for\b", hdr):
                is_5_hop = bool(
                    re.search(r"\b1\s+2\s+3\s+4\s+5\b", hdr)
                    or re.search(r"\{1\.\.5\}|\{0\.\.4\}", hdr)
                    or re.search(rf"\bseq\s+(?:1\s+)?{five_pat}(?![0-9A-Za-z_])", hdr)
                    or re.search(
                        rf"\(\(.*(?:<\s*{five_pat}|<=\s*{five_pat}|<=\s*4)(?![0-9A-Za-z_]).*\)\)",
                        hdr,
                    )
                )
            else:
                has_5_bound = bool(
                    re.search(
                        rf"""(?:-(?:lt|le|ge|gt)\s+['"]?{five_pat}['"]?|-gt\s+['"]?4['"]?|(?:<=?|>=?)\s*['"]?{five_pat}['"]?|>\s*['"]?4['"]?)(?![0-9A-Za-z_])""",
                        full_loop,
                    )
                )
                has_increment = bool(re.search(r"(?:\+\+|\+=\s*1|\+\s*1\b)", full_loop))
                is_5_hop = has_5_bound and has_increment
            if is_5_hop:
                bounded_5_hop_found = True
                break

        self.assertTrue(
            bounded_5_hop_found,
            "`Verify tag binding and release publication` annotated tag dereference loop must "
            "be bounded to 5 hops while checking `OBJ_TYPE` against `tag` (QA-CI-L3)",
        )

        # Must still fail closed if the dereferenced object is not the checked-out commit.
        step_body = "\n".join(cmd_lines)
        self.assertRegex(
            step_body,
            r"OBJ_TYPE.*!=\s*['\"]?commit['\"]?",
            "`Verify tag binding and release publication` must fail closed if final OBJ_TYPE != commit",
        )
        self.assertIn(
            "git rev-parse HEAD",
            step_body,
            "`Verify tag binding and release publication` must verify OBJ_SHA matches `git rev-parse HEAD`",
        )

    def test_compare_iso_step_uses_runner_temp_fresh_manifest_and_exit_trap_m1(self) -> None:
        compare_idx = self._find_single_step_by_name(
            "Compare rebuilt ISO against published signed ISO"
        )
        cmd_lines = _extract_step_cmd_lines(self.steps[compare_idx])
        self.assertTrue(cmd_lines, "Compare rebuilt ISO step must have a non-empty `run:` block")

        # 1. Must create a temporary directory under RUNNER_TEMP via `mktemp -d`.
        mktemp_var: str | None = None
        mktemp_assign_re = re.compile(
            r"""^(?:(?:local|readonly|export)\s+)?(?P<var>[A-Za-z_][A-Za-z0-9_]*)=['"]?\$\((?P<expr>.+)\)['"]?$"""
        )
        for ln in cmd_lines:
            m = mktemp_assign_re.match(ln)
            if not m:
                continue
            expr = m.group("expr")
            if (
                re.search(r"\bmktemp\b", expr)
                and re.search(r"(?:\s-[A-Za-z]*d[A-Za-z]*\b|--directory\b)", expr)
                and re.search(r"\$\{?RUNNER_TEMP\b", expr)
            ):
                mktemp_var = m.group("var")
                break
        self.assertIsNotNone(
            mktemp_var,
            "`Compare rebuilt ISO against published signed ISO` must create a temp dir under "
            "`RUNNER_TEMP` via `mktemp -d`",
        )
        assert mktemp_var is not None

        # 1b. Must enforce `chmod 700` on `$VERIFY_DIR`.
        chmod_700_re = re.compile(
            rf"""\bchmod\s+0?700(?:\s+--)?\s+['"]?\$(?:\{{{re.escape(mktemp_var)}\}}|{re.escape(mktemp_var)})['"]?(?:\s|$|;|&&|\|\|)"""
        )
        self.assertTrue(
            any(chmod_700_re.search(ln) for ln in cmd_lines),
            f"`Compare rebuilt ISO against published signed ISO` must enforce `chmod 700` on "
            f"`${mktemp_var}`",
        )

        # 2. Must freshly download SHA256SUMS and SHA256SUMS.asc into that temp dir.
        var_ref_pat = (
            rf"""['"]?\$(?:\{{{re.escape(mktemp_var)}\}}|{re.escape(mktemp_var)})(?:/[^'"\s]*)?['"]?"""
        )
        dl_dir_re = re.compile(rf"(?:\s-D|\s--dir)(?:\s+|=){var_ref_pat}(?:\s|$|;|&&|\|\|)")
        dl_manifest_re = re.compile(
            r"""(?:\s-p|\s--pattern)(?:\s+|=)['"]?SHA256SUMS['"]?(?:\s|$|;|&&|\|\|)"""
        )
        dl_sig_re = re.compile(
            r"""(?:\s-p|\s--pattern)(?:\s+|=)['"]?SHA256SUMS\.asc['"]?(?:\s|$|;|&&|\|\|)"""
        )
        gh_dl_lines = [
            ln for ln in cmd_lines if re.search(r"\bgh\s+release\s+download\b", ln)
        ]
        self.assertTrue(
            any(dl_dir_re.search(ln) and dl_manifest_re.search(ln) for ln in gh_dl_lines),
            f"`Compare rebuilt ISO against published signed ISO` must freshly download "
            f"`SHA256SUMS` into `${mktemp_var}`",
        )
        self.assertTrue(
            any(dl_dir_re.search(ln) and dl_sig_re.search(ln) for ln in gh_dl_lines),
            f"`Compare rebuilt ISO against published signed ISO` must freshly download "
            f"`SHA256SUMS.asc` into `${mktemp_var}`",
        )

        # 3. Must have ZERO `build-in` references anywhere in `Compare rebuilt ISO`,
        # and must pass fresh manifest/sig to verifier.
        step_lines = self.steps[compare_idx]
        step_run_line_ranges: set[int] = set()
        for start_line, end_line, _ in _extract_run_blocks(step_lines):
            step_run_line_ranges.update(range(start_line, end_line + 1))
        for lineno, raw in enumerate(step_lines, start=1):
            if lineno in step_run_line_ranges:
                continue
            code = _strip_yaml_comment(raw)
            self.assertNotIn(
                "build-in",
                code,
                f"`Compare rebuilt ISO against published signed ISO` must NOT reference "
                f"`build-in`: {code!r}",
            )
        for ln in cmd_lines:
            self.assertNotIn(
                "build-in",
                ln,
                f"`Compare rebuilt ISO against published signed ISO` must NOT reference "
                f"`build-in`: {ln!r}",
            )
        parity_lines = [ln for ln in cmd_lines if re.search(r"\bverify-iso-parity\b", ln)]
        self.assertTrue(
            parity_lines,
            "`Compare rebuilt ISO against published signed ISO` must invoke `verify-iso-parity`",
        )
        manifest_arg_re = re.compile(
            rf"""--manifest(?:\s+|=)['"]?\$(?:\{{{re.escape(mktemp_var)}\}}|{re.escape(mktemp_var)})(?:/[^'"\s]*)?/SHA256SUMS['"]?(?:\s|$|\)|;|&&|\|\|)"""
        )
        sig_arg_re = re.compile(
            rf"""--sig(?:\s+|=)['"]?\$(?:\{{{re.escape(mktemp_var)}\}}|{re.escape(mktemp_var)})(?:/[^'"\s]*)?/SHA256SUMS\.asc['"]?(?:\s|$|\)|;|&&|\|\|)"""
        )
        for ln in parity_lines:
            self.assertRegex(
                ln,
                manifest_arg_re,
                f"`verify-iso-parity` must pass freshly downloaded `SHA256SUMS` under "
                f"`${mktemp_var}`: {ln!r}",
            )
            self.assertRegex(
                ln,
                sig_arg_re,
                f"`verify-iso-parity` must pass freshly downloaded `SHA256SUMS.asc` under "
                f"`${mktemp_var}`: {ln!r}",
            )

        # 4. Must clean up `.verifier` and `"$VERIFY_DIR"` via an `EXIT` trap.
        exit_trap_cmds = _extract_exit_trap_commands(cmd_lines)
        self.assertTrue(
            exit_trap_cmds,
            "`Compare rebuilt ISO against published signed ISO` must register an `EXIT` trap",
        )
        rm_verifier_in_trap_re = re.compile(
            r"""\brm\s+(?:-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*|-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*|-r\s+-f|-f\s+-r)"""
            r"""(?:\s+--)?(?:\s+[^\s;&|]+)*\s+['"]?(?:\$GITHUB_WORKSPACE/|\$\{GITHUB_WORKSPACE\}/)?\.verifier['"]?(?:\s|$|;|&&|\|\|)"""
        )
        self.assertTrue(
            any(rm_verifier_in_trap_re.search(tc) for tc in exit_trap_cmds),
            f"`Compare rebuilt ISO against published signed ISO` `EXIT` trap must remove "
            f"`.verifier`, got trap commands: {exit_trap_cmds!r}",
        )
        rm_verify_dir_in_trap_re = re.compile(
            r"""\brm\s+(?:-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*|-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*|-r\s+-f|-f\s+-r)"""
            r"""(?:\s+--)?(?:\s+[^\s;&|]+)*\s+"""
            rf""""\$(?:\{{{re.escape(mktemp_var)}(?::-[^}}]*)?\}}|{re.escape(mktemp_var)})"(?:\s|$|;|&&|\|\|)"""
        )
        self.assertTrue(
            any(rm_verify_dir_in_trap_re.search(tc) for tc in exit_trap_cmds),
            f'`Compare rebuilt ISO against published signed ISO` `EXIT` trap must remove '
            f'`"${mktemp_var}"`, got trap commands: {exit_trap_cmds!r}',
        )


if __name__ == "__main__":
    unittest.main()
