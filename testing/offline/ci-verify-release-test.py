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
VERIFIER = ROOT / "scripts" / "ci-verify-release.py"
WORKFLOW = ROOT / ".github" / "workflows" / "release.yml"

EXPECTED_ACTION_REFS = (
    "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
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

    def detach_sign(self, data_path: Path, sig_path: Path, *, signer_fpr: str) -> None:
        self._run_gpg(
            [
                "--batch",
                "--yes",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                "",
                "--armor",
                "--detach-sign",
                "--local-user",
                signer_fpr,
                "--output",
                str(sig_path),
                str(data_path),
            ]
        )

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


def run_verifier(args: list[str]) -> subprocess.CompletedProcess[str]:
    """Invoke scripts/ci-verify-release.py via subprocess with isolated GNUPGHOME."""
    if not VERIFIER.is_file():
        raise AssertionError(f"missing verifier script: {VERIFIER}")
    env = dict(os.environ)
    env.pop("GNUPGHOME", None)
    return subprocess.run(
        [sys.executable, str(VERIFIER), *args],
        env=env,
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

    def write_signed_manifest(
        self,
        content: str | bytes,
        *,
        signer_fpr: str | None = None,
        subdir: str = "",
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
        gpg.detach_sign(manifest, sig, signer_fpr=signer_fpr or gpg.prod_fpr)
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
                self.assertNotEqual(
                    proc.returncode,
                    0,
                    f"expected invalid tag {tag!r} to fail closed, stdout={proc.stdout!r}",
                )
                self.assertEqual(proc.stdout, "")
                self.assertTrue(proc.stderr.strip(), f"expected error on stderr for {tag!r}")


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
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, "")
        self.assertTrue(proc.stderr.strip())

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
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, "")
        self.assertTrue(proc.stderr.strip())

    def test_rejects_wrong_version_repo_asset_n2(self) -> None:
        assets = self._write_assets(
            [
                "avalonos-0.4.5-signed-repo.tar",
                "SHA256SUMS",
                "SHA256SUMS.asc",
            ]
        )
        proc = run_verifier(["select-repo-asset", "--tag", "v0.4.6", "--assets-file", str(assets)])
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, "")
        self.assertTrue(proc.stderr.strip())

    def test_rejects_duplicate_matching_asset_line(self) -> None:
        for asset in ("avalonos-0.4.6-signed-repo.tar", "avalonos-signed-repo.tar"):
            with self.subTest(asset=asset):
                assets = self._write_assets([asset, "SHA256SUMS", asset])
                proc = run_verifier(
                    ["select-repo-asset", "--tag", "v0.4.6", "--assets-file", str(assets)]
                )
                self.assertNotEqual(proc.returncode, 0)
                self.assertEqual(proc.stdout, "")
                self.assertTrue(proc.stderr.strip())

    def test_rejects_invalid_tag_in_selector(self) -> None:
        assets = self._write_assets(["avalonos-signed-repo.tar"])
        proc = run_verifier(["select-repo-asset", "--tag", "main", "--assets-file", str(assets)])
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, "")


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
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("release has no signed SHA256SUMS.asc", proc.stderr)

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
        self.assertNotEqual(proc.returncode, 0)
        self.assertTrue(proc.stderr.strip())

    def test_rogue_key_signature_rejected_n4(self) -> None:
        gpg = get_gpg_fixture()
        h1 = sha256_bytes(b"iso-content")
        manifest, sig = self.write_signed_manifest(
            f"{h1}  AvalonOS-netinst-x86_64.iso\n",
            signer_fpr=gpg.rogue_fpr,
        )
        # Verify against prod pubkey + prod fingerprint (key not in keyring)
        # AND against rogue pubkey + prod fingerprint (fingerprint pin check).
        for label, key_path in (("prod_key", gpg.prod_pub), ("rogue_key_wrong_fpr", gpg.rogue_pub)):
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
                self.assertNotEqual(proc.returncode, 0)
                self.assertTrue(proc.stderr.strip())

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
        self.assertNotEqual(proc.returncode, 0)
        self.assertTrue(proc.stderr.strip())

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
                self.assertNotEqual(proc.returncode, 0)
                self.assertTrue(proc.stderr.strip())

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
        self.assertNotEqual(proc.returncode, 0)
        self.assertTrue(proc.stderr.strip())

    def test_malformed_hex_and_single_space_separator_rejected(self) -> None:
        gpg = get_gpg_fixture()
        good_hex = sha256_bytes(b"ok")
        bad_manifests = {
            "uppercase_hex": f"{good_hex.upper()}  AvalonOS-netinst-x86_64.iso\n",
            "short_hex": f"{good_hex[:-1]}  AvalonOS-netinst-x86_64.iso\n",
            "non_hex": f"{'g' * 64}  AvalonOS-netinst-x86_64.iso\n",
            "single_space": f"{good_hex} AvalonOS-netinst-x86_64.iso\n",
            "three_spaces": f"{good_hex}   AvalonOS-netinst-x86_64.iso\n",
            "binary_star_mode": f"{good_hex} *AvalonOS-netinst-x86_64.iso\n",
            "empty_manifest": "",
        }
        for label, content in bad_manifests.items():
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
                self.assertNotEqual(proc.returncode, 0)
                self.assertTrue(proc.stderr.strip())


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
        self.assertNotEqual(proc.returncode, 0)
        self.assertFalse(dest.exists(), "--dest must not be created when tarball SHA-256 mismatches")
        self.assertTrue(proc.stderr.strip())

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
        self.assertNotEqual(proc.returncode, 0)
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
        self.assertNotEqual(proc.returncode, 0)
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
        self.assertNotEqual(proc.returncode, 0)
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
        self.assertNotEqual(proc.returncode, 0)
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
        self.assertNotEqual(proc.returncode, 0)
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
        self.assertNotEqual(proc.returncode, 0)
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
        self.assertNotEqual(proc.returncode, 0)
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
        self.assertNotEqual(proc.returncode, 0)
        self.assertFalse(dest.exists())

    def test_missing_repomd_xml_rejected(self) -> None:
        tar_path, manifest, sig, dest = self._prepare_signed_tar(
            [
                file_member("pkg.rpm", b"orphan-rpm"),
            ],
            subdir="no_repomd",
        )
        proc = self._run_extract(tar_path, manifest, sig, dest)
        self.assertNotEqual(proc.returncode, 0)
        self.assertFalse(dest.exists())

    def test_member_count_exceeding_max_members_rejected(self) -> None:
        specs = [file_member("repodata/repomd.xml", b"<repomd/>")]
        specs.extend(file_member(f"pkg-{i}.rpm", b"rpm") for i in range(5))
        self.assertEqual(len(specs), 6)
        tar_path, manifest, sig, dest = self._prepare_signed_tar(specs, subdir="max_members")

        proc = self._run_extract(tar_path, manifest, sig, dest, extra_args=["--max-members", "5"])
        self.assertNotEqual(proc.returncode, 0)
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
        self.assertNotEqual(proc.returncode, 0)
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
        self.assertNotEqual(proc.returncode, 0)
        self.assertTrue(proc.stderr.strip())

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
        self.assertNotEqual(
            proc.returncode,
            0,
            f"expected trailing-slash dangling symlink --dest to fail closed, stdout={proc.stdout!r}",
        )
        self.assertTrue(proc.stderr.strip())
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
        self.assertNotEqual(proc.returncode, 0)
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
        self.assertNotEqual(proc.returncode, 0)
        self.assertFalse(dest.exists())
        self.assertTrue(proc.stderr.strip())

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
        self.assertNotEqual(proc.returncode, 0)
        self.assertFalse(dest.exists())
        self.assertTrue(proc.stderr.strip())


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
        return run_verifier(args)

    def test_positive_all_five_digests_and_signatures_match(self) -> None:
        fx = self._prepare_iso_fixture("parity_ok")
        proc = self._run_parity(fx)
        self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr!r}")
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

        for label, asc_path in (("nonexistent", missing_asc), ("empty", empty_asc)):
            with self.subTest(case=label):
                case_fx = dict(fx)
                case_fx["published_asc"] = asc_path
                proc = self._run_parity(case_fx, include_published_asc=True)
                self.assertNotEqual(
                    proc.returncode,
                    0,
                    f"expected {label} --published-asc to fail closed, stdout={proc.stdout!r}",
                )
                self.assertTrue(proc.stderr.strip())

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
                self.assertNotEqual(proc.returncode, 0)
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
        self.assertNotEqual(proc.returncode, 0)
        self.assertTrue(proc.stderr.strip())

    def test_published_sha256_disagrees_rejected(self) -> None:
        fx = self._prepare_iso_fixture("pub_sha_bad")
        pub_sha = fx["published_sha"]
        assert isinstance(pub_sha, Path)
        pub_sha.write_text(f"{'0' * 64}  {self.ISO_NAME}\n", encoding="utf-8")

        proc = self._run_parity(fx)
        self.assertNotEqual(proc.returncode, 0)
        self.assertTrue(proc.stderr.strip())

    def test_rebuilt_sha256_disagrees_rejected(self) -> None:
        fx = self._prepare_iso_fixture("rebuilt_sha_bad")
        rebuilt_sha = fx["rebuilt_sha"]
        assert isinstance(rebuilt_sha, Path)
        rebuilt_sha.write_text(f"{'f' * 64}  {self.ISO_NAME}\n", encoding="utf-8")

        proc = self._run_parity(fx)
        self.assertNotEqual(proc.returncode, 0)
        self.assertTrue(proc.stderr.strip())

    def test_iso_asc_signed_by_rogue_key_rejected(self) -> None:
        gpg = get_gpg_fixture()
        fx = self._prepare_iso_fixture("iso_rogue_asc")
        pub_iso = fx["published_iso"]
        pub_asc = fx["published_asc"]
        assert isinstance(pub_iso, Path) and isinstance(pub_asc, Path)
        gpg.detach_sign(pub_iso, pub_asc, signer_fpr=gpg.rogue_fpr)

        proc = self._run_parity(fx)
        self.assertNotEqual(proc.returncode, 0)
        self.assertTrue(proc.stderr.strip())


# ---------------------------------------------------------------------------
# 6. Static security contract checks on .github/workflows/release.yml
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

        # NO `contents: write` anywhere in the workflow (outside comments).
        for lineno, ln in enumerate(self.stripped_lines, start=1):
            self.assertNotRegex(
                ln,
                r"\bcontents\s*:\s*['\"]?write['\"]?\b",
                f"forbidden `contents: write` found on line {lineno}: {ln!r}",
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


if __name__ == "__main__":
    unittest.main()
