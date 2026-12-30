"""End-to-end and unit test suite for openssh-to-pem."""

from __future__ import annotations

import base64
import json
import os
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from openssh_to_pem import (
    AlreadyPemError,
    ConversionOptions,
    OpenSSHToPemError,
    PassphraseError,
    PassphraseRequiredError,
    PemFormat,
    UnsupportedFormatError,
    convert_bytes,
    convert_file,
    inspect_file,
)
from openssh_to_pem.cli import main as cli_main
from openssh_to_pem.converter import write_pem_atomic

HAS_SSH_KEYGEN = shutil.which("ssh-keygen") is not None
HAS_OPENSSL = shutil.which("openssl") is not None
PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _gen_openssh_key(
    directory: Path,
    name: str,
    key_type: str,
    *,
    bits: int | None = None,
    passphrase: str = "",
    comment: str = "test@openssh-to-pem",
) -> tuple[Path, Path]:
    key_path = directory / name
    cmd = ["ssh-keygen", "-t", key_type, "-N", passphrase, "-C", comment, "-f", str(key_path), "-q"]
    if bits is not None:
        cmd.extend(["-b", str(bits)])
    subprocess.run(cmd, check=True)
    return key_path, directory / f"{name}.pub"


def _pub_key_core(pub_line: str) -> str:
    """Return '<type> <base64>' without trailing comment."""
    parts = pub_line.strip().split()
    return f"{parts[0]} {parts[1]}"


def _verify_pem_with_openssl(
    pem_path: Path,
    *,
    passphrase: str | None = None,
    check_subcmd: str | None = None,
) -> bytes:
    """Verify PEM parses cleanly in OpenSSL and return derived public key PEM."""
    env = os.environ.copy()
    cmd = ["openssl", "pkey", "-in", str(pem_path), "-pubout"]
    if passphrase is not None:
        env["_TEST_PEM_PASS"] = passphrase
        cmd.extend(["-passin", "env:_TEST_PEM_PASS"])
    proc = subprocess.run(cmd, capture_output=True, env=env)
    if proc.returncode != 0:
        raise AssertionError(
            f"openssl pkey failed for {pem_path}: {proc.stderr.decode(errors='replace')}"
        )

    if check_subcmd is not None:
        check_cmd = ["openssl", check_subcmd, "-in", str(pem_path), "-check", "-noout"]
        if passphrase is not None:
            check_cmd.extend(["-passin", "env:_TEST_PEM_PASS"])
        check_proc = subprocess.run(check_cmd, capture_output=True, env=env)
        if check_proc.returncode != 0:
            raise AssertionError(
                f"openssl {check_subcmd} -check failed: {check_proc.stderr.decode(errors='replace')}"
            )

    return proc.stdout


def _extract_ed25519_pub_from_ssh_pub(orig_pub_path: Path) -> bytes:
    """Decode the 32-byte Ed25519 public key from an OpenSSH .pub file."""
    parts = orig_pub_path.read_text(encoding="utf-8").strip().split()
    raw = base64.b64decode(parts[1])
    ktype_len = struct.unpack(">I", raw[:4])[0]
    offset = 4 + ktype_len
    pk_len = struct.unpack(">I", raw[offset : offset + 4])[0]
    return raw[offset + 4 : offset + 4 + pk_len]


def _verify_ed25519_pem_matches_ssh_pub(
    pem_path: Path, orig_pub_path: Path, *, passphrase: str | None = None
) -> None:
    """Verify OpenSSL derives the exact 32-byte Ed25519 public key from the PKCS#8 PEM."""
    env = os.environ.copy()
    cmd = ["openssl", "pkey", "-in", str(pem_path), "-pubout", "-outform", "DER"]
    if passphrase is not None:
        env["_TEST_PEM_PASS"] = passphrase
        cmd.extend(["-passin", "env:_TEST_PEM_PASS"])
    proc = subprocess.run(cmd, capture_output=True, env=env)
    if proc.returncode != 0:
        raise AssertionError(
            f"openssl pkey -pubout failed on {pem_path}: {proc.stderr.decode(errors='replace')}"
        )
    # RFC 8410 Ed25519 SubjectPublicKeyInfo DER is 12-byte header + 32-byte raw public key
    spki_prefix = bytes.fromhex("302a300506032b6570032100")
    if not proc.stdout.startswith(spki_prefix) or len(proc.stdout) != 44:
        raise AssertionError(f"Unexpected Ed25519 SPKI DER output: {proc.stdout.hex()}")
    derived_pub = proc.stdout[12:]
    expected_pub = _extract_ed25519_pub_from_ssh_pub(orig_pub_path)
    if derived_pub != expected_pub:
        raise AssertionError(
            f"Ed25519 public key mismatch!\nExpected: {expected_pub.hex()}\nActual:   {derived_pub.hex()}"
        )


def _verify_pem_matches_ssh_pub(pem_path: Path, orig_pub_path: Path, *, passphrase: str = "") -> None:
    """Verify the converted PEM derives the exact same public key as the original .pub file."""
    pub_text = orig_pub_path.read_text(encoding="utf-8").strip()
    if pub_text.startswith("ssh-ed25519 "):
        _verify_ed25519_pem_matches_ssh_pub(
            pem_path, orig_pub_path, passphrase=passphrase or None
        )
        return

    env = os.environ.copy()
    cmd = ["ssh-keygen", "-y", "-f", str(pem_path)]
    if passphrase:
        ask = pem_path.parent / f".ask_{pem_path.name}.sh"
        ask.write_text('#!/bin/sh\nprintf "%s" "$_TEST_SSH_PASS"\n', encoding="utf-8")
        os.chmod(ask, 0o700)
        env["SSH_ASKPASS"] = str(ask)
        env["SSH_ASKPASS_REQUIRE"] = "force"
        env["DISPLAY"] = "test:0"
        env["_TEST_SSH_PASS"] = passphrase
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            env=env,
            start_new_session=True,
        )
    else:
        proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, env=env)

    if proc.returncode != 0:
        raise AssertionError(f"ssh-keygen -y failed on {pem_path}: {proc.stderr}")

    expected = _pub_key_core(pub_text)
    actual = _pub_key_core(proc.stdout)
    if actual != expected:
        raise AssertionError(f"Public key mismatch!\nExpected: {expected}\nActual:   {actual}")


@unittest.skipUnless(HAS_SSH_KEYGEN and HAS_OPENSSL, "Requires ssh-keygen and openssl")
class TestKeyConversions(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmpdir.name)

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def test_unencrypted_rsa_pkcs8_and_traditional(self) -> None:
        src, pub = _gen_openssh_key(self.tmp, "id_rsa", "rsa", bits=2048)

        # PKCS#8
        out_pkcs8, res_pkcs8 = convert_file(src, self.tmp / "rsa_pkcs8.pem")
        self.assertEqual(res_pkcs8.algorithm, "rsa")
        self.assertEqual(res_pkcs8.backend, "pure-python")
        self.assertFalse(res_pkcs8.output_encrypted)
        self.assertTrue(out_pkcs8.read_text().startswith("-----BEGIN PRIVATE KEY-----\n"))
        self.assertEqual(stat.S_IMODE(out_pkcs8.stat().st_mode), 0o600)
        pub_from_pkcs8 = _verify_pem_with_openssl(out_pkcs8, check_subcmd="rsa")
        _verify_pem_matches_ssh_pub(out_pkcs8, pub)

        # Traditional PKCS#1
        out_trad, res_trad = convert_file(
            src,
            self.tmp / "rsa_trad.pem",
            ConversionOptions(output_format=PemFormat.TRADITIONAL),
        )
        self.assertTrue(out_trad.read_text().startswith("-----BEGIN RSA PRIVATE KEY-----\n"))
        self.assertEqual(res_trad.backend, "pure-python")
        pub_from_trad = _verify_pem_with_openssl(out_trad, check_subcmd="rsa")
        self.assertEqual(pub_from_pkcs8, pub_from_trad)
        _verify_pem_matches_ssh_pub(out_trad, pub)

    def test_unencrypted_ecdsa_all_curves(self) -> None:
        for bits, expected_alg in [(256, "ecdsa-nistp256"), (384, "ecdsa-nistp384"), (521, "ecdsa-nistp521")]:
            with self.subTest(bits=bits):
                src, pub = _gen_openssh_key(self.tmp, f"id_ecdsa_{bits}", "ecdsa", bits=bits)

                out_pkcs8, res_pkcs8 = convert_file(src, self.tmp / f"ec_{bits}_pkcs8.pem")
                self.assertEqual(res_pkcs8.algorithm, expected_alg)
                self.assertTrue(out_pkcs8.read_text().startswith("-----BEGIN PRIVATE KEY-----\n"))
                pub_pkcs8 = _verify_pem_with_openssl(out_pkcs8, check_subcmd="ec")
                _verify_pem_matches_ssh_pub(out_pkcs8, pub)

                out_trad, _ = convert_file(
                    src,
                    self.tmp / f"ec_{bits}_trad.pem",
                    ConversionOptions(output_format=PemFormat.TRADITIONAL),
                )
                self.assertTrue(out_trad.read_text().startswith("-----BEGIN EC PRIVATE KEY-----\n"))
                pub_trad = _verify_pem_with_openssl(out_trad, check_subcmd="ec")
                self.assertEqual(pub_pkcs8, pub_trad)
                _verify_pem_matches_ssh_pub(out_trad, pub)

    def test_unencrypted_ed25519_pkcs8_and_traditional_rejected(self) -> None:
        src, pub = _gen_openssh_key(self.tmp, "id_ed25519", "ed25519")

        out_pkcs8, res = convert_file(src, self.tmp / "ed25519_pkcs8.pem")
        self.assertEqual(res.algorithm, "ed25519")
        self.assertEqual(res.backend, "pure-python")
        self.assertTrue(out_pkcs8.read_text().startswith("-----BEGIN PRIVATE KEY-----\n"))
        _verify_pem_with_openssl(out_pkcs8)
        _verify_pem_matches_ssh_pub(out_pkcs8, pub)

        with self.assertRaises(UnsupportedFormatError):
            convert_file(
                src,
                self.tmp / "ed25519_trad.pem",
                ConversionOptions(output_format=PemFormat.TRADITIONAL),
            )

    def test_encrypted_keys_preserve_decrypt_and_reencrypt(self) -> None:
        old_pass = "s3cr3t-old-pass!"
        new_pass = "n3w-str0ng-pass!"

        for ktype, bits in [("rsa", 2048), ("ecdsa", 256), ("ed25519", None)]:
            with self.subTest(ktype=ktype):
                src, pub = _gen_openssh_key(
                    self.tmp, f"enc_{ktype}", ktype, bits=bits, passphrase=old_pass
                )

                # Missing passphrase must fail
                with self.assertRaises(PassphraseRequiredError):
                    convert_bytes(src.read_bytes())

                # Wrong passphrase must fail
                with self.assertRaises(PassphraseError):
                    convert_bytes(
                        src.read_bytes(),
                        ConversionOptions(input_passphrase="wrong-password"),
                    )

                # Default preserves passphrase -> encrypted PKCS#8
                out_keep, res_keep = convert_file(
                    src,
                    self.tmp / f"enc_{ktype}_keep.pem",
                    ConversionOptions(input_passphrase=old_pass),
                )
                self.assertTrue(res_keep.input_encrypted)
                self.assertTrue(res_keep.output_encrypted)
                self.assertTrue(
                    out_keep.read_text().startswith("-----BEGIN ENCRYPTED PRIVATE KEY-----\n")
                )
                pub_keep = _verify_pem_with_openssl(out_keep, passphrase=old_pass)

                # Explicit decrypt -> unencrypted PKCS#8
                out_dec, res_dec = convert_file(
                    src,
                    self.tmp / f"enc_{ktype}_dec.pem",
                    ConversionOptions(input_passphrase=old_pass, decrypt=True),
                )
                self.assertTrue(res_dec.input_encrypted)
                self.assertFalse(res_dec.output_encrypted)
                self.assertTrue(out_dec.read_text().startswith("-----BEGIN PRIVATE KEY-----\n"))
                pub_dec = _verify_pem_with_openssl(out_dec)
                self.assertEqual(pub_keep, pub_dec)
                _verify_pem_matches_ssh_pub(out_dec, pub)

                # Re-encrypt with new passphrase
                out_reenc, res_reenc = convert_file(
                    src,
                    self.tmp / f"enc_{ktype}_reenc.pem",
                    ConversionOptions(input_passphrase=old_pass, output_passphrase=new_pass),
                )
                self.assertTrue(res_reenc.output_encrypted)
                pub_reenc = _verify_pem_with_openssl(out_reenc, passphrase=new_pass)
                self.assertEqual(pub_keep, pub_reenc)

    def test_encrypted_traditional_pem_for_rsa_and_ecdsa(self) -> None:
        passphrase = "trad-secret-pass"
        for ktype, header in [("rsa", "RSA PRIVATE KEY"), ("ecdsa", "EC PRIVATE KEY")]:
            with self.subTest(ktype=ktype):
                src, _ = _gen_openssh_key(self.tmp, f"trad_enc_{ktype}", ktype, passphrase=passphrase)
                out, res = convert_file(
                    src,
                    self.tmp / f"trad_enc_{ktype}.pem",
                    ConversionOptions(
                        output_format=PemFormat.TRADITIONAL,
                        input_passphrase=passphrase,
                    ),
                )
                self.assertTrue(res.output_encrypted)
                content = out.read_text()
                self.assertTrue(content.startswith(f"-----BEGIN {header}-----\n"))
                self.assertIn("Proc-Type: 4,ENCRYPTED", content)
                _verify_pem_with_openssl(out, passphrase=passphrase)

    def test_encrypt_unencrypted_input_on_output(self) -> None:
        src, _ = _gen_openssh_key(self.tmp, "plain_ed25519", "ed25519")
        out, res = convert_file(
            src,
            self.tmp / "now_encrypted.pem",
            ConversionOptions(output_passphrase="brand-new-pass"),
        )
        self.assertFalse(res.input_encrypted)
        self.assertTrue(res.output_encrypted)
        self.assertTrue(out.read_text().startswith("-----BEGIN ENCRYPTED PRIVATE KEY-----\n"))
        _verify_pem_with_openssl(out, passphrase="brand-new-pass")

    def test_inspect_unencrypted_and_encrypted(self) -> None:
        plain, _ = _gen_openssh_key(self.tmp, "plain_ed", "ed25519", comment="alice@host")
        info = inspect_file(plain)
        self.assertEqual(info.key_type, "ssh-ed25519")
        self.assertEqual(info.algorithm, "ed25519")
        self.assertFalse(info.encrypted)
        self.assertEqual(info.comment, "alice@host")
        self.assertEqual(info.supported_formats, ("pkcs8",))

        enc, _ = _gen_openssh_key(self.tmp, "enc_rsa", "rsa", bits=2048, passphrase="abc")
        info2 = inspect_file(enc)
        self.assertEqual(info2.key_type, "ssh-rsa")
        self.assertTrue(info2.encrypted)
        self.assertNotEqual(info2.cipher, "none")
        self.assertEqual(info2.supported_formats, ("pkcs8", "traditional"))


@unittest.skipUnless(HAS_SSH_KEYGEN and HAS_OPENSSL, "Requires ssh-keygen and openssl")
class TestSafetyAndCLI(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmpdir.name)

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def test_concurrent_destination_is_preserved(self) -> None:
        dst = self.tmp / "key.pem"
        with patch("os.fsync", side_effect=lambda fd: dst.write_bytes(b"other writer")):
            with self.assertRaises(FileExistsError):
                write_pem_atomic(dst, b"new")
        self.assertEqual(dst.read_bytes(), b"other writer")
        self.assertEqual(list(self.tmp.iterdir()), [dst])

    def test_empty_output_password_never_writes_plaintext(self) -> None:
        src, _ = _gen_openssh_key(self.tmp, "key", "ed25519", passphrase="secret")
        original = src.read_bytes()
        with self.assertRaises(OpenSSHToPemError):
            convert_file(src, options=ConversionOptions(input_passphrase="secret",
                                                       output_passphrase=""), in_place=True)
        self.assertEqual(src.read_bytes(), original)

    def test_batch_force_refuses_colliding_outputs(self) -> None:
        for name in ("first", "second"):
            (self.tmp / name).mkdir()
            _gen_openssh_key(self.tmp / name, "key", "ed25519")
        out = self.tmp / "out"
        self.assertNotEqual(cli_main([str(self.tmp), "-r", "--out-dir", str(out), "-f", "-q"]), 0)
        self.assertFalse((out / "key.pem").exists())

    def test_force_cannot_overwrite_an_input(self) -> None:
        src, _ = _gen_openssh_key(self.tmp, "key", "ed25519")
        other, _ = _gen_openssh_key(self.tmp, "key.pem", "ed25519")
        original = other.read_bytes()
        self.assertNotEqual(cli_main([str(src), str(other), "-f", "-q"]), 0)
        self.assertEqual(other.read_bytes(), original)

    def test_overwrite_protection_and_force_and_in_place(self) -> None:
        src, pub = _gen_openssh_key(self.tmp, "id_ed25519", "ed25519")
        out = self.tmp / "id_ed25519.pem"
        out.write_text("existing-content", encoding="utf-8")

        # Without --force, must refuse to overwrite
        rc = cli_main([str(src), "-q"])
        self.assertEqual(rc, 1)
        self.assertEqual(out.read_text(encoding="utf-8"), "existing-content")

        # With --force, overwrites cleanly
        rc = cli_main([str(src), "--force", "-q"])
        self.assertEqual(rc, 0)
        self.assertTrue(out.read_text().startswith("-----BEGIN PRIVATE KEY-----\n"))
        self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)

        # --in-place atomically replaces source file
        rc = cli_main([str(src), "--in-place", "-q"])
        self.assertEqual(rc, 0)
        self.assertTrue(src.read_text().startswith("-----BEGIN PRIVATE KEY-----\n"))
        self.assertEqual(stat.S_IMODE(src.stat().st_mode), 0o600)
        _verify_pem_matches_ssh_pub(src, pub)

    def test_batch_directory_conversion_skips_non_keys(self) -> None:
        keys_dir = self.tmp / "keys"
        sub_dir = keys_dir / "nested"
        keys_dir.mkdir()
        sub_dir.mkdir()

        _gen_openssh_key(keys_dir, "k1", "ed25519")
        _gen_openssh_key(keys_dir, "k2", "ecdsa", bits=256)
        _gen_openssh_key(sub_dir, "k3", "rsa", bits=2048)
        (keys_dir / "known_hosts").write_text("example.com ssh-ed25519 AAAA\n", encoding="utf-8")
        (keys_dir / "config").write_text("Host *\n  User test\n", encoding="utf-8")

        out_dir = self.tmp / "out_nonrec"
        rc = cli_main([str(keys_dir), "--out-dir", str(out_dir), "-q"])
        self.assertEqual(rc, 0)
        self.assertEqual(sorted(p.name for p in out_dir.iterdir()), ["k1.pem", "k2.pem"])

        out_rec = self.tmp / "out_rec"
        rc = cli_main([str(keys_dir), "-r", "--out-dir", str(out_rec), "-q"])
        self.assertEqual(rc, 0)
        self.assertEqual(sorted(p.name for p in out_rec.iterdir()), ["k1.pem", "k2.pem", "k3.pem"])

    def test_cli_stdin_stdout_and_inspect_json(self) -> None:
        src, pub = _gen_openssh_key(self.tmp, "pipe_key", "ed25519")

        # Subprocess CLI invocation via top-level script
        proc = subprocess.run(
            [sys.executable, str(PROJECT_ROOT / "openssh_to_pem.py"), "-", "--stdout"],
            input=src.read_bytes(),
            capture_output=True,
            check=True,
        )
        pem_out = self.tmp / "from_stdout.pem"
        pem_out.write_bytes(proc.stdout)
        os.chmod(pem_out, 0o600)
        _verify_pem_with_openssl(pem_out)
        _verify_pem_matches_ssh_pub(pem_out, pub)

        # --inspect --json
        inspect_proc = subprocess.run(
            [sys.executable, str(PROJECT_ROOT / "openssh_to_pem.py"), str(src), "--inspect", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        data = json.loads(inspect_proc.stdout)
        self.assertEqual(len(data), 1)
        self.assertEqual(data[0]["algorithm"], "ed25519")
        self.assertFalse(data[0]["encrypted"])

    def test_cli_passphrase_via_env_and_file(self) -> None:
        src, pub = _gen_openssh_key(self.tmp, "env_key", "ed25519", passphrase="env-password")
        pass_file = self.tmp / "newpass.txt"
        pass_file.write_text("file-new-password\n", encoding="utf-8")

        env = os.environ.copy()
        env["TEST_IN_PASS"] = "env-password"
        out_path = self.tmp / "env_out.pem"
        proc = subprocess.run(
            [
                sys.executable,
                str(PROJECT_ROOT / "openssh_to_pem.py"),
                str(src),
                "-o",
                str(out_path),
                "--passphrase-env",
                "TEST_IN_PASS",
                "--new-passphrase-file",
                str(pass_file),
            ],
            capture_output=True,
            text=True,
            env=env,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        _verify_pem_with_openssl(out_path, passphrase="file-new-password")

    def test_error_detection_edge_cases(self) -> None:
        src, pub = _gen_openssh_key(self.tmp, "edge_rsa", "rsa", bits=2048)
        pem_path, _ = convert_file(src, self.tmp / "already.pem")

        # Already PEM
        with self.assertRaises(AlreadyPemError):
            convert_bytes(pem_path.read_bytes())

        # Public key instead of private key
        with self.assertRaises(OpenSSHToPemError):
            convert_bytes(pub.read_bytes())

        # PuTTY PPK
        with self.assertRaises(OpenSSHToPemError):
            convert_bytes(b"PuTTY-User-Key-File-3: ssh-rsa\n")

        # Corrupted Base64 / magic
        with self.assertRaises(OpenSSHToPemError):
            convert_bytes(
                b"-----BEGIN OPENSSH PRIVATE KEY-----\nnot-valid-b64!!!\n-----END OPENSSH PRIVATE KEY-----\n"
            )

        # Invalid CLI argument combinations return exit code 2
        self.assertEqual(cli_main([str(src), "--decrypt", "--encrypt"]), 2)
        self.assertEqual(cli_main([str(src), "--stdout", "-o", str(self.tmp / "x.pem")]), 2)


if __name__ == "__main__":
    unittest.main()
