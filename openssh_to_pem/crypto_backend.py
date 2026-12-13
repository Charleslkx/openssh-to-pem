"""Cryptographic helpers for encrypted OpenSSH decryption and PEM encryption.

Uses the optional ``cryptography`` library in memory when available, and falls
back transparently to system ``ssh-keygen`` (via SSH_ASKPASS, avoiding argv
passphrase leaks) and ``openssl`` (via env: passphrase passing).
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path

from .errors import (
    BackendUnavailableError,
    OpenSSHToPemError,
    PassphraseError,
    UnsupportedFormatError,
)


def has_cryptography() -> bool:
    try:
        import cryptography  # noqa: F401
    except ImportError:
        return False
    return True


def convert_with_cryptography(
    raw_openssh: bytes,
    *,
    input_passphrase: bytes | None,
    output_format: str,
    output_passphrase: bytes | None,
) -> bytes | None:
    """Convert directly in memory using ``cryptography`` if installed.

    Returns PEM bytes if ``cryptography`` is available, or ``None`` if not installed.
    """
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519
    except ImportError:
        return None

    try:
        private_key = serialization.load_ssh_private_key(
            raw_openssh,
            password=input_passphrase,
        )
    except (ValueError, TypeError) as exc:
        msg = str(exc).lower()
        if "password" in msg or "passphrase" in msg or "decrypt" in msg or "incorrect" in msg:
            raise PassphraseError("私钥解密失败：密码不正确。") from exc
        raise OpenSSHToPemError(f"无法解析 OpenSSH 私钥：{exc}") from exc

    if output_format == "traditional":
        if isinstance(private_key, ed25519.Ed25519PrivateKey):
            raise UnsupportedFormatError(
                "Ed25519 私钥没有传统 PEM（PKCS#1/SEC1）格式，请使用 PKCS#8 格式（--format pkcs8）。"
            )
        priv_format = serialization.PrivateFormat.TraditionalOpenSSL
    elif output_format == "pkcs8":
        priv_format = serialization.PrivateFormat.PKCS8
    else:
        raise UnsupportedFormatError(f"不支持的输出格式：{output_format}")

    if output_passphrase:
        encryption = serialization.BestAvailableEncryption(output_passphrase)
    else:
        encryption = serialization.NoEncryption()

    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=priv_format,
        encryption_algorithm=encryption,
    )


def decrypt_openssh_via_ssh_keygen(raw_openssh: bytes, passphrase: str) -> bytes:
    """Strip encryption from an OpenSSH private key using ssh-keygen in a 0700 temp dir.

    Passphrase is supplied via SSH_ASKPASS + environment variable so it never
    appears in process command-line arguments.
    """
    ssh_keygen = shutil.which("ssh-keygen")
    if not ssh_keygen:
        raise BackendUnavailableError(
            "处理加密的 OpenSSH 私钥需要安装 Python cryptography 库，或系统中存在 ssh-keygen。"
        )

    with tempfile.TemporaryDirectory(prefix="openssh-to-pem-") as tmpdir:
        tmp_path = Path(tmpdir)
        os.chmod(tmp_path, 0o700)

        key_path = tmp_path / "key"
        _write_secret_file(key_path, raw_openssh)

        askpass_path = tmp_path / "askpass.sh"
        _write_secret_file(
            askpass_path,
            b'#!/bin/sh\nprintf "%s" "$_OPENSSH_TO_PEM_IN_PASS"\n',
            mode=0o700,
        )

        env = os.environ.copy()
        env["SSH_ASKPASS"] = str(askpass_path)
        env["SSH_ASKPASS_REQUIRE"] = "force"
        env["DISPLAY"] = env.get("DISPLAY") or "openssh-to-pem:0"
        env["_OPENSSH_TO_PEM_IN_PASS"] = passphrase

        proc = subprocess.run(
            [ssh_keygen, "-p", "-N", "", "-f", str(key_path)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            env=env,
            start_new_session=True,
        )

        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "").strip()
            lowered = err.lower()
            if "incorrect passphrase" in lowered or "load key" in lowered:
                raise PassphraseError("私钥解密失败：密码不正确。")
            raise OpenSSHToPemError(f"ssh-keygen 解密私钥失败：{err}")

        return key_path.read_bytes()


def encrypt_pem_via_openssl(
    unencrypted_pem: bytes,
    *,
    output_format: str,
    passphrase: str,
    algorithm: str,
) -> bytes:
    """Encrypt an unencrypted PEM private key using system openssl via env passphrase."""
    openssl = shutil.which("openssl")
    if not openssl:
        raise BackendUnavailableError(
            "输出加密 PEM 需要安装 Python cryptography 库，或系统中存在 openssl。"
        )

    env = os.environ.copy()
    env["_OPENSSH_TO_PEM_OUT_PASS"] = passphrase

    if output_format == "pkcs8":
        cmd = [
            openssl,
            "pkcs8",
            "-topk8",
            "-v2",
            "aes-256-cbc",
            "-v2prf",
            "hmacWithSHA256",
            "-passout",
            "env:_OPENSSH_TO_PEM_OUT_PASS",
        ]
        proc = subprocess.run(cmd, input=unencrypted_pem, capture_output=True, env=env)
        if proc.returncode != 0:
            err = proc.stderr.decode("utf-8", errors="replace").strip()
            raise OpenSSHToPemError(f"openssl 加密 PKCS#8 PEM 失败：{err}")
        return proc.stdout

    if output_format == "traditional":
        # OpenSSL 3 supports `pkey -traditional -aes256`; OpenSSL 1.1 uses `rsa`/`ec`/`dsa`.
        cmd = [
            openssl,
            "pkey",
            "-traditional",
            "-aes256",
            "-passout",
            "env:_OPENSSH_TO_PEM_OUT_PASS",
        ]
        proc = subprocess.run(cmd, input=unencrypted_pem, capture_output=True, env=env)
        if proc.returncode == 0 and proc.stdout:
            return proc.stdout

        legacy_subcmd = {
            "rsa": "rsa",
            "dsa": "dsa",
        }.get(algorithm, "ec" if algorithm.startswith("ecdsa-") else None)
        if legacy_subcmd:
            fallback_cmd = [
                openssl,
                legacy_subcmd,
                "-aes256",
                "-passout",
                "env:_OPENSSH_TO_PEM_OUT_PASS",
            ]
            proc2 = subprocess.run(
                fallback_cmd, input=unencrypted_pem, capture_output=True, env=env
            )
            if proc2.returncode == 0 and proc2.stdout:
                return proc2.stdout
            err = proc2.stderr.decode("utf-8", errors="replace").strip()
            raise OpenSSHToPemError(f"openssl 加密传统 PEM 失败：{err}")

        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise OpenSSHToPemError(f"openssl 加密传统 PEM 失败：{err}")

    raise UnsupportedFormatError(f"不支持的输出格式：{output_format}")


def _write_secret_file(path: Path, data: bytes, mode: int = 0o600) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, mode)
    try:
        if os.name == "posix":
            os.chmod(fd, mode)
        handle = os.fdopen(fd, "wb")
    except Exception:
        os.close(fd)
        raise
    with handle:
        handle.write(data)
    if os.name == "posix":
        current = stat.S_IMODE(os.stat(path).st_mode)
        if current != mode:
            os.chmod(path, mode)
