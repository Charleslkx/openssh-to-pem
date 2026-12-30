"""Core conversion orchestration, inspection, batch discovery, and atomic 0600 I/O."""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Callable

from .asn1 import encode_pkcs8_pem, encode_traditional_pem
from .crypto_backend import (
    convert_with_cryptography,
    decrypt_openssh_via_ssh_keygen,
    encrypt_pem_via_openssl,
)
from .errors import (
    OpenSSHToPemError,
    PassphraseRequiredError,
    UnsupportedFormatError,
    UnsupportedKeyTypeError,
)
from .parser import (
    HARDWARE_KEY_PREFIXES,
    is_openssh_private_key,
    parse_openssh_envelope,
    parse_unencrypted_openssh_key,
)

MAX_KEY_FILE_BYTES = 1024 * 1024  # 1 MiB safety limit for directory scanning


class PemFormat(str, Enum):
    PKCS8 = "pkcs8"
    TRADITIONAL = "traditional"


@dataclass(frozen=True)
class KeyInspection:
    key_type: str
    algorithm: str
    encrypted: bool
    cipher: str
    kdf: str
    comment: str | None
    supported_formats: tuple[str, ...]


@dataclass(frozen=True)
class ConversionOptions:
    output_format: PemFormat = PemFormat.PKCS8
    input_passphrase: str | None = None
    output_passphrase: str | None = None
    decrypt: bool = False
    passphrase_provider: Callable[[str], str] | None = None


@dataclass(frozen=True)
class ConversionResult:
    pem_bytes: bytes
    key_type: str
    algorithm: str
    output_format: PemFormat
    input_encrypted: bool
    output_encrypted: bool
    comment: str
    backend: str


def _friendly_algorithm(key_type: str) -> str:
    if key_type == "ssh-rsa":
        return "rsa"
    if key_type == "ssh-ed25519":
        return "ed25519"
    if key_type == "ssh-dss":
        return "dsa"
    if key_type.startswith("ecdsa-sha2-"):
        return f"ecdsa-{key_type.removeprefix('ecdsa-sha2-')}"
    return key_type


def _supported_formats_for(key_type: str) -> tuple[str, ...]:
    if key_type.startswith(HARDWARE_KEY_PREFIXES):
        return ()
    if key_type == "ssh-ed25519":
        return (PemFormat.PKCS8.value,)
    if key_type in {"ssh-rsa", "ssh-dss"} or key_type.startswith("ecdsa-sha2-"):
        return (PemFormat.PKCS8.value, PemFormat.TRADITIONAL.value)
    return ()


def inspect_bytes(data: bytes) -> KeyInspection:
    """Inspect OpenSSH private key metadata without modifying or decrypting it."""
    envelope = parse_openssh_envelope(data)
    comment: str | None = None
    if not envelope.is_encrypted:
        parsed = parse_unencrypted_openssh_key(data)
        comment = parsed.comment

    return KeyInspection(
        key_type=envelope.key_type,
        algorithm=_friendly_algorithm(envelope.key_type),
        encrypted=envelope.is_encrypted,
        cipher=envelope.cipher_name,
        kdf=envelope.kdf_name,
        comment=comment,
        supported_formats=_supported_formats_for(envelope.key_type),
    )


def inspect_file(path: Path | str) -> KeyInspection:
    file_path = Path(path)
    return inspect_bytes(file_path.read_bytes())


def convert_bytes(
    data: bytes,
    options: ConversionOptions | None = None,
    *,
    source_label: str = "<input>",
) -> ConversionResult:
    """Convert raw OpenSSH private key bytes into PEM bytes."""
    opts = options or ConversionOptions()
    envelope = parse_openssh_envelope(data)
    key_type = envelope.key_type
    algorithm = _friendly_algorithm(key_type)

    if key_type.startswith(HARDWARE_KEY_PREFIXES):
        raise UnsupportedKeyTypeError(
            f"不支持硬件安全密钥类型（{key_type}）：私钥存储在硬件令牌内，无法导出为 PEM。"
        )

    supported = _supported_formats_for(key_type)
    if not supported:
        raise UnsupportedKeyTypeError(f"不支持的 OpenSSH 私钥算法：{key_type}")
    if opts.output_format.value not in supported:
        if key_type == "ssh-ed25519":
            raise UnsupportedFormatError(
                "Ed25519 私钥没有传统 PEM（PKCS#1/SEC1）格式，请使用 PKCS#8 格式（--format pkcs8）。"
            )
        raise UnsupportedFormatError(
            f"算法 {algorithm} 不支持输出格式 {opts.output_format.value}。"
        )

    # Resolve input passphrase when key is encrypted
    in_pass: str | None = opts.input_passphrase
    if envelope.is_encrypted and not in_pass:
        if opts.passphrase_provider is not None:
            in_pass = opts.passphrase_provider(source_label)
        if not in_pass:
            raise PassphraseRequiredError(
                f"私钥 {source_label} 已加密，请提供解密密码（或交互式输入）。"
            )

    # Resolve output passphrase:
    # - explicit --decrypt -> None
    # - explicit new passphrase -> use it
    # - encrypted input without --decrypt -> preserve input passphrase by default
    # - unencrypted input without new passphrase -> None
    if opts.decrypt:
        out_pass: str | None = None
    elif opts.output_passphrase is not None:
        if not opts.output_passphrase:
            raise OpenSSHToPemError("新密码不能为空；如需输出明文 PEM 请使用 --decrypt。")
        out_pass = opts.output_passphrase
    elif envelope.is_encrypted:
        out_pass = in_pass
    else:
        out_pass = None

    # Fast path 1: Pure Python for unencrypted OpenSSH -> unencrypted PEM
    if not envelope.is_encrypted and out_pass is None:
        parsed = parse_unencrypted_openssh_key(data)
        pem_bytes = _encode_parsed_key(parsed, opts.output_format)
        return ConversionResult(
            pem_bytes=pem_bytes,
            key_type=key_type,
            algorithm=parsed.algorithm,
            output_format=opts.output_format,
            input_encrypted=False,
            output_encrypted=False,
            comment=parsed.comment,
            backend="pure-python",
        )

    # Fast path 2: Optional `cryptography` library in memory (no subprocesses/temp files)
    crypto_pem = convert_with_cryptography(
        data,
        input_passphrase=in_pass.encode("utf-8") if (envelope.is_encrypted and in_pass) else None,
        output_format=opts.output_format.value,
        output_passphrase=out_pass.encode("utf-8") if out_pass else None,
    )
    if crypto_pem is not None:
        comment = ""
        if not envelope.is_encrypted:
            comment = parse_unencrypted_openssh_key(data).comment
        return ConversionResult(
            pem_bytes=crypto_pem,
            key_type=key_type,
            algorithm=algorithm,
            output_format=opts.output_format,
            input_encrypted=envelope.is_encrypted,
            output_encrypted=out_pass is not None,
            comment=comment,
            backend="cryptography",
        )

    # Fallback path: zero-dependency hybrid (ssh-keygen decrypt -> pure-Python DER -> openssl encrypt)
    backend_parts: list[str] = []
    working_data = data
    if envelope.is_encrypted:
        assert in_pass is not None
        working_data = decrypt_openssh_via_ssh_keygen(data, in_pass)
        backend_parts.append("ssh-keygen")

    parsed = parse_unencrypted_openssh_key(working_data)
    pem_bytes = _encode_parsed_key(parsed, opts.output_format)
    backend_parts.append("pure-python")

    if out_pass is not None:
        pem_bytes = encrypt_pem_via_openssl(
            pem_bytes,
            output_format=opts.output_format.value,
            passphrase=out_pass,
            algorithm=parsed.algorithm,
        )
        backend_parts.append("openssl")

    return ConversionResult(
        pem_bytes=pem_bytes,
        key_type=key_type,
        algorithm=parsed.algorithm,
        output_format=opts.output_format,
        input_encrypted=envelope.is_encrypted,
        output_encrypted=out_pass is not None,
        comment=parsed.comment,
        backend="+".join(backend_parts),
    )


def _encode_parsed_key(parsed, output_format: PemFormat) -> bytes:
    if output_format == PemFormat.PKCS8:
        return encode_pkcs8_pem(parsed)
    if output_format == PemFormat.TRADITIONAL:
        return encode_traditional_pem(parsed)
    raise UnsupportedFormatError(f"不支持的输出格式：{output_format}")


def default_output_path(input_path: Path, out_dir: Path | None = None) -> Path:
    """Compute a non-destructive default output path for a given input key file."""
    if out_dir is not None:
        name = input_path.name if input_path.suffix.lower() == ".pem" else f"{input_path.name}.pem"
        candidate = out_dir / name
        if candidate.resolve() == input_path.resolve():
            return out_dir / f"{input_path.stem}.converted.pem"
        return candidate

    if input_path.suffix.lower() == ".pem":
        return input_path.with_name(f"{input_path.stem}.converted.pem")
    return input_path.with_name(f"{input_path.name}.pem")


def write_pem_atomic(path: Path, pem_bytes: bytes, *, force: bool = False) -> None:
    """Atomically write PEM bytes with 0600 permissions so the key is never world-readable."""
    if path.exists() and not force:
        raise FileExistsError(f"目标文件已存在：{path}（如需覆盖请添加 --force）")

    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_name = f".{path.name}.tmp.{secrets.token_hex(6)}"
    tmp_path = path.parent / tmp_name

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW

    fd = os.open(tmp_path, flags, 0o600)
    try:
        try:
            if os.name == "posix":
                os.chmod(fd, 0o600)
            handle = os.fdopen(fd, "wb")
        except Exception:
            os.close(fd)
            raise
        with handle:
            handle.write(pem_bytes)
            handle.flush()
            os.fsync(handle.fileno())
        if force:
            os.replace(tmp_path, path)
        else:
            # Publish only if no other writer has created the destination.
            os.link(tmp_path, path)
    finally:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass


def convert_file(
    input_path: Path | str,
    output_path: Path | str | None = None,
    options: ConversionOptions | None = None,
    *,
    force: bool = False,
    in_place: bool = False,
) -> tuple[Path, ConversionResult]:
    """Convert a single OpenSSH private key file and write the PEM file safely."""
    src = Path(input_path)
    if not src.exists():
        raise FileNotFoundError(f"找不到输入文件：{src}")
    if src.is_dir():
        raise OpenSSHToPemError(f"输入路径是目录而非文件：{src}")

    raw = src.read_bytes()
    result = convert_bytes(raw, options, source_label=str(src))

    if in_place:
        dst = src
        effective_force = True
    else:
        dst = Path(output_path) if output_path is not None else default_output_path(src)
        if dst.exists() and dst.samefile(src):
            raise OpenSSHToPemError("覆盖输入文件必须使用 --in-place。")
        effective_force = force

    write_pem_atomic(dst, result.pem_bytes, force=effective_force)
    return dst, result


def discover_openssh_keys(directory: Path, *, recursive: bool = False) -> list[Path]:
    """Scan a directory and return files that contain an OpenSSH private key header."""
    ignored_names = {"config", "known_hosts", "known_hosts.old", "authorized_keys", ".DS_Store"}
    iterator = directory.rglob("*") if recursive else directory.iterdir()
    found: list[Path] = []
    for entry in sorted(iterator):
        if not entry.is_file():
            continue
        if entry.name in ignored_names or entry.suffix.lower() == ".pub":
            continue
        try:
            if entry.stat().st_size > MAX_KEY_FILE_BYTES:
                continue
            head = entry.read_bytes()
        except OSError:
            continue
        if is_openssh_private_key(head):
            found.append(entry)
    return found
