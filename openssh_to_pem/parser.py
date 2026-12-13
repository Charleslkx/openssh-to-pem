"""OpenSSH private key (openssh-key-v1) wire-format parser and detector."""

from __future__ import annotations

import base64
import binascii
import struct
from dataclasses import dataclass

from .asn1 import (
    DSAPrivateKeyData,
    EC_CURVE_SPECS,
    ECDSAPrivateKeyData,
    Ed25519PrivateKeyData,
    ParsedPrivateKey,
    RSAPrivateKeyData,
)
from .errors import AlreadyPemError, OpenSSHToPemError, UnsupportedKeyTypeError

OPENSSH_HEADER = "-----BEGIN OPENSSH PRIVATE KEY-----"
OPENSSH_FOOTER = "-----END OPENSSH PRIVATE KEY-----"
AUTH_MAGIC = b"openssh-key-v1\x00"

PEM_HEADERS = (
    "-----BEGIN PRIVATE KEY-----",
    "-----BEGIN ENCRYPTED PRIVATE KEY-----",
    "-----BEGIN RSA PRIVATE KEY-----",
    "-----BEGIN EC PRIVATE KEY-----",
    "-----BEGIN DSA PRIVATE KEY-----",
)

PUBLIC_KEY_PREFIXES = (
    "ssh-rsa ",
    "ssh-ed25519 ",
    "ssh-dss ",
    "ecdsa-sha2-",
    "sk-ssh-ed25519@openssh.com ",
    "sk-ecdsa-sha2-nistp256@openssh.com ",
)

HARDWARE_KEY_PREFIXES = ("sk-ssh-", "sk-ecdsa-")


class _WireReader:
    def __init__(self, data: bytes) -> None:
        self._data = data
        self._offset = 0

    @property
    def remaining(self) -> bytes:
        return self._data[self._offset :]

    def read_bytes(self, count: int) -> bytes:
        if count < 0 or self._offset + count > len(self._data):
            raise OpenSSHToPemError("OpenSSH 私钥数据截断或格式损坏。")
        chunk = self._data[self._offset : self._offset + count]
        self._offset += count
        return chunk

    def read_uint32(self) -> int:
        return struct.unpack(">I", self.read_bytes(4))[0]

    def read_string(self) -> bytes:
        length = self.read_uint32()
        return self.read_bytes(length)

    def read_utf8(self) -> str:
        raw = self.read_string()
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return raw.decode("latin-1")

    def read_mpint(self) -> int:
        raw = self.read_string()
        if not raw:
            return 0
        if raw[0] & 0x80:
            raise OpenSSHToPemError("OpenSSH 私钥包含无效的负整数参数。")
        return int.from_bytes(raw, "big")


@dataclass(frozen=True)
class OpenSSHEnvelope:
    cipher_name: str
    kdf_name: str
    kdf_options: bytes
    num_keys: int
    public_key_blob: bytes
    key_type: str
    private_section: bytes

    @property
    def is_encrypted(self) -> bool:
        return self.cipher_name != "none" or self.kdf_name != "none"


def is_openssh_private_key(data: bytes) -> bool:
    """Quickly check whether bytes look like an OpenSSH private key."""
    try:
        text = data.decode("utf-8", errors="ignore")
    except Exception:
        return False
    return OPENSSH_HEADER in text and OPENSSH_FOOTER in text


def detect_pem_header(data: bytes) -> str | None:
    """Return the matching PEM header if data is already a PEM private key."""
    text = data.decode("utf-8", errors="ignore")
    for header in PEM_HEADERS:
        if header in text:
            return header
    return None


def _extract_openssh_payload(data: bytes) -> bytes:
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError as exc:
        raise OpenSSHToPemError("输入不是有效的文本格式密钥文件。") from exc

    stripped = text.strip()
    if not stripped:
        raise OpenSSHToPemError("输入内容为空。")

    for pem_header in PEM_HEADERS:
        if pem_header in stripped:
            raise AlreadyPemError(f"输入文件已经是 PEM 格式（{pem_header}）。")

    if any(stripped.startswith(prefix) for prefix in PUBLIC_KEY_PREFIXES):
        raise OpenSSHToPemError("输入内容是 SSH 公钥，而非私钥。")

    if "PuTTY-User-Key-File-" in stripped:
        raise OpenSSHToPemError("输入内容是 PuTTY (PPK) 格式私钥，而非 OpenSSH 格式。")

    start = stripped.find(OPENSSH_HEADER)
    end = stripped.find(OPENSSH_FOOTER)
    if start == -1 or end == -1 or end <= start:
        raise OpenSSHToPemError(
            "未检测到有效的 OpenSSH 私钥标记（-----BEGIN OPENSSH PRIVATE KEY-----）。"
        )

    b64_body = "".join(stripped[start + len(OPENSSH_HEADER) : end].split())
    try:
        return base64.b64decode(b64_body, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise OpenSSHToPemError("OpenSSH 私钥 Base64 解码失败，文件可能已损坏。") from exc


def parse_openssh_envelope(data: bytes) -> OpenSSHEnvelope:
    """Parse the outer openssh-key-v1 envelope without requiring decryption."""
    raw = _extract_openssh_payload(data)
    if not raw.startswith(AUTH_MAGIC):
        raise OpenSSHToPemError("OpenSSH 私钥魔数不匹配，不是有效的 openssh-key-v1 格式。")

    reader = _WireReader(raw[len(AUTH_MAGIC) :])
    cipher_name = reader.read_utf8()
    kdf_name = reader.read_utf8()
    kdf_options = reader.read_string()
    num_keys = reader.read_uint32()

    if num_keys != 1:
        raise OpenSSHToPemError(f"暂只支持包含单个密钥的文件，当前文件包含 {num_keys} 个密钥。")

    public_key_blob = reader.read_string()
    private_section = reader.read_string()

    pub_reader = _WireReader(public_key_blob)
    key_type = pub_reader.read_utf8()

    return OpenSSHEnvelope(
        cipher_name=cipher_name,
        kdf_name=kdf_name,
        kdf_options=kdf_options,
        num_keys=num_keys,
        public_key_blob=public_key_blob,
        key_type=key_type,
        private_section=private_section,
    )


def parse_unencrypted_openssh_key(data: bytes) -> ParsedPrivateKey:
    """Parse an unencrypted OpenSSH private key directly in pure Python."""
    envelope = parse_openssh_envelope(data)
    if envelope.is_encrypted:
        raise OpenSSHToPemError("私钥已加密，需先解密后才能解析私钥参数。")

    return parse_private_section(envelope.private_section)


def parse_private_section(section: bytes) -> ParsedPrivateKey:
    """Parse the decrypted private-key section of an openssh-key-v1 blob."""
    reader = _WireReader(section)
    check1 = reader.read_uint32()
    check2 = reader.read_uint32()
    if check1 != check2:
        raise OpenSSHToPemError("私钥校验值不匹配，数据损坏或解密密码错误。")

    key_type = reader.read_utf8()

    if key_type.startswith(HARDWARE_KEY_PREFIXES):
        raise UnsupportedKeyTypeError(
            f"不支持硬件安全密钥类型（{key_type}）：私钥存储在硬件令牌内，无法导出为 PEM。"
        )

    if key_type == "ssh-rsa":
        n = reader.read_mpint()
        e = reader.read_mpint()
        d = reader.read_mpint()
        iqmp = reader.read_mpint()
        p = reader.read_mpint()
        q = reader.read_mpint()
        comment = reader.read_utf8()
        _verify_padding(reader.remaining)
        return RSAPrivateKeyData(n=n, e=e, d=d, iqmp=iqmp, p=p, q=q, comment=comment)

    if key_type.startswith("ecdsa-sha2-"):
        curve = reader.read_utf8()
        if curve not in EC_CURVE_SPECS:
            raise UnsupportedKeyTypeError(f"不支持的 ECDSA 曲线：{curve}")
        public_point = reader.read_string()
        d = reader.read_mpint()
        comment = reader.read_utf8()
        _verify_padding(reader.remaining)
        return ECDSAPrivateKeyData(curve=curve, public_point=public_point, d=d, comment=comment)

    if key_type == "ssh-ed25519":
        public_key = reader.read_string()
        sk = reader.read_string()
        comment = reader.read_utf8()
        _verify_padding(reader.remaining)
        if len(public_key) != 32 or len(sk) != 64:
            raise OpenSSHToPemError("Ed25519 私钥长度异常，文件可能已损坏。")
        if sk[32:] != public_key:
            raise OpenSSHToPemError("Ed25519 公私钥数据不一致。")
        return Ed25519PrivateKeyData(public_key=public_key, seed=sk[:32], comment=comment)

    if key_type == "ssh-dss":
        p = reader.read_mpint()
        q = reader.read_mpint()
        g = reader.read_mpint()
        y = reader.read_mpint()
        x = reader.read_mpint()
        comment = reader.read_utf8()
        _verify_padding(reader.remaining)
        return DSAPrivateKeyData(p=p, q=q, g=g, y=y, x=x, comment=comment)

    raise UnsupportedKeyTypeError(f"不支持的 OpenSSH 私钥算法：{key_type}")


def _verify_padding(padding: bytes) -> None:
    expected = bytes(range(1, len(padding) + 1))
    if padding != expected:
        raise OpenSSHToPemError("OpenSSH 私钥填充字节校验失败，文件可能已损坏。")
