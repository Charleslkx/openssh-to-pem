"""Pure-Python ASN.1 DER encoder and PEM serializer for SSH private keys."""

from __future__ import annotations

import base64
from dataclasses import dataclass
from typing import Union

from .errors import UnsupportedFormatError

# Standard ASN.1 OIDs
OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1"
OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1"
OID_ED25519 = "1.3.101.112"
OID_DSA = "1.2.840.10040.4.1"

EC_CURVE_SPECS: dict[str, tuple[str, int]] = {
    "nistp256": ("1.2.840.10045.3.1.7", 32),  # prime256v1 / secp256r1
    "nistp384": ("1.3.132.0.34", 48),  # secp384r1
    "nistp521": ("1.3.132.0.35", 66),  # secp521r1
}


@dataclass(frozen=True)
class RSAPrivateKeyData:
    n: int
    e: int
    d: int
    iqmp: int
    p: int
    q: int
    comment: str = ""

    @property
    def algorithm(self) -> str:
        return "rsa"

    @property
    def key_bits(self) -> int:
        return self.n.bit_length()


@dataclass(frozen=True)
class ECDSAPrivateKeyData:
    curve: str
    public_point: bytes
    d: int
    comment: str = ""

    @property
    def algorithm(self) -> str:
        return f"ecdsa-{self.curve}"

    @property
    def key_bits(self) -> int:
        return {"nistp256": 256, "nistp384": 384, "nistp521": 521}[self.curve]


@dataclass(frozen=True)
class Ed25519PrivateKeyData:
    public_key: bytes
    seed: bytes
    comment: str = ""

    @property
    def algorithm(self) -> str:
        return "ed25519"

    @property
    def key_bits(self) -> int:
        return 256


@dataclass(frozen=True)
class DSAPrivateKeyData:
    p: int
    q: int
    g: int
    y: int
    x: int
    comment: str = ""

    @property
    def algorithm(self) -> str:
        return "dsa"

    @property
    def key_bits(self) -> int:
        return self.p.bit_length()


ParsedPrivateKey = Union[RSAPrivateKeyData, ECDSAPrivateKeyData, Ed25519PrivateKeyData, DSAPrivateKeyData]


def _der_length(length: int) -> bytes:
    if length < 0:
        raise ValueError("DER length cannot be negative")
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _der_tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _der_length(len(value)) + value


def der_integer(value: int) -> bytes:
    if value < 0:
        raise ValueError("Only non-negative integers are supported")
    if value == 0:
        raw = b"\x00"
    else:
        raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
        if raw[0] & 0x80:
            raw = b"\x00" + raw
    return _der_tlv(0x02, raw)


def der_bit_string(data: bytes) -> bytes:
    return _der_tlv(0x03, b"\x00" + data)


def der_octet_string(data: bytes) -> bytes:
    return _der_tlv(0x04, data)


def der_null() -> bytes:
    return b"\x05\x00"


def der_oid(oid: str) -> bytes:
    arcs = [int(part) for part in oid.split(".")]
    if len(arcs) < 2:
        raise ValueError(f"Invalid OID: {oid}")
    first = 40 * arcs[0] + arcs[1]
    out = bytearray([first])
    for arc in arcs[2:]:
        if arc < 0:
            raise ValueError(f"Invalid OID arc: {arc}")
        chunks = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunks.append(0x80 | (arc & 0x7F))
            arc >>= 7
        out.extend(reversed(chunks))
    return _der_tlv(0x06, bytes(out))


def der_sequence(*items: bytes) -> bytes:
    return _der_tlv(0x30, b"".join(items))


def der_explicit_tag(tag_num: int, content: bytes) -> bytes:
    return _der_tlv(0xA0 | tag_num, content)


def wrap_pem(label: str, der_bytes: bytes) -> bytes:
    b64 = base64.b64encode(der_bytes).decode("ascii")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    body = "\n".join(lines)
    return f"-----BEGIN {label}-----\n{body}\n-----END {label}-----\n".encode("ascii")


def _encode_rsa_pkcs1_der(key: RSAPrivateKeyData) -> bytes:
    dp = key.d % (key.p - 1)
    dq = key.d % (key.q - 1)
    qinv = key.iqmp if (key.iqmp * key.q) % key.p == 1 else pow(key.q, -1, key.p)
    return der_sequence(
        der_integer(0),
        der_integer(key.n),
        der_integer(key.e),
        der_integer(key.d),
        der_integer(key.p),
        der_integer(key.q),
        der_integer(dp),
        der_integer(dq),
        der_integer(qinv),
    )


def _encode_ecdsa_sec1_der(key: ECDSAPrivateKeyData, *, include_curve_oid: bool) -> bytes:
    curve_oid, scalar_len = EC_CURVE_SPECS[key.curve]
    scalar_bytes = key.d.to_bytes(scalar_len, "big")
    elements = [
        der_integer(1),
        der_octet_string(scalar_bytes),
    ]
    if include_curve_oid:
        elements.append(der_explicit_tag(0, der_oid(curve_oid)))
    elements.append(der_explicit_tag(1, der_bit_string(key.public_point)))
    return der_sequence(*elements)


def _encode_dsa_traditional_der(key: DSAPrivateKeyData) -> bytes:
    return der_sequence(
        der_integer(0),
        der_integer(key.p),
        der_integer(key.q),
        der_integer(key.g),
        der_integer(key.y),
        der_integer(key.x),
    )


def encode_pkcs8_pem(key: ParsedPrivateKey) -> bytes:
    """Encode a parsed private key into unencrypted PKCS#8 PEM."""
    if isinstance(key, RSAPrivateKeyData):
        alg_id = der_sequence(der_oid(OID_RSA_ENCRYPTION), der_null())
        inner = _encode_rsa_pkcs1_der(key)
    elif isinstance(key, ECDSAPrivateKeyData):
        curve_oid, _ = EC_CURVE_SPECS[key.curve]
        alg_id = der_sequence(der_oid(OID_EC_PUBLIC_KEY), der_oid(curve_oid))
        inner = _encode_ecdsa_sec1_der(key, include_curve_oid=False)
    elif isinstance(key, Ed25519PrivateKeyData):
        # RFC 8410: AlgorithmIdentifier for Ed25519 MUST omit parameters (no NULL)
        alg_id = der_sequence(der_oid(OID_ED25519))
        inner = der_octet_string(key.seed)
    elif isinstance(key, DSAPrivateKeyData):
        params = der_sequence(der_integer(key.p), der_integer(key.q), der_integer(key.g))
        alg_id = der_sequence(der_oid(OID_DSA), params)
        inner = der_integer(key.x)
    else:
        raise UnsupportedFormatError(f"Unsupported key object: {type(key).__name__}")

    pkcs8_der = der_sequence(
        der_integer(0),
        alg_id,
        der_octet_string(inner),
    )
    return wrap_pem("PRIVATE KEY", pkcs8_der)


def encode_traditional_pem(key: ParsedPrivateKey) -> bytes:
    """Encode a parsed private key into unencrypted Traditional OpenSSL PEM."""
    if isinstance(key, RSAPrivateKeyData):
        return wrap_pem("RSA PRIVATE KEY", _encode_rsa_pkcs1_der(key))
    if isinstance(key, ECDSAPrivateKeyData):
        return wrap_pem("EC PRIVATE KEY", _encode_ecdsa_sec1_der(key, include_curve_oid=True))
    if isinstance(key, DSAPrivateKeyData):
        return wrap_pem("DSA PRIVATE KEY", _encode_dsa_traditional_der(key))
    if isinstance(key, Ed25519PrivateKeyData):
        raise UnsupportedFormatError(
            "Ed25519 私钥没有传统 PEM（PKCS#1/SEC1）格式，请使用 PKCS#8 格式（--format pkcs8）。"
        )
    raise UnsupportedFormatError(f"Unsupported key object: {type(key).__name__}")
