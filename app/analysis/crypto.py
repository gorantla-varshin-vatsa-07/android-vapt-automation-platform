"""Token-level parsing of cryptographic algorithm names (no substring matching)."""
from __future__ import annotations

import re

WEAK_CIPHERS = {"DES": "DES", "DESEDE": "3DES (DESede)", "TRIPLEDES": "3DES", "3DES": "3DES",
                "RC4": "RC4", "ARC4": "RC4", "ARCFOUR": "RC4", "RC2": "RC2", "BLOWFISH": "Blowfish"}
BLOCK_CIPHERS_DEFAULT_ECB = {"AES", "DES", "DESEDE", "BLOWFISH", "RC2", "TRIPLEDES"}
WEAK_HASHES = {"MD5": "MD5", "MD4": "MD4", "MD2": "MD2", "SHA1": "SHA-1", "SHA-1": "SHA-1", "SHA": "SHA-1"}
TRANSFORMATION = re.compile(r"^([A-Za-z0-9_-]+)(?:/([A-Za-z0-9_-]+)/([A-Za-z0-9_-]+))?$")


def parse_transformation(value: str) -> tuple[str, str | None, str | None] | None:
    """'AES/ECB/PKCS5Padding' -> ('AES', 'ECB', 'PKCS5Padding'). Exact tokens only."""
    m = TRANSFORMATION.match(value.strip())
    if not m:
        return None
    return m.group(1), m.group(2), m.group(3)


def weak_cipher(algorithm: str) -> str | None:
    return WEAK_CIPHERS.get(algorithm.upper())


def weak_hash(algorithm: str) -> str | None:
    return WEAK_HASHES.get(algorithm.strip().upper())


def signature_weak_hash(algorithm: str) -> str | None:
    """'SHA1withRSA' / 'MD5withRSA' -> weak hash name."""
    m = re.fullmatch(r"(MD5|MD2|SHA1|SHA-1)with[A-Za-z0-9]+", algorithm.strip(), re.I)
    return WEAK_HASHES.get(m.group(1).upper()) if m else None


def is_transformation_string(value: str) -> bool:
    """Full 'ALG/MODE/PADDING' shape with a known cipher name, e.g. 'DES/CBC/PKCS5Padding'."""
    p = parse_transformation(value)
    if not p or p[1] is None:
        return False
    return p[0].upper() in set(WEAK_CIPHERS) | {"AES", "RSA", "CHACHA20"} and \
        bool(re.fullmatch(r"(ECB|CBC|CTR|GCM|CFB\d*|OFB\d*|CTS|PCBC|NONE)", p[1], re.I))
