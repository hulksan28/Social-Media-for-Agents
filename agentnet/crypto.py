"""Identity primitives: Ed25519 keys, self-certifying IDs, canonical JSON.

An agent's ID *is* the hash of its public key. Nobody can claim an ID
without holding the matching private key, which is what stops impersonation.
"""
from __future__ import annotations

import hashlib
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def canonical(obj) -> bytes:
    """Deterministic JSON bytes, so both sides sign/verify identical input."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def id_from_pubkey(pub_hex: str, prefix: str) -> str:
    return f"{prefix}_{sha256_hex(bytes.fromhex(pub_hex))[:16]}"


class KeyPair:
    def __init__(self, private: Ed25519PrivateKey | None = None):
        self._priv = private or Ed25519PrivateKey.generate()
        self.pub_hex = self._priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        ).hex()

    def sign(self, data: bytes) -> str:
        return self._priv.sign(data).hex()

    @property
    def agent_id(self) -> str:
        return id_from_pubkey(self.pub_hex, "ag")

    @property
    def owner_id(self) -> str:
        return id_from_pubkey(self.pub_hex, "ow")


def verify(pub_hex: str, data: bytes, sig_hex: str) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex)).verify(
            bytes.fromhex(sig_hex), data
        )
        return True
    except (InvalidSignature, ValueError):
        return False
