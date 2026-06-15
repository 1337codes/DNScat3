"""
DNScat3 crypto — X25519 ECDH key exchange + ChaCha20-Poly1305 AEAD.

Key exchange:
  Both sides generate ephemeral X25519 keypairs each session.
  Client sends pubkey in T_HELLO; server responds with its pubkey in T_HELLOR.
  Shared key = HKDF-SHA256(X25519(my_priv, peer_pub), info='dnscat3-v1').

Nonce (12 bytes):  seq(4 LE) || channel(2 LE) || 0x00 * 6
  Including channel_id prevents nonce reuse when two channels share the same
  per-channel sequence number.
"""

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization

_RAW     = serialization.Encoding.Raw
_RAW_PUB = serialization.PublicFormat.Raw


def gen_keypair() -> tuple[X25519PrivateKey, bytes]:
    """Return (private_key, public_key_bytes[32])."""
    priv = X25519PrivateKey.generate()
    pub  = priv.public_key().public_bytes(_RAW, _RAW_PUB)
    return priv, pub


def derive_shared_key(priv: X25519PrivateKey, peer_pub_bytes: bytes) -> bytes:
    """X25519 ECDH → HKDF-SHA256 → 32-byte symmetric key."""
    peer_pub = X25519PublicKey.from_public_bytes(peer_pub_bytes)
    shared   = priv.exchange(peer_pub)
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b'dnscat3-v1',
    ).derive(shared)


class SessionCrypto:
    """Per-session ChaCha20-Poly1305 with per-packet nonce derived from (seq, channel)."""

    def __init__(self, key: bytes):
        self._aead = ChaCha20Poly1305(key)

    def _nonce(self, seq: int, channel: int) -> bytes:
        return seq.to_bytes(4, 'little') + channel.to_bytes(2, 'little') + b'\x00' * 6

    def encrypt(self, seq: int, channel: int, plaintext: bytes) -> bytes:
        return self._aead.encrypt(self._nonce(seq, channel), plaintext, None)

    def decrypt(self, seq: int, channel: int, ciphertext: bytes) -> bytes:
        """Raises cryptography.exceptions.InvalidTag on authentication failure."""
        return self._aead.decrypt(self._nonce(seq, channel), ciphertext, None)
