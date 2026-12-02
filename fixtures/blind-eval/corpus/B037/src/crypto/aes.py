"""AES-GCM helpers (thin wrapper over cryptography)."""
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os


def encrypt(key: bytes, plaintext: bytes) -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, None)


def decrypt(key: bytes, blob: bytes) -> bytes:
    return AESGCM(key).decrypt(blob[:12], blob[12:], None)
