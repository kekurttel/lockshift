# DELIBERATELY VULNERABLE SAMPLE — NEVER DEPLOY
"""W5: Python worker wrapping AES-GCM file DEKs with RSA-OAEP (U5 data-encryption)."""

import hashlib
import os
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def wrap_file_key(recipient_pub_key, payload: bytes) -> tuple[bytes, bytes, bytes]:
    """Generate a random AES-256 DEK, encrypt payload with AES-GCM, wrap DEK with RSA-OAEP."""
    dek = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    ciphertext = AESGCM(dek).encrypt(nonce, payload, None)
    wrapped = recipient_pub_key.encrypt(
        dek,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return nonce, ciphertext, wrapped


def make_etag(body: bytes) -> str:
    """W11 negative: non-security MD5 cache ETag (must not appear as a migration to-do)."""
    return hashlib.md5(body, usedforsecurity=False).hexdigest()


def generate_worker_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)
