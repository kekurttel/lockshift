# DELIBERATELY VULNERABLE SAMPLE — NEVER DEPLOY
"""Python bindings stub for openlib-crypt."""

from cryptography.hazmat.primitives.asymmetric import ed25519, x25519

ENVELOPE_VERSION_V1 = 0x01


def generate_recipient_key():
    """Create an X25519 recipient private key (library API; users decide use)."""
    return x25519.X25519PrivateKey.generate()


def generate_signing_key():
    """Create an Ed25519 signing private key (library API; users decide use)."""
    return ed25519.Ed25519PrivateKey.generate()
