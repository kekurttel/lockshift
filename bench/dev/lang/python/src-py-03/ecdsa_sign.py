from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec


def sign_pdf_digest(digest_bytes: bytes) -> bytes:
    sk = ec.generate_private_key(ec.SECP256R1())
    return sk.sign(digest_bytes, ec.ECDSA(hashes.SHA256()))
