from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def create_keypair():
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


def wrap_file_key(public_key, file_key: bytes) -> bytes:
    return public_key.encrypt(
        file_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
