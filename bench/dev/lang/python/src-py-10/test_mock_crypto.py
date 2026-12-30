from unittest.mock import MagicMock


def test_fake_signer():
    rsa = MagicMock()
    rsa.generate_private_key.return_value = "fake-key"
    assert rsa.generate_private_key(key_size=2048) == "fake-key"
