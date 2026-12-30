-- DELIBERATELY VULNERABLE SAMPLE — NEVER DEPLOY
-- W6: BINARY(256) fits an RSA-2048 wrapped DEK (256 B) but overflows ML-KEM-768 ciphertext (1,088 B).
CREATE TABLE encrypted_files (
    id          BIGINT PRIMARY KEY,
    object_path VARCHAR(512) NOT NULL,
    wrapped_key BINARY(256) NOT NULL,
    nonce       VARBINARY(12) NOT NULL,
    created_at  TIMESTAMP NOT NULL
);
