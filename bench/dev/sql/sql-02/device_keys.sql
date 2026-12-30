CREATE TABLE device_keys (
    device_id VARCHAR(64) PRIMARY KEY,
    public_key TEXT NOT NULL,
    key_algorithm VARCHAR(32) NOT NULL
);
