CREATE TABLE encrypted_files (
    id BIGINT PRIMARY KEY,
    owner_id BIGINT NOT NULL,
    wrapped_key BINARY(256) NOT NULL,
    created_at TIMESTAMP NOT NULL
);
