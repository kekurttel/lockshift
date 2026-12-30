CREATE TABLE client_certs (
    id UUID PRIMARY KEY,
    client_cert BYTEA NOT NULL,
    jwt_token VARCHAR(1024)
);
