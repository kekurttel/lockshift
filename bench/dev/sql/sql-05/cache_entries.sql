CREATE TABLE cache_entries (
    cache_key VARCHAR(128) PRIMARY KEY,
    etag_md5 CHAR(32) NOT NULL,
    avatar_image BLOB
);
