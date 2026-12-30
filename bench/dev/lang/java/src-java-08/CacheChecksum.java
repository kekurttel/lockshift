package com.example.cache;

import java.security.MessageDigest;

public class CacheChecksum {
    public byte[] etag(byte[] payload) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        return md.digest(payload);
    }
}
