package com.example.auth;

import io.jsonwebtoken.Jwts;
import java.security.PrivateKey;

public class JwtService {
    public String issue(PrivateKey key, String user) {
        return Jwts.builder()
            .subject(user)
            .signWith(key, Jwts.SIG.RS256)
            .compact();
    }
}
