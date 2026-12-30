// DELIBERATELY VULNERABLE SAMPLE — NEVER DEPLOY
// W4: Node.js service pinning classical ecdhCurve and TLS 1.2 RSA suites.
// W7: RS256 JWT sent in a browser cookie.
const https = require('https');
const tls = require('tls');
const jwt = require('jsonwebtoken');

function createServerOptions() {
  return {
    minVersion: 'TLSv1.2',
    maxVersion: 'TLSv1.2',
    ecdhCurve: 'X25519',
    ciphers: 'TLS_RSA_WITH_AES_256_GCM_SHA384:AES256-GCM-SHA384',
  };
}

function issueCookieToken(privateKeyPem, userId) {
  return jwt.sign({ sub: userId }, privateKeyPem, { algorithm: 'RS256' });
}

module.exports = { createServerOptions, issueCookieToken, https, tls };
