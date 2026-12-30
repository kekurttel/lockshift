const https = require('node:https');

function startServer(options, handler) {
  return https.createServer({
    ...options,
    ecdhCurve: 'X25519',
    ciphers: 'AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256',
  }, handler);
}

module.exports = { startServer };
