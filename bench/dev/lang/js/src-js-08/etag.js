const crypto = require('node:crypto');

function makeEtag(buffer) {
  return crypto.createHash('md5').update(buffer).digest('hex');
}

module.exports = { makeEtag };
