const crypto = require('crypto');

// Test code. The key is thrown away when this file finishes running, so
// "harvest now, decrypt later" is not a true sentence about it — even though
// the RSA detection itself is perfectly correct.
const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });

module.exports = { publicKey };
