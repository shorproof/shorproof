const jwt = require('jsonwebtoken');

// Access tokens are still signed with RS256.
exports.issue = (payload, key) => jwt.sign(payload, key, { algorithm: 'RS256' });
