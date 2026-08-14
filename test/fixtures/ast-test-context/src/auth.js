const jwt = require('jsonwebtoken');

// Production code. This one protects real tokens.
exports.issue = (payload, key) => jwt.sign(payload, key, { algorithm: 'RS256' });
