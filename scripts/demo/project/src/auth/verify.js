const jwt = require('jsonwebtoken');

// Every service verifies with this. It has to accept ML-DSA before anything
// starts signing with it.
exports.check = (token, key) => jwt.verify(token, key, { algorithms: ['RS256'] });
