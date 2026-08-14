const jwt = require('jsonwebtoken');

// Confirmed usage lives here, so THIS package's manifest entry is inventory.
exports.issue = (payload, key) => jwt.sign(payload, key, { algorithm: 'RS256' });
