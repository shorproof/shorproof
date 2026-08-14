const jwt = require('jsonwebtoken');

// Confirmed vulnerable usage: the call site carries the verdict from here on,
// and the jsonwebtoken manifest entry drops to inventory.
exports.issue = (payload, key) => jwt.sign(payload, key, { algorithm: 'RS256' });

// node-forge is in the manifest too, and nothing here uses it. There is no
// ground truth for it, so its entry must keep the severity it had.
