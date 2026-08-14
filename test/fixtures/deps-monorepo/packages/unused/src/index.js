// This package depends on jsonwebtoken but nothing here uses it. The sibling
// package's confirmed usage must not vouch for this manifest: there is no
// ground truth about what this service signs with.
exports.hello = () => 'no crypto here';
