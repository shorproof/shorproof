import { SignJWT } from 'jose';

// This service signs with ML-DSA-65 and nothing else. The `jose` dependency
// *could* do RS256 — but the scanner can see that it doesn't, and saying
// "check which alg values you use" to code it has already checked is the
// import-guilt this tool exists not to commit.
export const issue = (payload, key) =>
  new SignJWT(payload).setProtectedHeader({ alg: 'ML-DSA-65' }).sign(key);
