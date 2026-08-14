import { SignJWT } from 'jose';

// The new issuer is already post-quantum.
export const issue = (payload, key) =>
  new SignJWT(payload).setProtectedHeader({ alg: 'ML-DSA-65' }).sign(key);
