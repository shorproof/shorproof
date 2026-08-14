import jwt from 'jsonwebtoken';

// dynamic: computed, and not statically resolvable.
export const sign = (p, k, useStrong) =>
  jwt.sign(p, k, { algorithm: useStrong ? 'RS' + '512' : 'ES' + '256' });
