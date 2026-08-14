import jwt from 'jsonwebtoken';

// inline: the literal is written at the call site — one edit per site.
export const a = (p, k) => jwt.sign(p, k, { algorithm: 'RS256' });
export const b = (p, k) => jwt.sign(p, k, { algorithm: 'PS384' });
