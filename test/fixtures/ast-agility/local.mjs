import jwt from 'jsonwebtoken';

// local: a const inside the function — shared only within it.
export function sign(p, k) {
  const alg = 'ES256';
  return jwt.sign(p, k, { algorithm: alg });
}
