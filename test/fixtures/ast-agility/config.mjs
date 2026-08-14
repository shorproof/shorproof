import jwt from 'jsonwebtoken';

// config: chosen at run time. No code edit is needed to change the algorithm.
export const fromEnv = (p, k) => jwt.sign(p, k, { algorithm: process.env.JWT_ALG });

// A parameter is configuration supplied by the caller.
export const fromParam = (p, k, alg) => jwt.sign(p, k, { algorithm: alg });
