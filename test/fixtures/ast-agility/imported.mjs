import jwt from 'jsonwebtoken';
import { SIGNING_ALG } from './alg-config.mjs';

// imported: a single definition, in a module this scan does not follow.
export const issue = (p, k) => jwt.sign(p, k, { algorithm: SIGNING_ALG });
