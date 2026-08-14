import jwt from 'jsonwebtoken';

// module: one definition, read by every call site in the file — one edit.
const SIGNING_ALG = 'RS512';

export const issue = (p, k) => jwt.sign(p, k, { algorithm: SIGNING_ALG });
export const reissue = (p, k) => jwt.sign(p, k, { algorithm: SIGNING_ALG });
