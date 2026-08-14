// Omitting the options object is not an unknown — it is an answer.
//
// jsonwebtoken's own sign.js reads `alg: options.algorithm || 'HS256'`, and the
// library then rejects a key that does not match that algorithm. So working
// code which omits the option really is signing with HS256: symmetric, and not
// affected by Shor's algorithm.
//
// This used to produce nothing at all, as a false-positive guard. Silence was
// the wrong shape of caution: it is still not a vulnerable finding, but a
// service that signs with the safe default produced no confirmed usage, so its
// `jsonwebtoken` manifest entry kept full severity — the report warned about a
// library whose actual use in that codebase was provably fine. A real backend
// showed exactly that. It is now reported as `safe`, which is both true and
// the half of this tool's job that says what you already got right.
import jwt from 'jsonwebtoken';

export const a = (p, k) => jwt.sign(p, k);
