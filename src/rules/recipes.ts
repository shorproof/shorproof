/**
 * Migration recipes — the concrete "how" behind each step of a migration plan,
 * as reviewed data rather than prose generated at render time.
 *
 * These live in the rules layer on purpose. A recipe is a crypto claim: it
 * tells somebody what to run in production. It goes through the same review
 * discipline as a rule's `why` string, and every one of them carries
 * `references` so a reader can check it rather than trust it.
 *
 * Two rules were applied when writing these, and should be applied to any that
 * are added:
 *
 * 1. **Only assert an API that is stable and known.** Where an exact call or
 *    field name is version-dependent or uncertain, the recipe says what to do
 *    in words and names the specification — it does not print code that might
 *    be subtly wrong. A migration snippet that looks authoritative and isn't is
 *    worse than a sentence telling you where to look.
 * 2. **No effort estimates, no timelines.** The plan orders work; it does not
 *    pretend to know how long that work takes in somebody else's codebase.
 *
 * ## What was checked, and against what
 *
 * The API shapes below were read out of an installed `jose` (v4.15.9) rather
 * than recalled, since the project's own standard is that a wrong instruction
 * is worse than a missing one:
 *
 * - `algorithms?: string[]` is a real member of `JWTVerifyOptions`, and
 *   `jwtVerify(jwt, key, options)` is its signature.
 * - `SignJWT` chains `setProtectedHeader(h: JWTHeaderParameters): this` into
 *   `sign(key, options?): Promise<string>`.
 * - `alg` is required on `CompactJWSHeaderParameters`; `kid?: string` comes
 *   from `JoseHeaderParameters`, which `JWSHeaderParameters` extends — so
 *   `{ alg, kid }` is a valid protected header.
 * - jsonwebtoken's `SUPPORTED_ALGS` (sign.js) lists only RS/PS/ES/HS/none, so
 *   "jsonwebtoken does not implement ML-DSA" is its own source's answer.
 *
 * The algorithm identifiers themselves — `ML-DSA-44/65/87` and the `AKP` key
 * type — are RFC 9964 facts, and are the same values this project already
 * asserts in `rules/jwa.ts` and `rules/artifacts.ts`. These recipes do not
 * introduce a new crypto claim; they restate a reviewed one.
 */

export interface Recipe {
  readonly id: string;
  readonly title: string;
  /** What to do, in order. One imperative sentence each. */
  readonly steps: readonly string[];
  /** Optional snippet. Present only where the API is stable and verified. */
  readonly code?: string;
  /** Language tag for the snippet's fence. */
  readonly language?: string;
  /** Where this comes from, so a reader can check it instead of trusting it. */
  readonly references: readonly string[];
}

const DUAL_VERIFY: Recipe = {
  id: 'dual-alg-verify',
  title: 'Accept both algorithms at every verifier',
  steps: [
    'Add the post-quantum algorithm to the accepted list at every verifier, keeping the classical one.',
    'Deploy that everywhere before anything starts signing with the new key — this step alone breaks nothing, and it is what makes the switch safe.',
    'jsonwebtoken does not implement ML-DSA: a verifier that must accept it needs jose (v6 or later), or the primitives in Node 24.7+.',
  ],
  code: `// jose — accept the new algorithm alongside the old one
await jwtVerify(token, keyStore, {
  algorithms: ['ML-DSA-65', 'RS256'],
});`,
  language: 'js',
  references: [
    'RFC 9964 — ML-DSA for JOSE (registers ML-DSA-44/65/87 and the AKP key type)',
    'FIPS 204 — Module-Lattice-Based Digital Signature Standard (ML-DSA)',
  ],
};

const DUAL_KEY_JWKS: Recipe = {
  id: 'dual-key-jwks',
  title: 'Publish the new key beside the old one',
  steps: [
    'Generate the ML-DSA key pair and store the private half exactly as securely as the key it replaces.',
    'Add its public half to the JWKS as a *second* entry with `kty: "AKP"` (RFC 9964) and its own `kid`; leave the existing entry in place.',
    'Give the new entry a distinct `kid` so verifiers can select the right key per token, and confirm every verifier resolves keys by `kid` rather than assuming a single key.',
    'Certificates follow the same shape: issue the new one and distribute it before switching what signs with it.',
  ],
  references: [
    'RFC 9964 — the AKP key type for algorithm-keyed public keys in JOSE',
    'RFC 7517 §4.5 — the `kid` (key ID) JWK parameter',
  ],
};

const SWITCH_SIGNING: Recipe = {
  id: 'switch-signing',
  title: 'Switch signing to the post-quantum key',
  steps: [
    'Only once every verifier accepts both algorithms and the new key is published.',
    'Set both `alg` and `kid` in the protected header, so a verifier can find the key that matches the signature.',
    'Roll it out the way you would any other change that affects issued tokens — one service at a time, watching verification failures.',
  ],
  code: `// jose — sign with the post-quantum key, naming it by kid
await new SignJWT(payload)
  .setProtectedHeader({ alg: 'ML-DSA-65', kid: 'prod-pq-1' })
  .sign(privateKey);`,
  language: 'js',
  references: ['RFC 9964 — ML-DSA algorithm identifiers for JWS'],
};

const RETIRE_CLASSICAL: Recipe = {
  id: 'retire-classical',
  title: 'Retire the classical key',
  steps: [
    'Wait out the longest lifetime of any token still signed with the old key — until then, verifiers must keep accepting it.',
    'Then drop the classical algorithm from the accepted list, remove its JWKS entry, and destroy the private key.',
    'Until this step is done the old key is still a live signing key: its compromise still forges valid tokens.',
  ],
  references: ['NIST IR 8547 — transition to post-quantum cryptography standards'],
};

const HYBRID_KEX: Recipe = {
  id: 'hybrid-kex',
  title: 'Move key establishment to ML-KEM',
  steps: [
    'Replace RSA key transport and classical/elliptic-curve Diffie-Hellman with ML-KEM (FIPS 203).',
    'Prefer a hybrid construction (a classical exchange combined with ML-KEM) so the result stays secure if either half is broken.',
    'Start with whatever protects data that must stay secret for years: traffic recorded today is decrypted the day the classical half falls.',
    'Exact APIs are library-specific — `@noble/post-quantum` is a maintained JavaScript implementation of the NIST standards.',
  ],
  references: [
    'FIPS 203 — Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)',
    'NIST IR 8547 — classical key establishment deprecated ~2030, disallowed ~2035',
  ],
};

/** Every recipe, by id. */
export const RECIPES: Readonly<Record<string, Recipe>> = Object.freeze({
  [DUAL_VERIFY.id]: DUAL_VERIFY,
  [DUAL_KEY_JWKS.id]: DUAL_KEY_JWKS,
  [SWITCH_SIGNING.id]: SWITCH_SIGNING,
  [RETIRE_CLASSICAL.id]: RETIRE_CLASSICAL,
  [HYBRID_KEX.id]: HYBRID_KEX,
});
