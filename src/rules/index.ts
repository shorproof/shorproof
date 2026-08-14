/**
 * Rule registry. Rule groups live in sibling files and are aggregated here so
 * the engine has a single import surface. Contributors add rules to a group
 * file (or a new one) without touching detection code.
 */
export { DEP_RULES } from './deps-packages.ts';
export { NODE_CRYPTO_RULES } from './node-crypto.ts';
export { JSONWEBTOKEN_RULES } from './jsonwebtoken.ts';
export { JWT_MIDDLEWARE_RULES } from './jwt-middleware.ts';
export { JOSE_RULES, JOSE_SIGN_BUILDERS, JOSE_BUILDER_REVIEW } from './jose.ts';
export { JWA_ALGS } from './jwa.ts';
export { WEBCRYPTO_METHODS, webcryptoOutcome, type WebCryptoKind } from './webcrypto.ts';
export { RECIPES, type Recipe } from './recipes.ts';

import { JSONWEBTOKEN_RULES } from './jsonwebtoken.ts';
import { JWT_MIDDLEWARE_RULES } from './jwt-middleware.ts';
import { JOSE_RULES } from './jose.ts';

/**
 * Which npm package each AST rule prefix speaks for: `jsonwebtoken/rs256`
 * confirms usage of `jsonwebtoken`, `jose/es256` confirms `jose`.
 *
 * Derived from the rules' own `modules`, not from the prefix string. Those two
 * happen to be equal today, and treating that coincidence as the rule would
 * quietly break the first time a prefix and a package name diverge — say a
 * `@fastify/jwt` rule under a `fastify-jwt` prefix.
 *
 * Only module specifiers appear here. Node's own `crypto` is a builtin and can
 * never be a manifest entry, so the node:crypto and WebCrypto rules
 * deliberately contribute nothing.
 */
export const PACKAGES_BY_RULE_PREFIX: ReadonlyMap<string, readonly string[]> = (() => {
  const map = new Map<string, string[]>();
  for (const rule of [...JSONWEBTOKEN_RULES, ...JWT_MIDDLEWARE_RULES, ...JOSE_RULES]) {
    const packages = map.get(rule.ruleIdPrefix) ?? [];
    // Widened to string on purpose: today's rules contain no builtin, so the
    // guard below is unreachable and TypeScript says so — but it is what keeps
    // a future rule that does contain one from inventing a package named
    // `crypto`.
    for (const specifier of rule.modules as readonly string[]) {
      if (specifier.startsWith('node:') || specifier === 'crypto') continue;
      if (!packages.includes(specifier)) packages.push(specifier);
    }
    map.set(rule.ruleIdPrefix, packages);
  }
  return map;
})();
