import type { ArtifactFinding, Severity } from '../types.ts';
import { SEVERITY_RANK } from '../types.ts';
import { JWA_ALGS } from '../rules/jwa.ts';

/**
 * Reading an OpenID Connect discovery document for quantum exposure.
 *
 * This is the pure half of the `oidc` command: given a document that has
 * already been fetched, work out what it says about the issuer's signing
 * algorithms. The keys themselves are classified by `analyzeJwks` — the very
 * same function that classifies a committed `jwks.json` — so a deployed
 * identity provider and a key file in a repository are judged by one
 * implementation, not two that can drift apart.
 *
 * ## What an advertised algorithm actually proves
 *
 * A discovery document lists what an issuer *supports*, which is a capability
 * claim, not a usage one — the same distinction that keeps a crypto library in
 * `package.json` from being a finding on its own. So the verdict turns on
 * whether an alternative exists, per endpoint:
 *
 * - An endpoint offering **only** Shor-breakable algorithms is confirmed: every
 *   token it signs is quantum-vulnerable, and no client configuration can
 *   change that. It carries the algorithm's own severity.
 * - An endpoint offering a quantum-safe option **as well** is `review`: which
 *   one your tokens actually use depends on client configuration this scan
 *   cannot see, and guessing would be the kind of false positive this tool
 *   exists to avoid.
 *
 * The verdict is computed per endpoint and then the worst one wins per
 * algorithm, because an issuer can offer ML-DSA for request objects while its
 * ID tokens remain RS256-only — and it is the ID tokens that would be quietly
 * under-reported by looking at the union.
 */

/** Discovery members that list JWS algorithms, e.g. `id_token_signing_alg_values_supported`. */
const SIGNING_ALG_FIELD = /_signing_alg_values_supported$/;

/** What the analysis found, plus where the keys live. */
export interface DiscoveryAnalysis {
  readonly findings: readonly ArtifactFinding[];
  /** The `jwks_uri`, or null when the document does not publish one. */
  readonly jwksUri: string | null;
}

/** `id_token_signing_alg_values_supported` → `id_token`, for readable output. */
function endpointName(field: string): string {
  return field.replace(SIGNING_ALG_FIELD, '');
}

/** The string arrays under every `*_signing_alg_values_supported` member. */
function signingAlgFields(doc: Record<string, unknown>): Map<string, string[]> {
  const fields = new Map<string, string[]>();
  for (const [key, value] of Object.entries(doc)) {
    if (!SIGNING_ALG_FIELD.test(key) || !Array.isArray(value)) continue;
    const algs = value.filter((v): v is string => typeof v === 'string');
    if (algs.length > 0) fields.set(endpointName(key), algs);
  }
  return fields;
}

interface AlgVerdict {
  severity: Severity;
  /** Endpoints that advertise this algorithm. */
  endpoints: string[];
  /** True where at least one endpoint offers it with no quantum-safe alternative. */
  soleOption: boolean;
}

export function analyzeDiscovery(doc: unknown, url: string): DiscoveryAnalysis {
  if (typeof doc !== 'object' || doc === null) return { findings: [], jwksUri: null };
  const record = doc as Record<string, unknown>;
  const jwksUri = typeof record.jwks_uri === 'string' ? record.jwks_uri : null;

  const verdicts = new Map<string, AlgVerdict>();

  for (const [endpoint, algs] of signingAlgFields(record)) {
    // Does this endpoint offer any way to avoid Shor-breakable signing? That
    // includes HMAC, which is symmetric and genuinely not Shor-breakable — not
    // only the post-quantum signature algorithms.
    const hasSafeOption = algs.some((alg) => JWA_ALGS[alg]?.severity === 'safe');

    for (const alg of algs) {
      const outcome = JWA_ALGS[alg];
      if (!outcome) continue; // an algorithm we have no rule for — say nothing rather than guess

      const severity: Severity =
        outcome.severity === 'safe' ? 'safe' : hasSafeOption ? 'review' : outcome.severity;

      const existing = verdicts.get(alg);
      if (!existing) {
        verdicts.set(alg, {
          severity,
          endpoints: [endpoint],
          soleOption: outcome.severity !== 'safe' && !hasSafeOption,
        });
        continue;
      }
      existing.endpoints.push(endpoint);
      if (SEVERITY_RANK[severity] < SEVERITY_RANK[existing.severity]) existing.severity = severity;
      if (outcome.severity !== 'safe' && !hasSafeOption) existing.soleOption = true;
    }
  }

  const findings: ArtifactFinding[] = [];
  for (const [alg, verdict] of verdicts) {
    const outcome = JWA_ALGS[alg]!;
    const endpoints = [...new Set(verdict.endpoints)].sort();
    const where = endpoints.join(', ');

    findings.push({
      source: 'artifact',
      ruleId: `oidc/${alg.toLowerCase()}`,
      severity: verdict.severity,
      category: outcome.category,
      // The issuer publishes its algorithm contract the same way it publishes
      // its keys — in a migration both are "the new thing has to be published
      // before anything signs with it".
      role: 'publish',
      algorithm: outcome.algorithm,
      title: `Issuer advertises ${alg}`,
      why: whyFor(alg, outcome.severity === 'safe', verdict.soleOption, where),
      migration: outcome.migration,
      confidence: verdict.severity === 'review' ? 'medium' : 'high',
      lifetimeSensitive: outcome.lifetimeSensitive,
      location: { file: url },
      detail: `${alg} · ${where}`,
    });
  }

  findings.sort(
    (a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || a.ruleId.localeCompare(b.ruleId),
  );

  return { findings, jwksUri };
}

function whyFor(alg: string, safe: boolean, soleOption: boolean, where: string): string {
  if (safe) {
    return `The issuer advertises ${alg} for ${where} — not broken by Shor’s algorithm.`;
  }
  if (soleOption) {
    return `The issuer advertises ${alg} for ${where} and offers no quantum-safe alternative there, so every token it signs for that endpoint is Shor-breakable.`;
  }
  return `The issuer advertises ${alg} for ${where}, alongside at least one quantum-safe algorithm — which one your tokens use depends on client configuration this scan cannot see. Check what your clients actually request.`;
}
