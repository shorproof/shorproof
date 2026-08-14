import { describe, it, expect } from 'vitest';
import { auditIssuer, auditIssuers, discoveryUrl } from '../src/oidc/fetch.ts';
import { analyzeDiscovery } from '../src/oidc/analyze.ts';
import { renderText, renderPlan, renderSarif } from '../src/reporters/index.ts';

/**
 * The `oidc` command, exercised entirely through an injected `fetch` — this
 * suite never touches the network, which is also the property that makes the
 * network layer worth injecting.
 *
 * What is being pinned down here:
 *
 * 1. **The wire is bounded.** Scheme, redirects and body size are all enforced,
 *    and the scheme guard survives a redirect — an https URL that bounces to
 *    http must not slip through.
 * 2. **An advertised algorithm is a capability, not a usage.** It is only a
 *    confirmed finding where the issuer offers no quantum-safe alternative for
 *    that endpoint.
 * 3. **One bad issuer cannot hide the others**, the same rule the file scanners
 *    follow for an un-analyzable file.
 */

const ISSUER = 'https://issuer.example';
const DISCOVERY = `${ISSUER}/.well-known/openid-configuration`;
const JWKS = `${ISSUER}/jwks.json`;

/** An RSA JWK — real modulus shape, so node:crypto parses it like any other. */
const RSA_JWK = {
  kty: 'RSA',
  kid: 'prod-2024',
  alg: 'RS256',
  use: 'sig',
  e: 'AQAB',
  n: 'sRJ8ZQzD9wcYFCTLLLWzMEEV_lCcBiSb0BiUvJRrPbFYRLnDzUOFmVFyBoMOAgtvKmDpFVBJPFqhKZQhDNlEFhGwoxJPTiHXfBQqYjEwqVvhBRVPTgvQdlKFQxvbIVJIEVxdMBhCcxSKZLNlmXNvEXMWCqTMVSMTiCyMQdVGVBHZjXhFXOWLbNRdmFwCTvSEDIQhLdyxSFhTiJZlUdCUJqfCXBLXBaKQCzYbmFqhCEXEwOFCyNVGMWDmxvVBXqNGbGxTFCyPXWKbBHFmEXOJhLYFvCPCTdMhBFqLQxdSVUFmCJyBEUvXhKbWNmTdFCXVLPHQGxYJEMBSNKZFTLbVXCUvMwDdXQEFPGCJmHNyBLKxVWTZSMdQFEXBCUvPHYJLNKMWGDFTZBQXSCEVPUJMHYNLKWGDFTZBQXSCEVPUJMHYNLKWGDFTZBQXSCEVPUJMHYNLKW',
};

/** RFC 9964's post-quantum key type — positive detection, must come back safe. */
const AKP_JWK = { kty: 'AKP', kid: 'prod-pq-1', alg: 'ML-DSA-65', pub: 'ZmFrZQ' };

interface Route {
  readonly status?: number;
  readonly body?: unknown;
  readonly text?: string;
  readonly headers?: Record<string, string>;
}

/** A `fetch` that serves a fixed routing table and records what was asked for. */
function fakeFetch(routes: Record<string, Route>): typeof globalThis.fetch & { calls: string[] } {
  const calls: string[] = [];
  const impl = (async (input: RequestInfo | URL) => {
    const url = typeof input === 'string' ? input : input.toString();
    calls.push(url);
    const route = routes[url];
    if (!route) return new Response('not found', { status: 404 });
    const body = route.text ?? (route.body === undefined ? '' : JSON.stringify(route.body));
    const status = route.status ?? 200;
    return new Response(status === 204 || status === 304 ? null : body, {
      status,
      headers: route.headers,
    });
  }) as typeof globalThis.fetch & { calls: string[] };
  impl.calls = calls;
  return impl;
}

function discoveryDoc(extra: Record<string, unknown> = {}): Record<string, unknown> {
  return { issuer: ISSUER, jwks_uri: JWKS, ...extra };
}

describe('discovery URL', () => {
  it('appends the well-known path to a bare issuer', () => {
    expect(discoveryUrl('https://acme.com').href).toBe(
      'https://acme.com/.well-known/openid-configuration',
    );
  });

  it('does not double up a trailing slash', () => {
    expect(discoveryUrl('https://acme.com/').href).toBe(
      'https://acme.com/.well-known/openid-configuration',
    );
  });

  it('keeps a tenant path', () => {
    expect(discoveryUrl('https://acme.com/tenant1').href).toBe(
      'https://acme.com/tenant1/.well-known/openid-configuration',
    );
  });

  it('takes an explicit well-known URL as given', () => {
    // Also how an RFC 8414 authorization-server metadata URL is reached.
    const url = 'https://acme.com/.well-known/oauth-authorization-server';
    expect(discoveryUrl(url).href).toBe(url);
  });

  it('rejects something that is not a URL', () => {
    expect(() => discoveryUrl('not a url')).toThrow(/not a valid URL/);
  });
});

describe('the wire is bounded', () => {
  it('refuses plain http to a remote host', async () => {
    const fetch = fakeFetch({});
    const audit = await auditIssuer('http://acme.com', { fetch });
    expect(audit.skipped[0]?.reason).toMatch(/use https/);
    expect(fetch.calls).toEqual([]); // refused before anything left the machine
  });

  it('allows plain http to localhost, where it is a developer, not a risk', async () => {
    const base = 'http://localhost:8080';
    const fetch = fakeFetch({
      [`${base}/.well-known/openid-configuration`]: { body: { jwks_uri: `${base}/jwks` } },
      [`${base}/jwks`]: { body: { keys: [] } },
    });
    const audit = await auditIssuer(base, { fetch });
    expect(audit.skipped).toEqual([]);
  });

  it('re-applies the scheme guard after a redirect', async () => {
    // The interesting attack: start on https, get bounced to http, and have
    // the key material arrive over a channel anybody can rewrite.
    const fetch = fakeFetch({
      [DISCOVERY]: { status: 302, headers: { location: 'http://evil.example/config' } },
    });
    const audit = await auditIssuer(ISSUER, { fetch });
    expect(audit.skipped[0]?.reason).toMatch(/use https/);
  });

  it('follows a redirect that stays on https', async () => {
    const fetch = fakeFetch({
      [DISCOVERY]: { status: 302, headers: { location: `${ISSUER}/real-config` } },
      [`${ISSUER}/real-config`]: { body: discoveryDoc() },
      [JWKS]: { body: { keys: [AKP_JWK] } },
    });
    const audit = await auditIssuer(ISSUER, { fetch });
    expect(audit.skipped).toEqual([]);
    expect(audit.findings.some((f) => f.severity === 'safe')).toBe(true);
  });

  it('gives up rather than chase a redirect loop', async () => {
    const fetch = fakeFetch({
      [DISCOVERY]: { status: 302, headers: { location: DISCOVERY } },
    });
    const audit = await auditIssuer(ISSUER, { fetch });
    expect(audit.skipped[0]?.reason).toMatch(/too many redirects/);
  });

  it('refuses an oversized body, by declared length and by what actually arrives', async () => {
    const declared = fakeFetch({
      [DISCOVERY]: { text: 'x', headers: { 'content-length': '999999999' } },
    });
    expect((await auditIssuer(ISSUER, { fetch: declared, maxBytes: 100 })).skipped[0]?.reason).toMatch(
      /over the 100-byte cap/,
    );

    const streamed = fakeFetch({ [DISCOVERY]: { text: 'x'.repeat(500) } });
    expect((await auditIssuer(ISSUER, { fetch: streamed, maxBytes: 100 })).skipped[0]?.reason).toMatch(
      /exceeded the 100-byte cap/,
    );
  });

  it('reports a non-JSON or failing response instead of crashing', async () => {
    const html = fakeFetch({ [DISCOVERY]: { text: '<html>login</html>' } });
    expect((await auditIssuer(ISSUER, { fetch: html })).skipped[0]?.reason).toMatch(/valid JSON/);

    const down = fakeFetch({ [DISCOVERY]: { status: 503, text: 'nope' } });
    expect((await auditIssuer(ISSUER, { fetch: down })).skipped[0]?.reason).toMatch(/HTTP 503/);
  });
});

describe('published keys', () => {
  it('classifies a live JWKS with the same code as a jwks.json on disk', async () => {
    const fetch = fakeFetch({
      [DISCOVERY]: { body: discoveryDoc() },
      [JWKS]: { body: { keys: [RSA_JWK] } },
    });
    const audit = await auditIssuer(ISSUER, { fetch });
    const key = audit.findings.find((f) => f.ruleId.startsWith('jwks/'));
    expect(key).toBeDefined();
    expect(key!.location.file).toBe(JWKS);
    expect(key!.role).toBe('publish'); // lands in the migration plan's "publish" step
  });

  it('reports an ML-DSA key as safe rather than staying silent', async () => {
    const fetch = fakeFetch({
      [DISCOVERY]: { body: discoveryDoc() },
      [JWKS]: { body: { keys: [AKP_JWK] } },
    });
    const audit = await auditIssuer(ISSUER, { fetch });
    const akp = audit.findings.find((f) => f.ruleId === 'jwks/akp');
    expect(akp?.severity).toBe('safe');
  });

  it('says so when an issuer publishes no jwks_uri', async () => {
    const fetch = fakeFetch({ [DISCOVERY]: { body: { issuer: ISSUER } } });
    const audit = await auditIssuer(ISSUER, { fetch });
    expect(audit.skipped[0]?.reason).toMatch(/no jwks_uri/);
  });

  it('resolves a relative jwks_uri against the discovery document', async () => {
    const fetch = fakeFetch({
      [DISCOVERY]: { body: { jwks_uri: '/keys' } },
      [`${ISSUER}/keys`]: { body: { keys: [RSA_JWK] } },
    });
    const audit = await auditIssuer(ISSUER, { fetch });
    expect(audit.findings.some((f) => f.location.file === `${ISSUER}/keys`)).toBe(true);
  });
});

describe('advertised algorithms are a capability, not a usage', () => {
  it('confirms a classical algorithm when the endpoint offers no alternative', () => {
    const { findings } = analyzeDiscovery(
      discoveryDoc({ id_token_signing_alg_values_supported: ['RS256', 'RS512'] }),
      DISCOVERY,
    );
    const rs256 = findings.find((f) => f.ruleId === 'oidc/rs256');
    expect(rs256?.severity).toBe('high');
    expect(rs256?.why).toMatch(/no quantum-safe alternative/);
  });

  it('drops to review when a quantum-safe option is offered too', () => {
    const { findings } = analyzeDiscovery(
      discoveryDoc({ id_token_signing_alg_values_supported: ['RS256', 'ML-DSA-65'] }),
      DISCOVERY,
    );
    expect(findings.find((f) => f.ruleId === 'oidc/rs256')?.severity).toBe('review');
    expect(findings.find((f) => f.ruleId === 'oidc/ml-dsa-65')?.severity).toBe('safe');
  });

  it('counts HMAC as a genuine quantum-safe option, because it is one', () => {
    const { findings } = analyzeDiscovery(
      discoveryDoc({ id_token_signing_alg_values_supported: ['RS256', 'HS256'] }),
      DISCOVERY,
    );
    expect(findings.find((f) => f.ruleId === 'oidc/rs256')?.severity).toBe('review');
  });

  it('judges each endpoint separately, so one PQ-capable endpoint cannot mask another', () => {
    // The trap the union would fall into: request objects accept ML-DSA, but
    // every ID token this issuer signs is still RSA. ID tokens are what your
    // application verifies, and they must stay a confirmed finding.
    const { findings } = analyzeDiscovery(
      discoveryDoc({
        id_token_signing_alg_values_supported: ['RS256'],
        request_object_signing_alg_values_supported: ['RS256', 'ML-DSA-65'],
      }),
      DISCOVERY,
    );
    const rs256 = findings.find((f) => f.ruleId === 'oidc/rs256');
    expect(rs256?.severity).toBe('high');
    expect(rs256?.detail).toContain('id_token');
    expect(rs256?.detail).toContain('request_object');
  });

  it('stays quiet about an algorithm it has no rule for', () => {
    const { findings } = analyzeDiscovery(
      discoveryDoc({ id_token_signing_alg_values_supported: ['FUTURE-ALG-1'] }),
      DISCOVERY,
    );
    expect(findings).toEqual([]);
  });

  it('reads every signing-algorithm field, not just id_token', () => {
    const { findings } = analyzeDiscovery(
      discoveryDoc({ userinfo_signing_alg_values_supported: ['ES256'] }),
      DISCOVERY,
    );
    expect(findings.find((f) => f.ruleId === 'oidc/es256')?.detail).toContain('userinfo');
  });
});

describe('several issuers at once', () => {
  it('keeps going when one is unreachable', async () => {
    const other = 'https://good.example';
    const fetch = fakeFetch({
      [`${other}/.well-known/openid-configuration`]: { body: { jwks_uri: `${other}/jwks` } },
      [`${other}/jwks`]: { body: { keys: [RSA_JWK] } },
      // issuer.example is absent from the table → 404
    });
    const result = await auditIssuers([ISSUER, other], { fetch });
    expect(result.skipped.some((s) => s.file.startsWith(ISSUER))).toBe(true);
    expect(result.findings.some((f) => f.location.file === `${other}/jwks`)).toBe(true);
    expect(result.scanners).toEqual(['oidc']);
  });

  it('announces each issuer as it goes', async () => {
    const seen: string[] = [];
    await auditIssuers([ISSUER], { fetch: fakeFetch({}), onIssuer: (i) => seen.push(i) });
    expect(seen).toEqual([ISSUER]);
  });
});

describe('reporters understand a remote location', () => {
  async function remoteResult() {
    const fetch = fakeFetch({
      [DISCOVERY]: { body: discoveryDoc({ id_token_signing_alg_values_supported: ['RS256'] }) },
      [JWKS]: { body: { keys: [RSA_JWK] } },
    });
    return auditIssuers([ISSUER], { fetch });
  }

  it('prints the URL rather than a path mangled by relativization', async () => {
    const result = await remoteResult();
    const text = renderText(result, { color: false });
    // Left to `relative()`, `https://issuer.example/jwks.json` under a root of
    // `https://issuer.example` would have rendered as the bare `jwks.json` —
    // technically a path, and useless for finding the key again.
    expect(text).toContain(JWKS);
    expect(text).not.toMatch(/^\s+jwks\.json$/m);
  });

  it('keeps the URL intact in a migration plan', async () => {
    const result = await remoteResult();
    expect(renderPlan(result)).toContain(JWKS);
  });

  it('names each key when several share one URL and no line separates them', async () => {
    // Four keys in one JWKS would otherwise print the same URL four times,
    // naming none of the keys that actually have to be rotated.
    const second = { ...RSA_JWK, kid: 'prod-2025' };
    const fetch = fakeFetch({
      [DISCOVERY]: { body: discoveryDoc() },
      [JWKS]: { body: { keys: [RSA_JWK, second] } },
    });
    const markdown = renderPlan(await auditIssuers([ISSUER], { fetch }));
    expect(markdown).toContain(`${JWKS} — kid: prod-2024`);
    expect(markdown).toContain(`${JWKS} — kid: prod-2025`);
  });

  it('emits SARIF without pinning a remote URI to the repository root', async () => {
    const result = await remoteResult();
    const doc = JSON.parse(renderSarif(result)) as {
      runs: {
        results: { locations: { physicalLocation: { artifactLocation: Record<string, string> } }[] }[];
        originalUriBaseIds?: unknown;
      }[];
    };
    const run = doc.runs[0]!;
    for (const r of run.results) {
      const loc = r.locations[0]!.physicalLocation.artifactLocation;
      expect(loc.uri).toMatch(/^https:\/\//);
      expect(loc.uriBaseId).toBeUndefined();
    }
    // Nothing references SRCROOT, so it must not be declared with a bogus URI.
    expect(run.originalUriBaseIds).toBeUndefined();
  });
});
