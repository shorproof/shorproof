import { Buffer } from 'node:buffer';
import type { ArtifactFinding, ScanResult, SeverityCounts, SkippedFile, Severity } from '../types.ts';
import { SEVERITIES, SEVERITY_RANK } from '../types.ts';
import { analyzeJwks } from '../scanners/artifacts.ts';
import { analyzeDiscovery } from './analyze.ts';
import { VERSION } from '../version.ts';

/**
 * The network half of the `oidc` command.
 *
 * This is the only code in shorproof that makes an outbound request, and it
 * runs only when a user explicitly types `shorproof oidc <url>`. A plain
 * `shorproof` scan never reaches this file. That boundary is deliberate: a
 * security scanner that quietly talks to the network is a supply-chain problem,
 * and CLAUDE.md keeps live scanning out of the default path on purpose.
 *
 * For the same reason there is no "find issuer URLs in the source and audit
 * them" mode. Fetching URLs discovered inside files is how a scanner becomes an
 * SSRF and exfiltration vector in somebody's CI. Every URL audited here was
 * typed by a human.
 *
 * Everything that touches the wire is bounded — scheme, time, size, redirects —
 * and `fetch` itself is injectable, so the test suite exercises all of it
 * without a single real request.
 */

/** How long any one request may take. */
const DEFAULT_TIMEOUT_MS = 10_000;

/** Cap on a response body. A discovery document or JWKS is kilobytes; this is generous. */
const DEFAULT_MAX_BYTES = 1024 * 1024;

/** Redirect hops to follow. Enough for the usual issuer→tenant hop, not enough to wander. */
const MAX_REDIRECTS = 3;

const USER_AGENT = `shorproof/${VERSION} (+https://github.com/shorproof/shorproof)`;

export interface OidcOptions {
  /** Injected for tests, and for a host that needs its own HTTP stack or proxy. */
  readonly fetch?: typeof globalThis.fetch;
  readonly timeoutMs?: number;
  readonly maxBytes?: number;
  /** Called before each issuer is fetched, so a caller can say what it is waiting on. */
  readonly onIssuer?: (issuer: string) => void;
}

/** Hosts where plain HTTP is a developer running an issuer locally, not a risk. */
function isLoopback(hostname: string): boolean {
  const host = hostname.replace(/^\[|\]$/g, '');
  return host === 'localhost' || host === '127.0.0.1' || host === '::1';
}

/**
 * Refuse plain HTTP to anything but a loopback host. Fetching an issuer's key
 * material over a channel anybody can rewrite would make the entire audit
 * meaningless — the answer would be whatever the network wanted it to be.
 */
function assertSafeScheme(url: URL): void {
  if (url.protocol === 'https:') return;
  if (url.protocol === 'http:' && isLoopback(url.hostname)) return;
  throw new Error(
    `refusing to fetch ${url.href} over ${url.protocol.replace(':', '')} — use https (plain http is allowed only for localhost)`,
  );
}

/**
 * The discovery URL for an issuer. A URL that already points at a `.well-known`
 * document is used as given, so `oidc` also accepts an RFC 8414 authorization
 * server metadata URL, or a discovery document behind a non-standard path.
 */
export function discoveryUrl(issuer: string): URL {
  let url: URL;
  try {
    url = new URL(issuer);
  } catch {
    throw new Error(`not a valid URL: ${issuer}`);
  }
  if (url.pathname.includes('/.well-known/')) return url;
  const base = url.pathname.endsWith('/') ? url.pathname.slice(0, -1) : url.pathname;
  url.pathname = `${base}/.well-known/openid-configuration`;
  return url;
}

/** Read a response body, refusing to buffer more than `maxBytes`. */
async function readCapped(response: Response, maxBytes: number, url: string): Promise<string> {
  const declared = Number(response.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > maxBytes) {
    throw new Error(`response from ${url} is ${declared} bytes, over the ${maxBytes}-byte cap`);
  }

  const body = response.body;
  if (!body) return '';

  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      throw new Error(`response from ${url} exceeded the ${maxBytes}-byte cap`);
    }
    chunks.push(value);
  }
  return new TextDecoder().decode(Buffer.concat(chunks));
}

/**
 * GET a URL, following a bounded number of redirects by hand so the scheme
 * guard is re-applied at every hop — an https URL that redirects to http would
 * otherwise slip straight past it.
 */
async function getJson(url: URL, options: OidcOptions): Promise<unknown> {
  const doFetch = options.fetch ?? globalThis.fetch;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_BYTES;

  let current = url;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    assertSafeScheme(current);
    const response = await doFetch(current.href, {
      redirect: 'manual',
      signal: AbortSignal.timeout(timeoutMs),
      headers: { accept: 'application/json', 'user-agent': USER_AGENT },
    });

    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get('location');
      if (!location) throw new Error(`${current.href} returned ${response.status} with no location`);
      current = new URL(location, current);
      continue;
    }
    if (!response.ok) {
      throw new Error(`${current.href} returned HTTP ${response.status}`);
    }

    const text = await readCapped(response, maxBytes, current.href);
    try {
      return JSON.parse(text);
    } catch {
      throw new Error(`${current.href} did not return valid JSON`);
    }
  }
  throw new Error(`too many redirects fetching ${url.href}`);
}

export interface IssuerAudit {
  readonly findings: readonly ArtifactFinding[];
  readonly skipped: readonly SkippedFile[];
}

/**
 * Audit one issuer: read its discovery document, then its key set. A failure
 * anywhere is reported as a skip rather than thrown, so one unreachable issuer
 * cannot hide what the others said — the same rule the file scanners follow for
 * an un-analyzable file.
 */
export async function auditIssuer(issuer: string, options: OidcOptions = {}): Promise<IssuerAudit> {
  let url: URL;
  try {
    url = discoveryUrl(issuer);
  } catch (err) {
    return { findings: [], skipped: [{ file: issuer, reason: (err as Error).message }] };
  }

  let doc: unknown;
  try {
    doc = await getJson(url, options);
  } catch (err) {
    return { findings: [], skipped: [{ file: url.href, reason: (err as Error).message }] };
  }

  const discovery = analyzeDiscovery(doc, url.href);
  const findings = [...discovery.findings];
  const skipped: SkippedFile[] = [];

  if (discovery.jwksUri === null) {
    skipped.push({
      file: url.href,
      reason: 'discovery document publishes no jwks_uri — no keys could be checked',
    });
    return { findings, skipped };
  }

  let jwksUrl: URL;
  try {
    jwksUrl = new URL(discovery.jwksUri, url);
  } catch {
    skipped.push({ file: url.href, reason: `jwks_uri is not a valid URL: ${discovery.jwksUri}` });
    return { findings, skipped };
  }

  try {
    const jwks = await getJson(jwksUrl, options);
    // Same classifier as a jwks.json on disk — one implementation of the crypto.
    findings.push(...analyzeJwks(JSON.stringify(jwks), jwksUrl.href));
  } catch (err) {
    skipped.push({ file: jwksUrl.href, reason: (err as Error).message });
  }

  return { findings, skipped };
}

function emptyCounts(): SeverityCounts {
  const counts = {} as Record<Severity, number>;
  for (const severity of SEVERITIES) counts[severity] = 0;
  return counts;
}

/**
 * Audit several issuers and merge the results into the same {@link ScanResult}
 * every reporter already understands — so `oidc` gets text, JSON, SARIF, CBOM
 * and the migration plan for free, and a JWKS key at a live issuer lands in the
 * plan's "publish the new key material" step exactly like one on disk.
 */
export async function auditIssuers(
  issuers: readonly string[],
  options: OidcOptions = {},
): Promise<ScanResult> {
  const findings: ArtifactFinding[] = [];
  const skipped: SkippedFile[] = [];

  for (const issuer of issuers) {
    options.onIssuer?.(issuer);
    const audit = await auditIssuer(issuer, options);
    findings.push(...audit.findings);
    skipped.push(...audit.skipped);
  }

  findings.sort(
    (a, b) =>
      SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] ||
      a.location.file.localeCompare(b.location.file) ||
      a.ruleId.localeCompare(b.ruleId),
  );
  skipped.sort((a, b) => a.file.localeCompare(b.file));

  const counts = emptyCounts();
  for (const finding of findings) counts[finding.severity]++;

  return {
    tool: 'shorproof',
    version: VERSION,
    root: issuers.join(', '),
    findings,
    counts,
    scanners: ['oidc'],
    skipped,
  };
}
