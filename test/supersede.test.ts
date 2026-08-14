import { fileURLToPath } from 'node:url';
import { describe, it, expect } from 'vitest';
import { scan } from '../src/engine.ts';
import { PACKAGES_BY_RULE_PREFIX, JSONWEBTOKEN_RULES } from '../src/rules/index.ts';
import { SEVERITY_RANK, type Finding } from '../src/types.ts';

/**
 * A manifest entry is a claim about what a project *can* do; a confirmed call
 * site is a fact about what it *does*. When both describe the same package the
 * fact wins, and the manifest entry keeps only its inventory value.
 *
 * The boundaries that make that safe, each pinned here:
 *
 * 1. It only ever **lowers** severity — no finding can be invented by it.
 * 2. It fires only on **confirmation**, and only for packages the AST scanner
 *    has rules for. A package with no ground truth is untouched.
 * 3. The entry is **downgraded, not removed** — the package is still installed,
 *    and "no vulnerable usage found" is not proof that none exists.
 * 4. v0.0.1 manifest-only behaviour is **unchanged**, because nothing can be
 *    confirmed without source.
 */

const fixture = (name: string): string =>
  fileURLToPath(new URL(`./fixtures/${name}`, import.meta.url));

const PQ_ONLY = fixture('deps-pq-only');
const CONFIRMED = fixture('deps-confirmed');
const MANIFEST_ONLY = fixture('deps-basic');

const dep = (findings: readonly Finding[], pkg: string): Finding | undefined =>
  findings.find((f) => f.source === 'deps' && f.package === pkg);

describe('a fully post-quantum service', () => {
  it('reports nothing vulnerable at all', async () => {
    // The whole promise, in one assertion. Before this reconciliation, this
    // exact project produced a `review` telling a service that signs only with
    // ML-DSA to "check which alg values you actually use" — directly above a
    // `safe` finding naming the algorithm it uses.
    const { findings, counts } = await scan({ root: PQ_ONLY });

    expect(counts.critical).toBe(0);
    expect(counts.high).toBe(0);
    expect(counts.medium).toBe(0);
    expect(counts.review).toBe(0);
    expect(counts.safe).toBe(1);

    const jose = dep(findings, 'jose');
    expect(jose?.severity).toBe('info');
    expect(jose?.why).toContain('post-quantum or otherwise unaffected');
    expect(jose?.migration).toBe(''); // nothing to migrate, so nothing to advise
  });

  it('still lists the package, because absence of evidence is not proof', async () => {
    // A file could have failed to parse; the package is installed either way.
    const { findings } = await scan({ root: PQ_ONLY });
    expect(dep(findings, 'jose')).toBeDefined();
  });
});

describe('when confirmed usage is vulnerable', () => {
  it('leaves the severity with the call site that can be fixed', async () => {
    const { findings } = await scan({ root: CONFIRMED });
    const site = findings.find((f) => f.ruleId === 'jsonwebtoken/rs256');
    expect(site?.severity).toBe('high');
    expect(dep(findings, 'jsonwebtoken')?.severity).toBe('info');
    // One risk, counted once.
    expect(findings.filter((f) => f.severity === 'high')).toHaveLength(1);
  });

  it('points at the call sites rather than repeating generic advice', async () => {
    const { findings } = await scan({ root: CONFIRMED });
    const jsonwebtoken = dep(findings, 'jsonwebtoken');
    expect(jsonwebtoken?.why).toContain('carries the actual verdict');
    expect(jsonwebtoken?.confidence).toBe('high'); // we know it is used, not suspect it
  });
});

describe('the rule is self-limiting', () => {
  it('leaves a package it cannot confirm exactly as it was', async () => {
    // node-forge sits in the same manifest as a confirmed jsonwebtoken. The
    // AST scanner has no rules for it, so there is no ground truth to
    // supersede anything with. A regression that downgraded every dependency
    // once any package was confirmed would show up here.
    const withSource = await scan({ root: CONFIRMED });
    const forge = dep(withSource.findings, 'node-forge');
    expect(forge?.severity).toBe('review');
    expect(forge?.why).not.toContain('inventory only');
  });

  it('only claims packages the rules actually speak for', () => {
    // Derived from the rules' own module specifiers, so a prefix and a package
    // name diverging cannot silently break the mapping.
    expect(PACKAGES_BY_RULE_PREFIX.get('jsonwebtoken')).toEqual(['jsonwebtoken']);
    expect(PACKAGES_BY_RULE_PREFIX.get('jose')).toEqual(['jose']);
    expect(PACKAGES_BY_RULE_PREFIX.get('express-jwt')).toEqual(['express-jwt']);
    // Node's crypto is a builtin and can never be a manifest entry.
    expect(PACKAGES_BY_RULE_PREFIX.get('crypto')).toBeUndefined();
    expect(PACKAGES_BY_RULE_PREFIX.get('webcrypto')).toBeUndefined();
    for (const packages of PACKAGES_BY_RULE_PREFIX.values()) {
      for (const pkg of packages) {
        expect(pkg.startsWith('node:')).toBe(false);
        expect(pkg).not.toBe('crypto');
      }
    }
  });
});

describe('in a monorepo', () => {
  const MONOREPO = fixture('deps-monorepo');

  it('finds every manifest, not only the one at the root', async () => {
    // Found scanning a real fintech monorepo: the org root has no package.json,
    // and the scan reported zero dependencies while saying nothing whatsoever
    // about the nine manifests beneath it. Silent under-reporting is the one
    // failure mode this tool refuses everywhere else — it is why `skipped[]`
    // exists — and here it was doing it by design.
    const { findings } = await scan({ root: MONOREPO });
    const manifests = findings.filter((f) => f.source === 'deps');
    expect(manifests).toHaveLength(2);
    expect(new Set(manifests.map((f) => f.location.file)).size).toBe(2);
  });

  it('does not let one package vouch for another', async () => {
    // The scoping this turned up: usage confirmed in one package had been
    // downgrading the manifest of every *sibling* that listed the same library
    // — including services whose usage was never confirmed at all.
    const { findings } = await scan({ root: MONOREPO });
    const byPackageDir = new Map(
      findings
        .filter((f) => f.source === 'deps')
        .map((f) => [f.location.file.includes('unused') ? 'unused' : 'used', f]),
    );

    expect(byPackageDir.get('used')?.severity).toBe('info'); // its own usage is confirmed
    expect(byPackageDir.get('unused')?.severity).toBe('high'); // nothing confirms this one
  });
});

describe('a library default is confirmed usage', () => {
  it('reports the safe default instead of staying silent', async () => {
    // Found on a real backend: two services sign JWTs with no `algorithm`
    // option, which jsonwebtoken documents and enforces as HS256. The scanner
    // said nothing, so nothing confirmed the package — and the manifest entry
    // stayed at full severity, warning about a library whose actual use in that
    // codebase was provably safe.
    const { findings } = await scan({ root: fixture('ast-jsonwebtoken') });
    const byDefault = findings.find((f) => f.title.includes('library default'));

    expect(byDefault?.severity).toBe('safe');
    expect(byDefault?.algorithm).toBe('HMAC (HS256)');
    expect(byDefault?.why).toContain('defaults to HS256');
  });

  it('stays silent when the options object cannot be seen into', async () => {
    // An options object we cannot resolve may well carry an algorithm. Applying
    // the default there would be a guess wearing the clothes of a fact.
    const { findings } = await scan({ root: fixture('ast-jsonwebtoken') });
    const unresolved = findings.filter((f) => f.ruleId === 'jsonwebtoken/review');
    expect(unresolved.length).toBeGreaterThan(0);
    for (const finding of unresolved) {
      expect(finding.severity).toBe('review'); // never quietly turned into "safe"
    }
  });

  it('gives verify no default, because its algorithms come from the key', async () => {
    // jsonwebtoken's verify.js infers the allowed set from the key type when
    // `algorithms` is absent, so unlike sign there is nothing static to claim.
    const jwtRules = [...JSONWEBTOKEN_RULES];
    const sign = jwtRules.find((r) => r.export === 'sign');
    const verify = jwtRules.find((r) => r.export === 'verify');
    expect(sign?.defaultAlg).toBe('HS256');
    expect(verify?.defaultAlg).toBeUndefined();
  });
});

describe('it can only ever lower a severity', () => {
  it('never raises one, in any fixture', async () => {
    for (const root of [PQ_ONLY, CONFIRMED, MANIFEST_ONLY]) {
      const { findings } = await scan({ root });
      for (const finding of findings) {
        if (finding.source !== 'deps') continue;
        if (finding.severity !== 'info') continue;
        // An `info` dependency must have been downgraded, never promoted:
        // nothing in the knowledge base ships at `info`.
        expect(finding.why).toContain('inventory only');
      }
    }
  });

  it('leaves a manifest-only project untouched, preserving v0.0.1 behaviour', async () => {
    // deps-basic has no source at all, so nothing can be confirmed there — and
    // it is the oracle the v0.0.1 parity test compares against.
    const { findings } = await scan({ root: MANIFEST_ONLY });
    expect(findings.length).toBeGreaterThan(0);
    for (const finding of findings) {
      expect(finding.source).toBe('deps');
      expect(finding.severity).not.toBe('info');
      expect(SEVERITY_RANK[finding.severity]).toBeLessThanOrEqual(SEVERITY_RANK.safe);
    }
  });
});

describe('exit codes follow the reconciled verdict', () => {
  it('does not fail a build for a package whose confirmed usage is safe', async () => {
    // `info` ranks below every allowed --fail-on threshold, so a fully
    // post-quantum project cannot be failed by its own dependency list.
    const { findings } = await scan({ root: PQ_ONLY });
    const worst = Math.min(...findings.map((f) => SEVERITY_RANK[f.severity]));
    expect(worst).toBeGreaterThan(SEVERITY_RANK.review);
  });
});
