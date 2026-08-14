import { fileURLToPath } from 'node:url';
import { describe, it, expect } from 'vitest';
import { scan } from '../src/engine.ts';
import { renderPlan } from '../src/reporters/plan.ts';
import { MIGRATION_ROLES, type MigrationRole, type ScanResult } from '../src/types.ts';
import {
  NODE_CRYPTO_RULES,
  JSONWEBTOKEN_RULES,
  JWT_MIDDLEWARE_RULES,
  JOSE_RULES,
  WEBCRYPTO_METHODS,
} from '../src/rules/index.ts';
import { RECIPES } from '../src/rules/recipes.ts';

/**
 * The migration plan's contract:
 *
 * 1. **The order is the product.** Verifiers before signers, always — getting
 *    that backwards is what rejects every token in production.
 * 2. **A step is never dropped for want of evidence.** This scan sees one
 *    repository; verifiers and key files routinely live elsewhere. "No sites
 *    found" must never read as "skip this step".
 * 3. **Nothing finished or unresolved is presented as work.** `safe` findings
 *    are already done and `review` findings are unproven; neither belongs in an
 *    ordered step.
 */

const fixture = (name: string): string =>
  fileURLToPath(new URL(`./fixtures/${name}`, import.meta.url));

const JWT = fixture('ast-jsonwebtoken');
const DEPS_BASIC = fixture('deps-basic');
const DEPS_CLEAN = fixture('deps-clean');
const REPO = fileURLToPath(new URL('../', import.meta.url));

async function plan(root: string): Promise<{ result: ScanResult; markdown: string }> {
  const result = await scan({ root });
  return { result, markdown: renderPlan(result) };
}

/** The text of one `### Step N · …` block, up to the next heading of any level. */
function stepBody(markdown: string, heading: string): string {
  const lines = markdown.split('\n');
  const start = lines.findIndex((l) => l.startsWith('### ') && l.includes(heading));
  if (start === -1) return '';
  const rest = lines.slice(start + 1);
  const end = rest.findIndex((l) => l.startsWith('#'));
  return (end === -1 ? rest : rest.slice(0, end)).join('\n');
}

describe('every rule declares where it sits in a migration', () => {
  // A rule without a role would produce findings that quietly fall out of every
  // step — present in the JSON, invisible in the plan. The type system enforces
  // the field; this enforces that its value is real.
  const roles = new Set<string>(MIGRATION_ROLES);

  it('node:crypto rules', () => {
    const bad = NODE_CRYPTO_RULES.filter((r) => !roles.has(r.role)).map((r) => r.id);
    expect(bad).toEqual([]);
    expect(NODE_CRYPTO_RULES.length).toBeGreaterThan(0);
  });

  it('JWT call rules', () => {
    const all = [...JSONWEBTOKEN_RULES, ...JWT_MIDDLEWARE_RULES, ...JOSE_RULES];
    const bad = all.filter((r) => !roles.has(r.role)).map((r) => `${r.ruleIdPrefix}.${r.export}`);
    expect(bad).toEqual([]);
  });

  it('WebCrypto methods', () => {
    const bad = Object.entries(WEBCRYPTO_METHODS)
      .filter(([, m]) => !roles.has(m.role))
      .map(([name]) => name);
    expect(bad).toEqual([]);
  });

  it('and every finding a real scan produces carries one', async () => {
    const result = await scan({ root: REPO });
    const bad = result.findings.filter((f) => !roles.has(f.role)).map((f) => f.ruleId);
    expect(bad).toEqual([]);
  });
});

describe('signing and verifying are told apart', () => {
  it('separates them even though they share a rule id', async () => {
    // `jsonwebtoken.sign` and `jsonwebtoken.verify` both emit `jsonwebtoken/<alg>`.
    // If the role were derived from the rule id, this distinction — the one the
    // whole plan is ordered around — would not exist.
    const result = await scan({ root: JWT });
    const jwt = result.findings.filter((f) => f.ruleId.startsWith('jsonwebtoken/'));
    const roles = new Set(jwt.map((f) => f.role));
    expect(roles.has('sign')).toBe(true);
    expect(roles.has('verify')).toBe(true);
  });

  it('puts them in different steps, verifiers first', async () => {
    const { markdown } = await plan(JWT);
    const verifyStep = markdown.indexOf('### Step 1 · Teach every verifier');
    const signStep = markdown.indexOf('### Step 3 · Switch signing');
    expect(verifyStep).toBeGreaterThan(-1);
    expect(signStep).toBeGreaterThan(verifyStep); // the whole point of the ordering

    expect(stepBody(markdown, 'Teach every verifier')).toContain('jsonwebtoken.verify');
    expect(stepBody(markdown, 'Teach every verifier')).not.toContain('jsonwebtoken.sign');
    expect(stepBody(markdown, 'Switch signing')).toContain('jsonwebtoken.sign');
    expect(stepBody(markdown, 'Switch signing')).not.toContain('jsonwebtoken.verify');
  });
});

describe('steps are never dropped for want of evidence', () => {
  it('prints all four signature steps even when one matched nothing', async () => {
    // This fixture has verifiers and signers but no key material — the usual
    // case, since keys live outside version control. Dropping the key step
    // would produce a plan that says to switch signing to a key nobody made.
    const { markdown } = await plan(JWT);
    expect(markdown).toContain('### Step 1 · Teach every verifier both algorithms');
    expect(markdown).toContain('### Step 2 · Create and publish the new key material · 0 sites');
    expect(markdown).toContain('### Step 3 · Switch signing');
    expect(markdown).toContain('### Step 4 · Retire the classical key');
    expect(stepBody(markdown, 'Create and publish')).toContain('does not mean the step can be skipped');
  });

  it('keeps step numbers stable regardless of what matched', async () => {
    // Two very different projects must agree on what "step 3" means, or the
    // number is useless for talking about progress.
    const small = await plan(JWT);
    const big = await plan(REPO);
    for (const { markdown } of [small, big]) {
      expect(markdown).toContain('### Step 3 · Switch signing');
      expect(markdown).toContain('### Step 4 · Retire the classical key');
    }
  });

  it('never claims the closing step searched for sites', async () => {
    const { markdown } = await plan(JWT);
    expect(markdown).not.toMatch(/### Step 4 · Retire the classical key ·/);
  });
});

describe('finished and unproven work stays out of the steps', () => {
  it('does not ask you to migrate what is already safe', async () => {
    const { result, markdown } = await plan(JWT);
    const safe = result.findings.filter((f) => f.severity === 'safe');
    expect(safe.length).toBeGreaterThan(0);

    const steps = ['Teach every verifier', 'Create and publish', 'Switch signing'].map((h) =>
      stepBody(markdown, h),
    );
    const alreadySafe = markdown.slice(markdown.indexOf('## Already safe'));

    for (const finding of safe) {
      // The exact site, not just the algorithm name: this fixture signs HS256
      // on one line of a file whose *other* lines are real work, so only a
      // location check can tell "excluded" from "coincidentally absent".
      const site = `${finding.location.file.split(/[\\/]/).pop()}:${finding.location.line}`;
      for (const body of steps) {
        expect(body, `${site} is finished work and must not appear in a step`).not.toContain(site);
      }
      expect(alreadySafe).toContain(site);
    }
  });

  it('quarantines unresolved algorithms instead of guessing a step for them', async () => {
    const { markdown } = await plan(JWT);
    expect(markdown).toContain('## Needs a human look');
    for (const heading of ['Teach every verifier', 'Create and publish', 'Switch signing']) {
      expect(stepBody(markdown, heading)).not.toContain('unresolved algorithm');
    }
  });

  it('lists dependencies as inventory, never as a step', async () => {
    const { markdown } = await plan(DEPS_BASIC);
    expect(markdown).toContain('## Dependencies');
    expect(markdown).toContain('capability, not a call site');
    expect(markdown).not.toContain('### Step');
  });

  it('keeps every dependency in inventory whatever its severity', async () => {
    // Found by running against a real project: partitioning by severity before
    // role sent a `review` dependency into "needs a human look", where it was
    // told "the algorithm could not be resolved statically" — which never
    // happened to it, nothing was ever resolved. A `safe` one was listed under
    // "already safe" as a migrated *site*, pointing at a file with no line.
    const { result, markdown } = await plan(DEPS_BASIC);

    const inventory = result.findings.filter((f) => f.role === 'inventory');
    expect(inventory.some((f) => f.severity === 'review')).toBe(true);
    expect(inventory.some((f) => f.severity === 'safe')).toBe(true);

    const deps = markdown.slice(markdown.indexOf('## Dependencies'));
    for (const finding of inventory) {
      expect(deps, `${finding.ruleId} belongs in the dependency inventory`).toContain(finding.title);
    }
    // And nowhere that describes call sites.
    expect(markdown).not.toContain('## Needs a human look');
    expect(markdown).not.toContain('## Already safe');
  });

  it('shows each dependency’s verdict, since the section mixes severities', async () => {
    const { markdown } = await plan(DEPS_BASIC);
    expect(markdown).toMatch(/- \*\*crypto-js[^\n]*· review ·/);
    expect(markdown).toMatch(/- \*\*bcrypt[^\n]*· safe ·/);
    expect(markdown).toMatch(/- \*\*jsonwebtoken[^\n]*· high ·/);
  });

  it('calls a manifest entry a package rather than a site', async () => {
    const { markdown } = await plan(DEPS_BASIC);
    const deps = markdown.slice(markdown.indexOf('## Dependencies'));
    expect(deps).toContain('package');
    expect(deps).not.toMatch(/· \d+ sites?$/m);
  });
});

describe('the two tracks', () => {
  it('routes key agreement and encryption away from the ordered track', async () => {
    const { result, markdown } = await plan(REPO);
    expect(markdown).toContain('## Track B — Encryption and key agreement');

    const trackB = markdown.slice(markdown.indexOf('## Track B'));
    const kex = result.findings.filter(
      (f) => f.category === 'key-exchange' && f.severity !== 'safe' && f.severity !== 'review',
    );
    expect(kex.length).toBeGreaterThan(0);
    expect(trackB).toContain('createECDH');
    // Track B is urgent but unordered — it must not present itself as steps.
    expect(trackB.split('### Step').length).toBe(1);
  });

  it('says plainly why the encryption track cannot wait', async () => {
    const { markdown } = await plan(REPO);
    expect(markdown).toContain('Recorded ciphertext is already exposed');
  });
});

describe('a clean project', () => {
  it('produces a plan that says there is nothing to do', async () => {
    const { markdown } = await plan(DEPS_CLEAN);
    expect(markdown).toContain('# Post-quantum migration plan');
    expect(markdown).toContain('Nothing to migrate');
    expect(markdown).not.toContain('## Track A');
    expect(markdown).not.toContain('## Track B');
  });
});

describe('output shape', () => {
  it('uses forward slashes so a plan reads the same on every platform', async () => {
    const { markdown } = await plan(JWT);
    const paths = [...markdown.matchAll(/^ {2}- `([^`]+)`$/gm)].map((m) => m[1]!);
    expect(paths.length).toBeGreaterThan(0);
    for (const path of paths) expect(path).not.toContain('\\');
  });

  it('closes every collapsible recipe it opens', async () => {
    const { markdown } = await plan(REPO);
    const open = (markdown.match(/<details>/g) ?? []).length;
    const close = (markdown.match(/<\/details>/g) ?? []).length;
    expect(open).toBe(close);
    expect(open).toBeGreaterThan(0);
  });

  it('collapses repeated call sites into one entry that keeps every location', async () => {
    const { result, markdown } = await plan(REPO);
    const rsaKeygen = result.findings.filter(
      (f) => f.ruleId === 'crypto/generate-keypair-rsa',
    ).length;
    expect(rsaKeygen).toBeGreaterThan(1);
    expect(markdown).toContain(`\`RSA\` · ${rsaKeygen} sites`);
  });

  it('gives every recipe a reference a reader can check', () => {
    for (const [id, recipe] of Object.entries(RECIPES)) {
      expect(recipe.references.length, `recipe ${id} has no references`).toBeGreaterThan(0);
      expect(recipe.steps.length, `recipe ${id} has no steps`).toBeGreaterThan(0);
    }
  });

  it('never invents an estimate', async () => {
    // No effort numbers, no timelines: the plan orders work, it does not
    // pretend to know how long that work takes in somebody else's codebase.
    const { markdown } = await plan(REPO);
    expect(markdown).not.toMatch(/\b\d+\s*(hours?|days?|weeks?|months?|sprints?)\b/i);
    expect(markdown).not.toMatch(/\beffort\b/i);
  });
});

describe('role coverage of the plan itself', () => {
  it('places every actionable finding into some section', async () => {
    // A finding that reaches no track and no section would vanish from the
    // plan while still being reported everywhere else.
    const result = await scan({ root: REPO });
    const markdown = renderPlan(result);
    const placed = new Set<MigrationRole>();
    for (const finding of result.findings) {
      if (finding.severity === 'safe' || finding.severity === 'review') continue;
      placed.add(finding.role);
    }
    for (const role of placed) {
      expect(MIGRATION_ROLES).toContain(role);
    }
    // Every distinct title of an actionable finding appears somewhere in the plan.
    const missing = result.findings
      .filter((f) => f.severity !== 'safe' && f.severity !== 'review')
      .map((f) => f.title)
      .filter((title) => !markdown.includes(title));
    expect([...new Set(missing)]).toEqual([]);
  });
});
