import { fileURLToPath } from 'node:url';
import { describe, it, expect } from 'vitest';
import { scan } from '../src/engine.ts';
import { renderAgility, renderPlan } from '../src/reporters/index.ts';
import { AGILITY_SOURCES, type AgilitySource, type Finding } from '../src/types.ts';

/**
 * The crypto-agility report measures a different thing from every other output:
 * not how exposed you are, but how many places you would have to change.
 *
 * The properties worth pinning down:
 *
 * 1. **Each level is an AST fact.** A parameter is a parameter, an import is an
 *    import, `process.env.X` is `process.env.X`. Nothing is inferred from what
 *    an identifier is called.
 * 2. **Shared definitions collapse.** Two call sites reading one `const` are
 *    one edit point. That collapse *is* the measurement.
 * 3. **The number never flatters.** Values from configuration are excluded
 *    rather than counted as free work; imported and computed ones cannot be
 *    located, and the report says the total is a lower bound.
 * 4. **Agility is not a severity.** It must not reach `--fail-on`, and a
 *    finding with no algorithm choice in code must carry none at all.
 */

const AGILITY = fileURLToPath(new URL('./fixtures/ast-agility', import.meta.url));
const DEPS_BASIC = fileURLToPath(new URL('./fixtures/deps-basic', import.meta.url));
const ARTIFACTS = fileURLToPath(new URL('./fixtures/artifacts-jwks', import.meta.url));
const CLEAN = fileURLToPath(new URL('./fixtures/deps-clean', import.meta.url));

/** Agility source of the finding at a given file:line, for the fixture assertions. */
function sourceAt(findings: readonly Finding[], file: string, line: number): AgilitySource | null {
  const hit = findings.find(
    (f) => f.location.file.endsWith(file) && f.location.line === line && f.source === 'ast',
  );
  return hit && hit.source === 'ast' ? (hit.agility?.source ?? null) : null;
}

describe('each agility level is recognised', () => {
  it('classifies all six from real code', async () => {
    const { findings } = await scan({ root: AGILITY });

    expect(sourceAt(findings, 'inline.mjs', 4)).toBe('inline');
    expect(sourceAt(findings, 'local.mjs', 6)).toBe('local');
    expect(sourceAt(findings, 'module.mjs', 6)).toBe('module');
    expect(sourceAt(findings, 'imported.mjs', 5)).toBe('imported');
    expect(sourceAt(findings, 'config.mjs', 4)).toBe('config'); // process.env.JWT_ALG
    expect(sourceAt(findings, 'config.mjs', 7)).toBe('config'); // a function parameter
    expect(sourceAt(findings, 'dynamic.mjs', 5)).toBe('dynamic');
  });

  it('points at the definition, not the call site', async () => {
    const { findings } = await scan({ root: AGILITY });
    const site = findings.find(
      (f) => f.location.file.endsWith('module.mjs') && f.location.line === 7,
    );
    expect(site?.source).toBe('ast');
    if (site?.source !== 'ast') throw new Error('expected an AST finding');
    // The call is on line 7; the constant it reads is declared on line 4, and
    // line 4 is the thing you would edit.
    expect(site.agility?.line).toBe(4);
    expect(site.agility?.name).toBe('SIGNING_ALG');
  });

  it('does not send an inline literal "somewhere else"', async () => {
    // Found by running against a real project: a multi-line call has its
    // literal a line or two below the call site, so an inline decision was
    // rendered as "inline at the call site … → defined at line 45" beside a
    // site reported at line 44 — which reads as a contradiction.
    const report = renderAgility(await scan({ root: AGILITY }));
    const inlineSection = report.slice(report.indexOf('## inline at the call site'));
    const nextHeading = inlineSection.indexOf('\n## ', 1);
    const body = nextHeading === -1 ? inlineSection : inlineSection.slice(0, nextHeading);
    expect(body).not.toContain('defined at line');

    // A genuinely elsewhere definition still says so.
    const moduleSection = report.slice(report.indexOf('## a module-level const'));
    expect(moduleSection).toContain('defined at line 4');
  });

  it('names the environment variable a runtime choice comes from', async () => {
    const { findings } = await scan({ root: AGILITY });
    const site = findings.find((f) => f.location.file.endsWith('config.mjs') && f.location.line === 4);
    if (site?.source !== 'ast') throw new Error('expected an AST finding');
    expect(site.agility?.name).toBe('JWT_ALG');
  });

  it('only ever reports a known level', async () => {
    const { findings } = await scan({ root: AGILITY });
    for (const finding of findings) {
      if (finding.source !== 'ast' || !finding.agility) continue;
      expect(AGILITY_SOURCES).toContain(finding.agility.source);
    }
  });
});

describe('the count', () => {
  it('collapses call sites that share one definition', async () => {
    const result = await scan({ root: AGILITY });
    const report = renderAgility(result);
    // module.mjs has two sign calls reading one const: two sites, one edit.
    expect(report).toContain('| a module-level const | 2 | 1 |');
    expect(report).toContain('`module.mjs:4` — `SIGNING_ALG` · read by 2 sites');
  });

  it('adds up only what it can point at', async () => {
    const result = await scan({ root: AGILITY });
    // inline 2 + local 1 + module 1 = 4, across inline/local/module.mjs.
    expect(renderAgility(result)).toContain('**Blast radius: 4 edit points across 3 files.**');
  });

  it('excludes runtime configuration instead of scoring it as free work', async () => {
    const report = renderAgility(await scan({ root: AGILITY }));
    expect(report).toContain('| chosen at run time | 2 | 0 |');
    expect(report).toContain('excluded from the count');
  });

  it('says plainly that the total is a lower bound', async () => {
    const report = renderAgility(await scan({ root: AGILITY }));
    expect(report).toContain('This is a lower bound');
    expect(report).toContain('another module, which this scan did not follow');
  });

  it('leaves already-safe decisions out of the blast radius', async () => {
    // Found by running against a real project: four decisions, two of them
    // HS256 and already safe, reported as "blast radius: 4". Somebody sizing
    // that migration would have believed it was twice the work it is.
    const jwt = fileURLToPath(new URL('./fixtures/ast-jsonwebtoken', import.meta.url));
    const result = await scan({ root: jwt });
    const report = renderAgility(result);

    const all = result.findings.filter((f) => f.source === 'ast' && f.agility);
    const safe = all.filter((f) => f.severity === 'safe');
    expect(safe.length).toBeGreaterThan(0);

    const verb = safe.length === 1 ? 'is' : 'are';
    expect(report).toContain(`${safe.length} of which ${verb} already on a safe algorithm`);
    expect(report).toContain('counting only the');
    // Every safe site is still listed — the agility picture is complete even
    // though the headline is scoped to work.
    for (const site of safe) {
      expect(report).toContain(`:${site.location.line}`);
    }
  });

  it('keeps the table’s edit-point column agreeing with the headline', async () => {
    const jwt = fileURLToPath(new URL('./fixtures/ast-jsonwebtoken', import.meta.url));
    const report = renderAgility(await scan({ root: jwt }));

    const headline = /Blast radius: (\d+) edit point/.exec(report);
    expect(headline).not.toBeNull();

    // Sum the last-but-one column of every table row.
    const rows = report
      .split('\n')
      .filter((l) => l.startsWith('| ') && !l.startsWith('| ---') && !l.includes('Sites |'));
    const total = rows.reduce((sum, row) => {
      const cells = row.split('|').map((c) => c.trim());
      const points = Number(cells[cells.length - 3]);
      return sum + (Number.isFinite(points) ? points : 0);
    }, 0);
    expect(total).toBe(Number(headline![1]));
  });

  it('agrees with itself: table sites equal the decisions counted', async () => {
    const result = await scan({ root: AGILITY });
    const report = renderAgility(result);
    const decisions = result.findings.filter((f) => f.source === 'ast' && f.agility).length;
    expect(report).toContain(`${decisions} algorithm decisions`);
  });
});

describe('agility is not a severity', () => {
  it('leaves severities untouched', async () => {
    // The fixture files are all equally quantum-vulnerable; only the cost of
    // changing them differs. Severity must not drift with agility.
    const { findings } = await scan({ root: AGILITY });
    const inline = findings.find((f) => f.location.file.endsWith('inline.mjs'));
    const shared = findings.find((f) => f.location.file.endsWith('module.mjs'));
    expect(inline?.severity).toBe('high');
    expect(shared?.severity).toBe('high');
  });

  it('is absent where no algorithm was chosen in code', async () => {
    for (const root of [DEPS_BASIC, ARTIFACTS]) {
      const { findings } = await scan({ root });
      expect(findings.length).toBeGreaterThan(0);
      for (const finding of findings) {
        expect(finding.source === 'ast' ? finding.agility : undefined).toBeUndefined();
      }
    }
  });

  it('reports nothing to measure rather than a zero, on a project with no code decisions', async () => {
    const report = renderAgility(await scan({ root: CLEAN }));
    expect(report).toContain('nothing to measure');
    expect(report).not.toContain('Blast radius');
  });
});

describe('an unresolved algorithm now says why', () => {
  it('treats configuration as the agile arrangement it is, not a failure', async () => {
    const { findings } = await scan({ root: AGILITY });
    const configured = findings.find(
      (f) => f.location.file.endsWith('config.mjs') && f.location.line === 4,
    );
    expect(configured?.severity).toBe('review'); // still review: the algorithm is genuinely unknown
    expect(configured?.why).toContain('good for crypto agility');
    expect(configured?.migration).toContain('config change, not a code change');
  });

  it('still admits when a value is simply computed', async () => {
    const { findings } = await scan({ root: AGILITY });
    const computed = findings.find((f) => f.location.file.endsWith('dynamic.mjs'));
    expect(computed?.why).not.toContain('good for crypto agility');
  });
});

describe('the migration plan carries the cost', () => {
  it('shows edit points beside site counts where they differ', async () => {
    const result = await scan({ root: AGILITY });
    const plan = renderPlan(result);
    // Four signing sites, but two of them share one definition → three edits.
    expect(plan).toMatch(/### Step 3 · Switch signing · \d+ sites · \d+ edit points/);
  });

  it('does not repeat the count when every site is its own edit', async () => {
    const result = await scan({ root: fileURLToPath(new URL('./fixtures/ast-jsonwebtoken', import.meta.url)) });
    const plan = renderPlan(result);
    const step = plan.split('\n').find((l) => l.startsWith('### Step 3'));
    expect(step).toBeDefined();
    expect(step).not.toContain('edit points'); // 5 inline sites = 5 edits; saying both is noise
  });
});
