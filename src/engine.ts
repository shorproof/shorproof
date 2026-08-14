import { dirname, resolve, sep } from 'node:path';
import type { Finding, Scanner, ScanResult, Severity, SeverityCounts, SkippedFile } from './types.ts';
import { SEVERITIES, SEVERITY_RANK } from './types.ts';
import type { ProgressListener } from './progress.ts';
import { depsScanner } from './scanners/deps.ts';
import { astScanner } from './scanners/ast.ts';
import { artifactsScanner } from './scanners/artifacts.ts';
import { walkFiles, fileExtension, isTestPath } from './walk.ts';
import { PACKAGES_BY_RULE_PREFIX } from './rules/index.ts';
import { VERSION } from './version.ts';

/** The scanners that run by default. */
export const DEFAULT_SCANNERS: readonly Scanner[] = [depsScanner, astScanner, artifactsScanner];

/**
 * How long the scan may hold the event loop before yielding it, in
 * milliseconds. Scanning is CPU-bound and synchronous by nature: without a
 * deliberate yield, nothing else in the process runs — no timer fires, no
 * progress repaints, no cancellation is noticed. Yielding per file would pay
 * that cost thousands of times for no benefit, so the tick hook yields on a
 * time budget instead: often enough that a 12fps animation never stalls, rarely
 * enough that the overhead stays in the noise.
 */
const YIELD_INTERVAL_MS = 16;

export interface ScanOptions {
  /** Directory to scan. Resolved against cwd when relative. */
  readonly root: string;
  /** Override the scanner set (e.g. for tests or `--scanner` filtering). */
  readonly scanners?: readonly Scanner[];
  /** Extra directory names to skip, on top of {@link DEFAULT_IGNORE_DIRS}. */
  readonly ignoreDirs?: readonly string[];
  /**
   * Receives progress events while the scan runs. Purely observational — the
   * result is identical whether or not anyone is listening.
   */
  readonly onProgress?: ProgressListener;
  /**
   * Aborts the scan. Checked between files and between scanners, so a cancelled
   * scan stops promptly rather than at the next whole-tree boundary. Rejects
   * with the signal's reason.
   */
  readonly signal?: AbortSignal;
}

function emptyCounts(): SeverityCounts {
  const counts = {} as Record<Severity, number>;
  for (const severity of SEVERITIES) counts[severity] = 0;
  return counts;
}

/**
 * A dependency in a manifest is a claim about what a project *can* do. A
 * confirmed call site is a fact about what it *does*. When both describe the
 * same package, the fact wins: the manifest entry drops to `info` and keeps
 * only its inventory value, while the severity stays with the call sites that
 * earned it.
 *
 * This is the tool's own principle applied one level up. `jose` supports both
 * classical algorithms and ML-DSA, so its manifest entry says "check which
 * `alg` values you actually use" — advice that is exactly right until the
 * scanner has already checked, at which point repeating it tells a fully
 * post-quantum service to go and look at what the very next line of the report
 * has already told it. That is the "import guilt" this project criticises in
 * other scanners, arriving through the manifest instead of the import.
 *
 * Three properties make this safe to do:
 *
 * - It only ever *lowers* severity, so no finding can be invented by it.
 * - It fires only on confirmation, which is the one thing this scanner is
 *   built to be sure about.
 * - It is self-limiting: only packages the AST scanner has rules for can ever
 *   be confirmed, so `node-forge` or `elliptic` — where there is no ground
 *   truth — are left exactly as they were.
 *
 * The entry is downgraded rather than removed. The package is still installed,
 * a file may have failed to parse, and "no vulnerable usage found" is not proof
 * that none exists — so it stays in the inventory, and in the CBOM, at a
 * severity that can never fail a build.
 */
function supersedeConfirmedDependencies(findings: readonly Finding[]): Finding[] {
  // Packages whose usage this scan actually saw, and where it saw it.
  const confirmed = new Map<string, Finding[]>();
  for (const finding of findings) {
    if (finding.source !== 'ast') continue;
    const prefix = finding.ruleId.split('/')[0];
    if (prefix === undefined) continue;
    for (const pkg of PACKAGES_BY_RULE_PREFIX.get(prefix) ?? []) {
      confirmed.set(pkg, [...(confirmed.get(pkg) ?? []), finding]);
    }
  }
  if (confirmed.size === 0) return [...findings];

  return findings.map((finding) => {
    if (finding.source !== 'deps') return finding;
    if (finding.severity === 'info') return finding;

    // Only usage *under this manifest's own directory* counts. A monorepo has
    // one manifest per package, and evidence from one package must never vouch
    // for another: a service whose `jsonwebtoken` usage was never confirmed
    // would otherwise be quietly downgraded because a sibling service uses the
    // same library safely. A root manifest still absorbs everything beneath it,
    // which is right — root dependencies are shared.
    const scope = dirname(finding.location.file) + sep;
    const usages = (confirmed.get(finding.package) ?? []).filter((usage) =>
      usage.location.file.startsWith(scope),
    );
    if (usages.length === 0) return finding;

    const n = usages.length;
    const one = n === 1;
    const subject = one ? 'its one confirmed call site is' : `all ${n} confirmed call sites are`;
    const pointer = one
      ? 'the call site reported in source carries'
      : `the ${n} call sites reported in source carry`;
    const allSafe = usages.every((u) => u.severity === 'safe');
    const why = allSafe
      ? `\`${finding.package}\` is used here, and ${subject} post-quantum or otherwise unaffected by Shor’s algorithm. Listed for inventory only.`
      : `\`${finding.package}\` is used here — ${pointer} the actual verdict. This manifest entry is listed for inventory only.`;

    return {
      ...finding,
      severity: 'info',
      // We now know the package is used, rather than suspecting it might be.
      confidence: 'high',
      why,
      // The call sites carry the migration advice; repeating a generic version
      // of it here would be guessing at what the specific findings already say.
      migration: '',
    };
  });
}

/**
 * Deterministic finding order: most severe first, then by file, line, column,
 * and finally rule id so output is stable across runs and platforms.
 */
function compareFindings(a: Finding, b: Finding): number {
  return (
    SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] ||
    a.location.file.localeCompare(b.location.file) ||
    (a.location.line ?? 0) - (b.location.line ?? 0) ||
    (a.location.column ?? 0) - (b.location.column ?? 0) ||
    a.ruleId.localeCompare(b.ruleId)
  );
}

/**
 * Walk the tree once for the union of every scanner's extensions, then hand
 * each scanner its own slice. Two things fall out of doing this here rather
 * than inside each scanner: the tree is read once instead of once per scanner,
 * and the per-scanner file counts are known *before* any scanning begins —
 * which is what lets progress quote a real denominator instead of inventing one.
 */
function planFiles(
  root: string,
  scanners: readonly Scanner[],
  ignoreDirs: readonly string[] | undefined,
): string[][] {
  const union = new Set<string>();
  for (const scanner of scanners) {
    for (const ext of scanner.extensions ?? []) union.add(ext.toLowerCase());
  }
  const walked = union.size > 0 ? walkFiles(root, { extensions: [...union], ignoreDirs }) : [];

  return scanners.map((scanner) => {
    const wanted = new Set((scanner.extensions ?? []).map((e) => e.toLowerCase()));
    if (wanted.size === 0) return [];
    const slice = walked.filter((file) => wanted.has(fileExtension(file)));
    return scanner.matches ? slice.filter(scanner.matches) : slice;
  });
}

/**
 * Run every scanner against the root and merge their findings into one sorted,
 * counted result set. Scanner errors (e.g. a malformed manifest) propagate so
 * the caller can map them to exit code 2.
 */
export async function scan(options: ScanOptions): Promise<ScanResult> {
  const root = resolve(options.root);
  const scanners = options.scanners ?? DEFAULT_SCANNERS;
  const emit = options.onProgress;
  const signal = options.signal;
  const startedAt = Date.now();

  signal?.throwIfAborted();
  emit?.({ kind: 'scan-start', scanners: scanners.map((s) => s.name) });

  const plan = planFiles(root, scanners, options.ignoreDirs);
  const totalFiles = plan.reduce((sum, files) => sum + files.length, 0);
  emit?.({ kind: 'discovered', files: totalFiles });

  const findings: Finding[] = [];
  const skipped: SkippedFile[] = [];
  let done = 0;
  let lastYield = Date.now();

  // Yielding only pays for itself when somebody can act on it. With no listener
  // and no signal — a piped run, a CI run, a library call — there is nothing to
  // repaint and nothing to cancel, so the scan keeps the event loop and finishes
  // as fast as it possibly can.
  const observed = emit !== undefined || signal !== undefined;

  for (let i = 0; i < scanners.length; i++) {
    const scanner = scanners[i]!;
    const files = plan[i]!;
    signal?.throwIfAborted();
    emit?.({ kind: 'phase-start', scanner: scanner.name, files: files.length });

    const before = findings.length;
    const report = await scanner.scan({
      root,
      files,
      signal,
      tick(file: string): void | Promise<void> {
        done++;
        if (!observed) return;
        emit?.({ kind: 'file', scanner: scanner.name, file, done, total: totalFiles });
        signal?.throwIfAborted();
        const now = Date.now();
        if (now - lastYield < YIELD_INTERVAL_MS) return; // common path: no promise, no cost
        lastYield = now;
        return new Promise<void>((r) => setImmediate(r));
      },
    });

    findings.push(...report.findings);
    if (report.skipped) skipped.push(...report.skipped);
    emit?.({ kind: 'phase-end', scanner: scanner.name, findings: findings.length - before });
  }

  // Reconcile across scanners before anything is counted or sorted: a manifest
  // claim yields to a confirmed call site, so the counts and the exit code
  // reflect what the code does rather than what it could do. Test code is
  // marked in the same pass — one place that classifies a path, rather than
  // every scanner remembering to.
  const reconciled = supersedeConfirmedDependencies(findings).map((finding) =>
    isTestPath(finding.location.file, root) ? { ...finding, context: 'test' as const } : finding,
  );
  reconciled.sort(compareFindings);
  skipped.sort((a, b) => a.file.localeCompare(b.file));

  const counts = emptyCounts();
  for (const finding of reconciled) counts[finding.severity]++;

  emit?.({ kind: 'scan-end', files: totalFiles, durationMs: Date.now() - startedAt });

  return {
    tool: 'shorproof',
    version: VERSION,
    root,
    findings: reconciled,
    counts,
    scanners: scanners.map((s) => s.name),
    skipped,
  };
}
