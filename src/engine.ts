import { resolve } from 'node:path';
import type { Finding, Scanner, ScanResult, Severity, SeverityCounts, SkippedFile } from './types.ts';
import { SEVERITIES, SEVERITY_RANK } from './types.ts';
import type { ProgressListener } from './progress.ts';
import { depsScanner } from './scanners/deps.ts';
import { astScanner } from './scanners/ast.ts';
import { artifactsScanner } from './scanners/artifacts.ts';
import { walkFiles, fileExtension } from './walk.ts';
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
function planFiles(root: string, scanners: readonly Scanner[]): string[][] {
  const union = new Set<string>();
  for (const scanner of scanners) {
    for (const ext of scanner.extensions ?? []) union.add(ext.toLowerCase());
  }
  const walked = union.size > 0 ? walkFiles(root, { extensions: [...union] }) : [];

  return scanners.map((scanner) => {
    const wanted = new Set((scanner.extensions ?? []).map((e) => e.toLowerCase()));
    if (wanted.size === 0) return [];
    return walked.filter((file) => wanted.has(fileExtension(file)));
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

  const plan = planFiles(root, scanners);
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

  findings.sort(compareFindings);
  skipped.sort((a, b) => a.file.localeCompare(b.file));

  const counts = emptyCounts();
  for (const finding of findings) counts[finding.severity]++;

  emit?.({ kind: 'scan-end', files: totalFiles, durationMs: Date.now() - startedAt });

  return {
    tool: 'shorproof',
    version: VERSION,
    root,
    findings,
    counts,
    scanners: scanners.map((s) => s.name),
    skipped,
  };
}
