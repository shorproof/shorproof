import { existsSync, readFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import type {
  DepFinding,
  DepRule,
  Scanner,
  ScanContext,
  ScanReport,
  SkippedFile,
} from '../types.ts';
import { DEP_RULES } from '../rules/index.ts';

/** Package name -> rule, built once. */
const RULE_BY_PACKAGE: ReadonlyMap<string, DepRule> = new Map(
  DEP_RULES.map((rule) => [rule.package, rule]),
);

/** The manifest dependency sections we merge, mirroring v0.0.1. */
const DEP_SECTIONS = ['dependencies', 'devDependencies', 'optionalDependencies'] as const;

interface Manifest {
  readonly dependencies?: Record<string, string>;
  readonly devDependencies?: Record<string, string>;
  readonly optionalDependencies?: Record<string, string>;
}

/** Merge the dependency sections into one name->range map (later sections win, matching v0.0.1's Object.assign order). */
function collectDependencies(pkg: Manifest): Map<string, string> {
  const deps = new Map<string, string>();
  for (const section of DEP_SECTIONS) {
    const entries = pkg[section];
    if (!entries) continue;
    for (const [name, range] of Object.entries(entries)) {
      deps.set(name, range);
    }
  }
  return deps;
}

/**
 * The dependency-manifest scanner — the v0.0.1 behaviour, now a pluggable
 * scanner over rule data. Reads `package.json` at the scan root and reports any
 * dependency that matches a known crypto-relevant package.
 *
 * A missing `package.json` is not an error here (in v0.1 a project may be
 * scanned for source usage alone); a *malformed* one is, and is thrown so the
 * CLI can exit 2.
 */
/** Read one manifest into findings. A malformed manifest is reported, never guessed at. */
function scanManifest(pkgPath: string, findings: DepFinding[], skipped: SkippedFile[]): void {
  let raw: string;
  try {
    raw = readFileSync(pkgPath, 'utf8');
  } catch (err) {
    skipped.push({ file: pkgPath, reason: `could not read: ${(err as Error).message}` });
    return;
  }

  let pkg: Manifest;
  try {
    pkg = JSON.parse(raw) as Manifest;
  } catch {
    skipped.push({ file: pkgPath, reason: 'not valid JSON' });
    return;
  }

  for (const [name, range] of collectDependencies(pkg)) {
    const rule = RULE_BY_PACKAGE.get(name);
    if (!rule) continue;
    findings.push({
      source: 'deps',
      ruleId: rule.id,
      severity: rule.severity,
      category: rule.category,
      // A manifest entry is a capability, not a call site: it says the project
      // *can* do this crypto, never that it does. It belongs in the inventory
      // of a migration, not in any of its ordered steps.
      role: 'inventory',
      algorithm: rule.algorithm,
      title: rule.title,
      why: rule.why,
      migration: rule.migration,
      confidence: rule.confidence,
      lifetimeSensitive: rule.lifetimeSensitive,
      location: { file: pkgPath },
      package: name,
      range,
    });
  }
}

export const depsScanner: Scanner = {
  name: 'deps',
  // Every manifest in the tree, not only the root's own. A monorepo usually has
  // no manifest at its top level at all — pointing shorproof at one used to
  // report zero dependencies while saying nothing about the nine manifests it
  // never opened, which is exactly the silent blind spot this tool refuses to
  // have anywhere else.
  extensions: ['.json'],
  matches: (file) => basename(file) === 'package.json',
  async scan({ root, files, tick }: ScanContext): Promise<ScanReport> {
    const findings: DepFinding[] = [];
    const skipped: SkippedFile[] = [];

    for (const manifest of files) {
      scanManifest(manifest, findings, skipped);
      const pending = tick?.(manifest);
      if (pending) await pending;
    }

    // A root manifest the walk could not reach — an unreadable directory, or a
    // caller that supplied its own file list — is still read directly, so root
    // behaviour can never regress behind the walk.
    const rootManifest = join(root, 'package.json');
    if (!files.includes(rootManifest) && existsSync(rootManifest)) {
      scanManifest(rootManifest, findings, skipped);
    }

    return { findings, skipped };
  },
};
