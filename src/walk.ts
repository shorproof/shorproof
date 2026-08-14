import { readdirSync } from 'node:fs';
import { join } from 'node:path';

/**
 * Directory names never worth descending into.
 *
 * Beyond `node_modules`, `.git` and `dist`, this covers the build and cache
 * directories of the common JavaScript frameworks. They are not source: a
 * finding inside one is either a duplicate of the source finding that produced
 * it or comes from a bundled third-party dependency, and in neither case can it
 * be fixed at that location.
 *
 * The cost of getting this wrong is not theoretical. On a real monorepo,
 * `.next/` alone accounted for 110 MB across 214 files — 82% of everything
 * parsed, taking 45 seconds — and produced not one finding.
 *
 * Only unambiguously-generated names are listed. `build/` and `out/` are
 * conventional build outputs but are also, in some projects, ordinary source
 * directories; skipping those by default would risk a silent miss, which is a
 * worse failure than a slow scan. Use `--ignore` for them.
 */
export const DEFAULT_IGNORE_DIRS = [
  'node_modules',
  '.git',
  'dist',
  '.next', // Next.js
  '.nuxt', // Nuxt 2
  '.output', // Nuxt 3 / Nitro
  '.svelte-kit', // SvelteKit
  '.angular', // Angular CLI cache
  '.astro', // Astro
  '.vercel',
  '.netlify',
  '.turbo',
  '.parcel-cache',
  '.cache',
  'coverage', // instrumented copies of the source, not the source
] as const;

export interface WalkOptions {
  /** File extensions to return, dot-prefixed and lowercase, e.g. ['.js', '.ts']. */
  readonly extensions: readonly string[];
  /** Extra directory names to skip, on top of DEFAULT_IGNORE_DIRS. */
  readonly ignoreDirs?: readonly string[];
}

/**
 * Recursively collect files under `root` whose extension is in `extensions`.
 * Synchronous and dependency-free (just node:fs) — the two-dependency cap means
 * no glob library. Symlinked directories are not followed, so the walk can't
 * cycle. Unreadable directories are skipped rather than throwing: a scan should
 * degrade, not abort, on one bad permission.
 */
export function walkFiles(root: string, options: WalkOptions): string[] {
  const ignore = new Set<string>([...DEFAULT_IGNORE_DIRS, ...(options.ignoreDirs ?? [])]);
  const extensions = new Set(options.extensions.map((e) => e.toLowerCase()));
  const files: string[] = [];
  const stack: string[] = [root];

  while (stack.length > 0) {
    const dir = stack.pop();
    if (dir === undefined) break;

    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      continue; // unreadable directory — skip, don't abort the scan
    }

    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (!ignore.has(entry.name)) stack.push(join(dir, entry.name));
      } else if (entry.isFile() && extensions.has(fileExtension(entry.name))) {
        files.push(join(dir, entry.name));
      }
    }
  }

  return files;
}

/** Lowercased extension including the dot, or '' if none. Avoids node:path just for this. */
export function fileExtension(name: string): string {
  const dot = name.lastIndexOf('.');
  return dot > 0 ? name.slice(dot).toLowerCase() : '';
}

/** Directory names that conventionally hold test code rather than shipped code. */
const TEST_DIRS = new Set([
  '__tests__',
  '__mocks__',
  '__fixtures__',
  'test',
  'tests',
  'spec',
  'specs',
  'e2e',
  'fixtures',
]);

/** `foo.test.ts`, `foo.spec.js`, and their .mjs/.cjs/.tsx variants. */
const TEST_FILENAME = /\.(test|spec)\.[cm]?[jt]sx?$/i;

/**
 * Whether a file is test code, by the conventions every JavaScript project
 * already follows.
 *
 * This never changes a severity — an RSA key generated in a test is still RSA,
 * and the detection is just as true there. What it changes is the *claim
 * around* it: telling somebody that a throwaway key in a unit test is
 * "exposed to harvest-now-decrypt-later" is a sentence that isn't true, and a
 * security engineer who reads one stops trusting the rest. Marking the finding
 * lets a reader weigh it without the tool having to pretend it knows more, or
 * less, than it does.
 *
 * Segments are measured below the scan root, so pointing shorproof directly at
 * a `test/` directory doesn't mark every finding in it.
 */
export function isTestPath(file: string, root: string): boolean {
  const relative = file.startsWith(root) ? file.slice(root.length) : file;
  const segments = relative.split(/[\\/]/).filter(Boolean);
  const name = segments.pop();
  if (name !== undefined && TEST_FILENAME.test(name)) return true;
  return segments.some((segment) => TEST_DIRS.has(segment.toLowerCase()));
}
