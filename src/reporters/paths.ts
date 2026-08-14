import { relative, sep } from 'node:path';

/**
 * Turning a finding's location into something readable.
 *
 * Every location used to be a path on disk, so every reporter simply made it
 * relative to the scan root. Findings can now come from a remote issuer, where
 * the location is a URL — and `relative()` treats a URL as a path, resolves it
 * against the working directory, and produces confident nonsense
 * (`https://acme.com/jwks.json` renders as `jwks.json`, or worse). These
 * helpers are the one place that distinction is made, so no reporter has to
 * remember it.
 */

/** True when a location is a remote URL rather than a path on disk. */
export function isRemoteLocation(file: string): boolean {
  return /^https?:\/\//i.test(file);
}

/**
 * Display form for human-facing output: relative to the scan root, in the
 * platform's own separators. URLs are returned untouched.
 */
export function locationLabel(file: string, root: string): string {
  if (isRemoteLocation(file)) return file;
  return relative(root, file) || file;
}

/**
 * Display form for machine-facing output (SARIF, CBOM, Markdown): relative and
 * always forward-slashed, so a document reads and diffs the same on every
 * platform. URLs are returned untouched.
 */
export function locationUri(file: string, root: string): string {
  if (isRemoteLocation(file)) return file;
  return (relative(root, file) || file).split(sep).join('/');
}
