#!/usr/bin/env node
import { parseArgs } from 'node:util';
import { statSync } from 'node:fs';
import { resolve } from 'node:path';
import type { ScanResult, Severity } from './types.ts';
import { SEVERITY_RANK } from './types.ts';
import {
  renderText,
  renderJson,
  renderSarif,
  renderCbom,
  renderPlan,
  renderAgility,
} from './reporters/index.ts';
import { REPORT_FORMATS, isReportFormat, type ReportFormat } from './reporters/index.ts';
import {
  progressEnabled,
  startProgressDisplay,
  unicodeSupported,
} from './terminal/progress.ts';
import { VERSION } from './version.ts';

const HELP = `
shorproof v${VERSION} — post-quantum readiness scanner

Usage:
  npx shorproof [dir] [options]
  npx shorproof oidc <issuer-url>... [options]

Options:
  --format <fmt>                   output format (default: text)
                                   text | json | sarif | cbom | plan | agility
  --json                           shorthand for --format json
  --fail-on <severity>             exit 1 if any finding is at or above
                                   <critical|high|medium|review>
  --strict                         shorthand for --fail-on high
  --ignore <dir>                   skip a directory name anywhere in the tree
                                   (repeatable; adds to the defaults below)
  --no-color                       disable colored output
  --no-progress                    disable the scan progress display
  --version, -v                    print version
  --help, -h                       show this help

Scans dependency manifests, JS/TS source (AST), and key/cert artifacts
(JWKS/PEM/X.509). SARIF 2.1.0 output feeds GitHub code scanning; CBOM is
CycloneDX 1.6. Exit codes: 0 clean/reported, 1 threshold met, 2 usage/IO error.

Always skipped: node_modules, .git, dist, and the framework build/cache
directories (.next, .nuxt, .output, .svelte-kit, .angular, .astro, .vercel,
.netlify, .turbo, .parcel-cache, .cache, coverage). "build" and "out" are NOT
skipped by default — they are real source in some projects — so pass
--ignore build if they are output in yours.

  oidc   Audit live OpenID Connect issuers: reads each issuer's discovery
         document and JWKS, and classifies the published keys and advertised
         signing algorithms. This is the only command that touches the
         network, it only ever fetches URLs you type, and a plain
         \`shorproof\` scan makes no requests at all.

           npx shorproof oidc https://acme.auth0.com https://login.acme.com

         (To scan a directory literally named "oidc", write ./oidc.)
`;

/** Severities a --fail-on threshold may name (safe/info are never failures). */
const FAIL_ON_SEVERITIES = ['critical', 'high', 'medium', 'review'] as const;

function isFailOnSeverity(value: string): value is (typeof FAIL_ON_SEVERITIES)[number] {
  return (FAIL_ON_SEVERITIES as readonly string[]).includes(value);
}

/** Serialize a scan result in the requested format (text is the only colored one). */
function render(result: ScanResult, format: ReportFormat, color: boolean): string {
  switch (format) {
    case 'json':
      return `${renderJson(result)}\n`;
    case 'sarif':
      return `${renderSarif(result)}\n`;
    case 'cbom':
      return `${renderCbom(result)}\n`;
    case 'plan':
      return `${renderPlan(result)}\n`;
    case 'agility':
      return `${renderAgility(result)}\n`;
    case 'text':
      return renderText(result, { color });
  }
}

function fail(message: string): never {
  process.stderr.write(`${message}\n`);
  process.exit(2);
}

// `--no-*` flags are handled manually — node:util parseArgs has no boolean negation.
const rawArgs = process.argv.slice(2);
const noColorFlag = rawArgs.includes('--no-color');
const noProgressFlag = rawArgs.includes('--no-progress');
const args = rawArgs.filter((a) => a !== '--no-color' && a !== '--no-progress');

let parsed;
try {
  parsed = parseArgs({
    args,
    allowPositionals: true,
    options: {
      format: { type: 'string' },
      json: { type: 'boolean', default: false },
      strict: { type: 'boolean', default: false },
      'fail-on': { type: 'string' },
      ignore: { type: 'string', multiple: true },
      version: { type: 'boolean', short: 'v', default: false },
      help: { type: 'boolean', short: 'h', default: false },
    },
  });
} catch (err) {
  fail(`shorproof: ${(err as Error).message}`);
}

const { values, positionals } = parsed;

if (values.help) {
  process.stdout.write(HELP);
  process.exit(0);
}
if (values.version) {
  process.stdout.write(`${VERSION}\n`);
  process.exit(0);
}

const requestedFormat = values.json ? 'json' : (values.format ?? 'text');
if (!isReportFormat(requestedFormat)) {
  fail(`shorproof: unknown --format '${requestedFormat}' (expected: ${REPORT_FORMATS.join(', ')})`);
}
const format: ReportFormat = requestedFormat;

// Failure threshold: --fail-on <severity> wins; --strict is shorthand for high;
// otherwise findings are reported but never fail the run.
let failOn: Severity | null = null;
if (values['fail-on'] !== undefined) {
  if (!isFailOnSeverity(values['fail-on'])) {
    fail(
      `shorproof: unknown --fail-on '${values['fail-on']}' (expected: ${FAIL_ON_SEVERITIES.join(', ')})`,
    );
  }
  failOn = values['fail-on'];
} else if (values.strict) {
  failOn = 'high';
}

// `oidc` is the one subcommand: everything else treats the positional as a
// directory. A directory genuinely named "oidc" is reachable as `./oidc`.
const isOidc = positionals[0] === 'oidc';
const issuers = isOidc ? positionals.slice(1) : [];
if (isOidc && issuers.length === 0) {
  fail('shorproof: oidc needs at least one issuer URL, e.g. shorproof oidc https://acme.auth0.com');
}

const dir = positionals[0] ?? '.';
const root = isOidc ? issuers.join(', ') : resolve(process.cwd(), dir);

if (!isOidc) {
  try {
    const stat = statSync(root);
    if (!stat.isDirectory()) fail(`shorproof: not a directory: ${root}`);
  } catch {
    fail(`shorproof: no such directory: ${root}`);
  }
}

const colorAllowed = !('NO_COLOR' in process.env) && !noColorFlag;
const useColor = format === 'text' && process.stdout.isTTY === true && colorAllowed;

const showProgress = progressEnabled({
  isTTY: process.stderr.isTTY === true,
  disabledByFlag: noProgressFlag,
  env: process.env,
});

// The progress display lives on stderr, so it runs for every format — a
// four-second wait is no more pleasant because the result happens to be JSON —
// and it can never contaminate stdout, which is a documented public API.
const progress =
  showProgress && !isOidc
    ? startProgressDisplay({
        stream: process.stderr,
        color: colorAllowed && process.stderr.isTTY === true,
        unicode: unicodeSupported(process.platform, process.env),
      })
    : null;

/** Scan a directory. The engine (and Babel with it) is loaded only on this path. */
async function runScan(): Promise<ScanResult> {
  // The engine is imported here, not at the top of the file, for two reasons.
  // It pulls in Babel, which is ~400ms of module loading — the very stretch of
  // silence the progress display exists to explain, so the animation has to be
  // running before it starts. And `--help`/`--version` return long before this
  // line, which is why they are now instant instead of paying for a parser they
  // never use.
  const { scan } = await import('./engine.ts');
  return scan({
    root,
    ignoreDirs: values.ignore,
    onProgress: progress ? (event) => progress.update(event) : undefined,
  });
}

/**
 * Audit live issuers. Loaded on demand too — the network module is never even
 * imported unless somebody typed `oidc`. Each issuer is announced as it is
 * fetched rather than animated: there are a handful of requests, and knowing
 * *which* issuer a ten-second timeout is stuck on is the useful thing.
 */
async function runOidc(): Promise<ScanResult> {
  const { auditIssuers } = await import('./oidc/fetch.ts');
  return auditIssuers(issuers, {
    onIssuer: showProgress ? (issuer) => process.stderr.write(`  → ${issuer}\n`) : undefined,
  });
}

try {
  const result = isOidc ? await runOidc() : await runScan();
  // Erase the animation before a single byte of report is written.
  progress?.stop();
  process.stdout.write(render(result, format, useColor));

  // Exit 1 when any finding is at or above the chosen threshold. safe/info rank
  // below every allowed threshold, so they can never fail a run.
  if (failOn !== null) {
    const limit = SEVERITY_RANK[failOn];
    if (result.findings.some((f) => SEVERITY_RANK[f.severity] <= limit)) {
      process.exit(1);
    }
  }
} catch (err) {
  progress?.stop();
  fail(`shorproof: ${(err as Error).message}`);
}
