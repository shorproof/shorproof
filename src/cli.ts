#!/usr/bin/env node
import { parseArgs } from 'node:util';
import { statSync } from 'node:fs';
import { resolve } from 'node:path';
import type { ScanResult, Severity } from './types.ts';
import { SEVERITY_RANK } from './types.ts';
import { renderText, renderJson, renderSarif, renderCbom, renderPlan } from './reporters/index.ts';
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

Options:
  --format <fmt>                   output format (default: text)
                                   text | json | sarif | cbom | plan
  --json                           shorthand for --format json
  --fail-on <severity>             exit 1 if any finding is at or above
                                   <critical|high|medium|review>
  --strict                         shorthand for --fail-on high
  --no-color                       disable colored output
  --no-progress                    disable the scan progress display
  --version, -v                    print version
  --help, -h                       show this help

Scans dependency manifests, JS/TS source (AST), and key/cert artifacts
(JWKS/PEM/X.509). SARIF 2.1.0 output feeds GitHub code scanning; CBOM is
CycloneDX 1.6. Exit codes: 0 clean/reported, 1 threshold met, 2 usage/IO error.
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

const dir = positionals[0] ?? '.';
const root = resolve(process.cwd(), dir);

try {
  const stat = statSync(root);
  if (!stat.isDirectory()) fail(`shorproof: not a directory: ${root}`);
} catch {
  fail(`shorproof: no such directory: ${root}`);
}

const colorAllowed = !('NO_COLOR' in process.env) && !noColorFlag;
const useColor = format === 'text' && process.stdout.isTTY === true && colorAllowed;

// The progress display lives on stderr, so it runs for every format — a
// four-second wait is no more pleasant because the result happens to be JSON —
// and it can never contaminate stdout, which is a documented public API.
const progress = progressEnabled({
  isTTY: process.stderr.isTTY === true,
  disabledByFlag: noProgressFlag,
  env: process.env,
})
  ? startProgressDisplay({
      stream: process.stderr,
      color: colorAllowed && process.stderr.isTTY === true,
      unicode: unicodeSupported(process.platform, process.env),
    })
  : null;

try {
  // The engine is imported here, not at the top of the file, for two reasons.
  // It pulls in Babel, which is ~400ms of module loading — the very stretch of
  // silence this display exists to explain, so the animation has to be running
  // before it starts. And `--help`/`--version` return long before this line,
  // which is why they are now instant instead of paying for a parser they never
  // use.
  const { scan } = await import('./engine.ts');
  const result = await scan({
    root,
    onProgress: progress ? (event) => progress.update(event) : undefined,
  });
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
