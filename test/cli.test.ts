import { spawnSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { beforeAll, describe, it, expect } from 'vitest';

/**
 * End-to-end exit-code contract. The CLI's public promise is its exit codes, so
 * we drive the real compiled binary as a subprocess:
 *   0 — clean, or findings without --strict
 *   1 — --strict with a critical/high finding
 *   2 — usage/IO error (bad directory, unknown --format)
 *
 * We run dist/cli.js (not src/cli.ts) so this passes on every Node in the CI
 * matrix — Node 20 cannot type-strip .ts natively. `beforeAll` builds dist so
 * the test reflects current source and works locally without a prior build.
 */

const REPO_ROOT = fileURLToPath(new URL('../', import.meta.url));
const CLI = fileURLToPath(new URL('../dist/cli.js', import.meta.url));
const TSC = fileURLToPath(new URL('../node_modules/typescript/lib/tsc.js', import.meta.url));
const DEPS_BASIC = fileURLToPath(new URL('./fixtures/deps-basic', import.meta.url));
const DEPS_CLEAN = fileURLToPath(new URL('./fixtures/deps-clean', import.meta.url));
const ARTIFACTS_X509 = fileURLToPath(new URL('./fixtures/artifacts-x509', import.meta.url));
const DUP_DECL = fileURLToPath(new URL('./fixtures/ast-dup-declaration', import.meta.url));
const PROGRESS_MODULE = fileURLToPath(new URL('../dist/terminal/progress.js', import.meta.url));

interface CliRun {
  status: number;
  stdout: string;
  stderr: string;
}

function runCli(args: string[], env: Record<string, string> = {}): CliRun {
  const res = spawnSync(process.execPath, [CLI, ...args], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    env: { ...process.env, ...env },
  });
  return { status: res.status ?? -1, stdout: res.stdout, stderr: res.stderr };
}

beforeAll(() => {
  const build = spawnSync(process.execPath, [TSC], { cwd: REPO_ROOT, encoding: 'utf8' });
  if (build.status !== 0) {
    throw new Error(`tsc build failed before CLI e2e tests:\n${build.stdout}\n${build.stderr}`);
  }
}, 60_000);

describe('CLI exit codes', () => {
  it('exits 0 on a clean project', () => {
    expect(runCli([DEPS_CLEAN]).status).toBe(0);
  });

  it('exits 0 when findings exist but --strict is not set', () => {
    expect(runCli([DEPS_BASIC]).status).toBe(0);
  });

  it('exits 1 with --strict when a high finding exists', () => {
    expect(runCli([DEPS_BASIC, '--strict']).status).toBe(1);
  });

  it('exits 0 with --strict when nothing critical/high is found', () => {
    expect(runCli([DEPS_CLEAN, '--strict']).status).toBe(0);
  });

  it('exits 0 with --fail-on critical when only high findings exist', () => {
    // deps-basic tops out at high — the critical threshold must not trip.
    expect(runCli([DEPS_BASIC, '--fail-on', 'critical']).status).toBe(0);
  });

  it('exits 1 with --fail-on medium when a high finding exists', () => {
    expect(runCli([DEPS_BASIC, '--fail-on', 'medium']).status).toBe(1);
  });

  it('exits 1 with --fail-on critical when a critical artifact finding exists', () => {
    // The RSA cert valid past 2030 is critical — end-to-end through the artifacts scanner.
    expect(runCli([ARTIFACTS_X509, '--fail-on', 'critical']).status).toBe(1);
  });

  it('exits 2 on an unknown --fail-on value', () => {
    const run = runCli([DEPS_BASIC, '--fail-on', 'bogus']);
    expect(run.status).toBe(2);
    expect(run.stderr).toContain('unknown --fail-on');
  });

  it('survives an un-analyzable file: exits 0, still reports neighbours, notes the skip', () => {
    // dup.js makes Babel's scope builder throw; vuln.js has a real RS256 usage.
    const run = runCli([DUP_DECL, '--no-color']);
    expect(run.status).toBe(0); // not 2 — one bad file must not abort the scan
    expect(run.stdout).toContain('RS256'); // the neighbour's finding survives
    expect(run.stdout).toContain('could not be analyzed'); // the skip is surfaced, not swallowed
    expect(run.stdout).toContain('dup.js');
  });

  it('exits 2 on a non-existent directory', () => {
    const run = runCli(['./definitely-not-a-real-dir-xyz']);
    expect(run.status).toBe(2);
    expect(run.stderr).toContain('shorproof:');
  });

  it('exits 2 on an unknown --format', () => {
    const run = runCli([DEPS_BASIC, '--format', 'bogus']);
    expect(run.status).toBe(2);
    expect(run.stderr).toContain('unknown --format');
  });

  it('exits 0 and prints help for --help', () => {
    const run = runCli(['--help']);
    expect(run.status).toBe(0);
    expect(run.stdout).toContain('Usage:');
  });

  it('emits valid JSON with --json and exits 0', () => {
    const run = runCli([DEPS_BASIC, '--json']);
    expect(run.status).toBe(0);
    const doc = JSON.parse(run.stdout) as { tool: string; version: string };
    expect(doc.tool).toBe('shorproof');
    expect(doc.version).toBe('0.1.0');
  });
});

/**
 * The progress display's blast radius, checked against the real binary.
 *
 * stdout is a documented public API — JSON, SARIF and CBOM are parsed by other
 * programs — so the animation must be provably incapable of reaching it. The
 * subprocess has no TTY, so `SHORPROOF_PROGRESS=1` is used to force the display
 * on; that is the same switch a user in a mis-detected terminal would reach for.
 */
describe('CLI scan progress', () => {
  const ANSI = /\x1b\[[0-9;?]*[a-zA-Z]/g;

  it('leaves stdout byte-for-byte identical whether or not it animates', () => {
    const off = runCli([REPO_ROOT, '--json'], { SHORPROOF_PROGRESS: '0' });
    const on = runCli([REPO_ROOT, '--json'], { SHORPROOF_PROGRESS: '1' });

    expect(on.status).toBe(off.status);
    expect(on.stdout).toBe(off.stdout);
    expect(on.stdout).not.toMatch(ANSI);
    // And it really did animate — otherwise the comparison above proves nothing.
    expect(on.stderr).toMatch(ANSI);
    expect(off.stderr).toBe('');
  });

  it('animates for the human-facing text format too, without touching the report', () => {
    const on = runCli([REPO_ROOT, '--no-color'], { SHORPROOF_PROGRESS: '1' });
    const off = runCli([REPO_ROOT, '--no-color'], { SHORPROOF_PROGRESS: '0' });
    expect(on.stdout).toBe(off.stdout);
    expect(on.stderr).toMatch(ANSI);
  });

  it('is silenced by --no-progress even when the environment forces it on', () => {
    const run = runCli([REPO_ROOT, '--json', '--no-progress'], { SHORPROOF_PROGRESS: '1' });
    expect(run.status).toBe(0);
    expect(run.stderr).toBe('');
    JSON.parse(run.stdout); // still a clean report
  });

  it('gives the cursor back when it is done', () => {
    const run = runCli([REPO_ROOT, '--json'], { SHORPROOF_PROGRESS: '1' });
    expect(run.stderr).toContain('\x1b[?25l'); // hidden while drawing
    expect(run.stderr.endsWith('\x1b[?25h')).toBe(true); // and restored last
  });

  it('gives the cursor back on Ctrl-C', () => {
    // Ctrl-C would otherwise kill the process with the cursor still hidden,
    // leaving the user's terminal broken until they reset it.
    //
    // This drives the SIGINT *handler*, not the OS's signal delivery: on
    // Windows a programmatic `kill('SIGINT')` is a hard TerminateProcess that
    // no handler can intercept, while a real Ctrl-C in a console does raise
    // the event this test raises. The half we own is the half under test.
    const script = `
      import { startProgressDisplay } from ${JSON.stringify(pathToFileURL(PROGRESS_MODULE).href)};
      const display = startProgressDisplay({ stream: process.stderr, color: false, unicode: true });
      display.update({ kind: 'discovered', files: 10 });
      setTimeout(() => process.emit('SIGINT', 'SIGINT'), 250);
    `;
    const res = spawnSync(process.execPath, ['--input-type=module', '-e', script], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
    });

    expect(res.stderr).toContain('\x1b[?25l'); // it had drawn, so the cursor was hidden
    expect(res.stderr.endsWith('\x1b[?25h')).toBe(true); // and Ctrl-C gave it back
    expect(res.status).toBe(130); // 128 + SIGINT, the exit the process would have had
  });

  it('needs at least one issuer URL for the oidc subcommand', () => {
    const run = runCli(['oidc']);
    expect(run.status).toBe(2);
    expect(run.stderr).toContain('at least one issuer URL');
  });

  it('makes no request for an issuer it refuses on scheme, and still reports', () => {
    // Plain http to a remote host is refused before anything leaves the
    // machine, so this exercises the subcommand end to end without a network.
    const run = runCli(['oidc', 'http://not-https.example', '--no-color']);
    expect(run.status).toBe(0); // a refusal is a reported skip, not a crash
    expect(run.stdout).toContain('could not be analyzed');
    expect(run.stdout).toContain('use https');
  });

  it('never touches the network for a plain directory scan', () => {
    // The guarantee behind the oidc subcommand: the default path must not even
    // load the module that can make a request.
    const run = runCli([DEPS_BASIC, '--json']);
    expect(run.status).toBe(0);
    expect(run.stderr).toBe('');
  });

  it('renders a crypto-agility report with --format agility', () => {
    const run = runCli([REPO_ROOT, '--format', 'agility']);
    expect(run.status).toBe(0);
    expect(run.stdout).toContain('# Crypto-agility report');
    expect(run.stdout).toContain('Blast radius:');
  });

  it('keeps agility out of the failure threshold', () => {
    // Agility says how hard something is to change, never how dangerous it is.
    // A project of purely inline algorithm choices must not fail a run for it.
    const inlineOnly = fileURLToPath(new URL('./fixtures/ast-agility', import.meta.url));
    expect(runCli([inlineOnly, '--fail-on', 'critical']).status).toBe(0);
  });

  it('renders a migration plan with --format plan', () => {
    const run = runCli([DEPS_BASIC, '--format', 'plan']);
    expect(run.status).toBe(0);
    expect(run.stdout).toContain('# Post-quantum migration plan');
    expect(run.stdout).toContain('## Dependencies');
  });

  it('does not treat --no-progress as a scan directory', () => {
    // The flag is stripped manually (parseArgs has no boolean negation), so it
    // must not survive into the positionals and be resolved as a path.
    const run = runCli(['--no-progress', DEPS_CLEAN]);
    expect(run.status).toBe(0);
  });
});
