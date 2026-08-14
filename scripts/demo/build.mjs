// Regenerate the README's demo GIF.
//
//   npm run build && npm run demo
//
// The whole point of this script is that the GIF is not a drawing of the tool —
// every line on screen comes from actually running the built CLI against
// `scripts/demo/project`, and the progress band comes from the tool's own
// `renderFrame`. Only two things are staged: the timing, and two cosmetic path
// substitutions noted below.
//
// Pipeline: run the CLI → lay the output out as terminal frames → rasterise a
// glyph atlas once (PowerShell/System.Drawing, Windows-only) → compose each
// frame from that atlas → write an animated GIF. No new dependency: the GIF
// encoder is `gif.mjs`, ~170 lines, because a project that ships with two
// runtime dependencies should not need a third to make a picture of itself.
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { encodeGif } from './gif.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = join(HERE, '..', '..');
const PROJECT = join(HERE, 'project');
const WORK = join(HERE, '.work');
const CLI = join(REPO, 'dist', 'cli.js');
const OUT = join(REPO, '.github', 'shorproof-demo.gif');

const COLS = 96;
const ROWS = 26;
/** Stands in for the build machine's checkout path, which nobody wants to read. */
const PROJECT_ROOT = '/srv/payments-api';

if (!existsSync(CLI)) {
  console.error('dist/cli.js not found — run `npm run build` first.');
  process.exit(2);
}
mkdirSync(WORK, { recursive: true });

/**
 * Two cosmetic substitutions, and only two: Windows' `\` separators become `/`,
 * which is what most viewers see, and the checkout path becomes a plausible
 * project root. Every other byte on screen is the tool's own output.
 */
const run = (args) =>
  execFileSync(process.execPath, [CLI, '.', '--no-color', '--no-progress', ...args], {
    cwd: PROJECT,
    encoding: 'utf8',
  })
    .replace(/\r/g, '')
    .split(PROJECT).join(PROJECT_ROOT)
    .split(PROJECT.replace(/\\/g, '/')).join(PROJECT_ROOT)
    .replace(/([\w.-]+)\\(?=[\w.-])/g, '$1/');

/** Wrap like a terminal does: break at the column, continuing indented. */
function wrap(text, width) {
  return text.split('\n').flatMap((line) => {
    if (line.length <= width) return [line];
    const indent = (line.match(/^\s*/)?.[0] ?? '') + '  ';
    const out = [];
    let rest = line;
    while (rest.length > width) {
      let cut = rest.lastIndexOf(' ', width);
      if (cut <= indent.length) cut = width;
      out.push(rest.slice(0, cut));
      rest = indent + rest.slice(cut + 1);
    }
    out.push(rest);
    return out;
  });
}

const C = { text: 1, dim: 2, cyan: 3, red: 4, redBold: 5, yellow: 6, green: 7, prompt: 8 };

function colourise(line) {
  const t = line.trim();
  if (/^CRITICAL \(/.test(t)) return C.redBold;
  if (/^HIGH \(/.test(t)) return C.red;
  if (/^MEDIUM \(/.test(t)) return C.yellow;
  if (/^REVIEW \(/.test(t)) return C.cyan;
  if (/^SAFE \(/.test(t)) return C.green;
  if (/^INFO \(/.test(t)) return C.dim;
  if (/^(Scanned |→|References:|- )/.test(t)) return C.dim;
  if (line.startsWith('      ') && /^[\w./-]+(:\d+)?$/.test(t)) return C.dim;
  return C.text;
}

/**
 * The progress band is two things at once and they must not look alike: the
 * collapsed run is real progress, the shimmer is only liveness.
 */
function spansFor(line) {
  if (!line.includes('⟨')) return undefined;
  const spans = [];
  const re = /█+/g;
  let m;
  while ((m = re.exec(line)) !== null) spans.push([m.index, m.index + m[0].length, C.cyan]);
  return spans.length > 0 ? spans : undefined;
}

// --- a terminal ------------------------------------------------------------
const buffer = [];
const frames = [];

function snapshot(delayMs) {
  const view = buffer.slice(-ROWS);
  while (view.length < ROWS) view.push('');
  frames.push({
    delay: Math.round(delayMs / 10), // GIF delays are hundredths of a second
    rows: view.map((l) => {
      const text = (l ?? '').slice(0, COLS);
      const row = { text, colour: text.startsWith('$ ') ? C.text : colourise(text) };
      const spans = spansFor(text);
      if (spans) {
        row.colour = C.dim;
        row.spans = spans;
      }
      return row;
    }),
  });
}

const type = (cmd, perChar = 55, settle = 300) => {
  buffer.push('$ ');
  for (let i = 1; i <= cmd.length; i++) {
    buffer[buffer.length - 1] = `$ ${cmd.slice(0, i)}`;
    snapshot(i === cmd.length ? settle : perChar);
  }
};
const print = (lines, delayMs) => {
  buffer.push(...lines);
  snapshot(delayMs);
};

// --- act 1: the scan, with the tool's own progress band --------------------
buffer.push('$ ');
snapshot(600);
buffer.pop();
type('npx shorproof');

const { renderFrame } = await import(
  new URL('../../dist/terminal/progress.js', import.meta.url).href
);
const beats = [
  ['discovering', 0, null, 220],
  ['ast', 41, 380, 430],
  ['ast', 118, 380, 640],
  ['ast', 205, 380, 900],
  ['ast', 297, 380, 1180],
  ['artifacts', 356, 380, 1440],
  ['artifacts', 380, 380, 1620],
];
buffer.push('');
beats.forEach(([label, done, total, ms], i) => {
  buffer[buffer.length - 1] = renderFrame({
    label,
    done,
    total,
    elapsedMs: ms,
    tick: i * 3 + 1,
    columns: COLS,
    unicode: true,
    color: false,
  });
  snapshot(150);
});
buffer.pop(); // the display erases itself before the report prints

// --- act 2: the report, scrolling as a terminal would ----------------------
const report = wrap(run([]), COLS);
print(report.slice(0, ROWS - 2), 1400);
for (let s = ROWS - 2; s < report.length; s += 4) {
  buffer.push(...report.slice(s, s + 4));
  snapshot(s + 4 >= report.length ? 2800 : 200);
}

// --- act 3: the migration plan --------------------------------------------
// Piped through `head` on purpose: the plan is Markdown meant to be saved and
// read rendered, and stopping before the collapsible recipe blocks is what an
// honest terminal view of it looks like.
const HEAD = 16;
type(`npx shorproof --format plan | head -${HEAD}`, 42, 340);
print(wrap(run(['--format', 'plan']).split('\n').slice(0, HEAD).join('\n'), COLS), 3400);

// --- rasterise -------------------------------------------------------------
const chars = new Set();
for (const f of frames) for (const r of f.rows) for (const ch of r.text) chars.add(ch);
writeFileSync(join(WORK, 'chars.txt'), [...chars].sort().join(''), 'utf8');

execFileSync(
  'powershell',
  [
    '-NoProfile',
    '-ExecutionPolicy', 'Bypass',
    '-File', join(HERE, 'atlas.ps1'),
    '-CharsFile', join(WORK, 'chars.txt'),
    '-OutDir', WORK,
  ],
  { stdio: 'inherit' },
);

const { compose, dimensions, palette } = await import(
  new URL('./compose.mjs', import.meta.url).href
);
// Defensive: strip a byte-order mark if some future shell reintroduces one.
const atlasMeta = JSON.parse(readFileSync(join(WORK, 'atlas.json'), 'utf8').replace(/^\uFEFF/, ''));
const atlas = readFileSync(join(WORK, 'atlas.bin'));
const { width, height } = dimensions(COLS, ROWS, atlasMeta);

const composed = frames.map(({ rows, delay }) => ({
  indexed: compose(rows, COLS, ROWS, atlasMeta, atlas),
  delay,
}));

const gif = encodeGif({ width, height, palette, frames: composed });
writeFileSync(OUT, gif);

const seconds = (frames.reduce((s, f) => s + f.delay, 0) / 100).toFixed(1);
console.log(
  `\n${composed.length} frames · ${width}x${height} · ${seconds}s · ${(gif.length / 1024).toFixed(0)} kB`,
);
console.log(OUT);
