import { styleText } from 'node:util';
import type { ScanProgressEvent } from '../progress.ts';

/**
 * The scan progress display — "collapse".
 *
 * This is the only module in the project that knows about ANSI escapes or a
 * terminal, and it is CLI-only: the engine emits structured events
 * (`src/progress.ts`) and something else decides how they look. Keeping the
 * boundary here is what will let a future editor extension reuse the same scan.
 *
 * ## The animation
 *
 * A band of cells sits in superposition, each cell shimmering between three
 * shades, and collapses left-to-right into solid blocks as files are finished:
 *
 * ```text
 *   ⟨▓░▒░▓▒░▒▓░▒▓⟩ discovering                 0.2s
 *   ⟨███▒░▓▒░▓░▒▓⟩ ast           124/380 files 0.9s
 *   ⟨███████████▓⟩ artifacts     362/380 files 1.6s
 * ```
 *
 * The two halves of that picture mean deliberately different things, and the
 * split is the entire point:
 *
 * - **Shimmer is liveness.** It moves every frame, driven by the frame counter,
 *   and says only "this process is still running".
 * - **Collapse is progress.** It moves only when files are genuinely finished:
 *   `floor(done / total * cells)`, never a timer, never an easing curve. While
 *   the total is still unknown — the tree has not been walked yet — *nothing*
 *   collapses, because there is no honest fraction to draw.
 *
 * A progress bar that drifts forward on a timer is lying about work it has not
 * done. This tool refuses to do that with findings; it will not do it with a
 * progress bar either.
 *
 * ## Rules the display holds itself to
 *
 * - **stderr only.** stdout carries the report (JSON/SARIF/CBOM are a public
 *   API); the animation must never put a byte there.
 * - **Nothing for a fast scan.** Nothing is drawn for the first
 *   {@link FIRST_PAINT_MS}, so a small project finishes without a flicker — and
 *   if nothing was ever drawn, `stop()` writes nothing at all.
 * - **The terminal is left as found.** The cursor is hidden only once something
 *   has been drawn, and restored on stop, on exit, and on Ctrl-C.
 * - **One line, always.** The line is truncated to the terminal width and
 *   degrades piece by piece rather than wrapping.
 */

/** Cells in the band. Twelve reads as a bar without being wide enough to crowd a narrow terminal. */
const BAND_CELLS = 12;

/** Frame interval, ms. ~12fps: fluid enough to read as motion, cheap enough to ignore. */
const FRAME_MS = 80;

/**
 * How long a scan may run before anything is drawn. Below this a scan is over
 * before a spinner would mean anything, and a flash of UI is worse than none.
 */
const FIRST_PAINT_MS = 120;

/**
 * Width the phase label is padded to. Sized to the longest scanner name
 * ('artifacts'), because those are the labels that appear beside the file
 * counts and so are the ones that must not make the counts jitter as the scan
 * moves from one scanner to the next. The pre-scan labels ('loading',
 * 'discovering') show no counts, so they are free to sit outside this width.
 */
const LABEL_WIDTH = 9;

const HIDE_CURSOR = '\x1b[?25l';
const SHOW_CURSOR = '\x1b[?25h';
/** Return to column 0 and erase the whole line — leaves no residue behind a shorter frame. */
const CLEAR_LINE = '\r\x1b[2K';

/** Glyph sets. Unicode where it renders; ASCII where box drawing would be mojibake. */
const UNICODE_GLYPHS = {
  open: '⟨',
  close: '⟩',
  collapsed: '█',
  shimmer: ['░', '▒', '▓'],
} as const;

const ASCII_GLYPHS = {
  open: '[',
  close: ']',
  collapsed: '#',
  shimmer: ['.', '-', ':'],
} as const;

type Format = Parameters<typeof styleText>[0];

/** A run of text with one optional style, so length can be measured before color is applied. */
interface Segment {
  readonly text: string;
  readonly style?: Format;
}

/** Everything `renderFrame` needs. A plain value: no clock, no terminal, no I/O. */
export interface FrameState {
  /** What is happening now — 'loading', 'discovering', or a scanner's name. */
  readonly label: string;
  /** Files finished so far, cumulative across the whole scan. */
  readonly done: number;
  /** Total files, or `null` while it is still genuinely unknown. */
  readonly total: number | null;
  readonly elapsedMs: number;
  /** Animation frame counter. Drives the shimmer only — never the collapse. */
  readonly tick: number;
  /** Terminal width in columns. */
  readonly columns: number;
  readonly unicode: boolean;
  readonly color: boolean;
}

/**
 * How many cells have collapsed. The only source of forward motion in the
 * display, and it is a pure function of real work: an unknown total collapses
 * nothing rather than guessing, and the band fills completely only when every
 * file is accounted for.
 */
export function collapsedCells(done: number, total: number | null): number {
  if (total === null) return 0;
  if (total <= 0) return BAND_CELLS; // nothing to scan is, honestly, finished
  const cells = Math.floor((done / total) * BAND_CELLS);
  return Math.max(0, Math.min(BAND_CELLS, cells));
}

/**
 * Pick a shimmer glyph for one cell on one frame. A cheap integer hash rather
 * than `Math.random`, so each cell flickers on its own rhythm (a band pulsing
 * in lockstep looks mechanical) while frames stay reproducible — which is what
 * makes the animation testable at all.
 */
export function shimmerIndex(cell: number, tick: number, states: number): number {
  let x = (Math.imul(cell + 1, 2654435761) ^ Math.imul(tick + 1, 40503)) >>> 0;
  x = (x ^ (x >>> 15)) >>> 0;
  x = Math.imul(x, 2246822519) >>> 0;
  x = (x ^ (x >>> 13)) >>> 0;
  // Every step above re-applies `>>> 0`: JavaScript's `^` yields a *signed*
  // 32-bit result, and one negative intermediate here would index past the
  // start of the glyph array and paint the literal text "undefined" into the
  // band. Unsigned in, unsigned out, always within range.
  return x % states;
}

/** `1.4s` — one decimal is enough to feel live without becoming a stopwatch. */
function formatElapsed(ms: number): string {
  return `${(ms / 1000).toFixed(1)}s`;
}

function bandSegments(state: FrameState): Segment[] {
  const glyphs = state.unicode ? UNICODE_GLYPHS : ASCII_GLYPHS;
  const filled = collapsedCells(state.done, state.total);

  const shades = glyphs.shimmer;
  let shimmer = '';
  for (let cell = filled; cell < BAND_CELLS; cell++) {
    // shimmerIndex is range-guaranteed; `shimmer-index stays in range` in the
    // test suite is what keeps that true.
    shimmer += shades[shimmerIndex(cell, state.tick, shades.length)]!;
  }

  // Three runs, three escape sequences — not one per cell.
  return [
    { text: glyphs.open, style: 'dim' },
    { text: glyphs.collapsed.repeat(filled), style: 'cyan' },
    { text: shimmer, style: 'dim' },
    { text: glyphs.close, style: 'dim' },
  ];
}

/** `124/380 files`, with `done` right-aligned so the text never shifts as it grows. */
function countsText(done: number, total: number | null): string | null {
  if (total === null || total <= 0) return null;
  return `${String(done).padStart(String(total).length)}/${total} files`;
}

function visibleLength(segments: readonly Segment[]): number {
  let length = 0;
  for (const segment of segments) length += segment.text.length;
  return length;
}

function paint(segments: readonly Segment[], color: boolean): string {
  let out = '';
  for (const segment of segments) {
    // The caller already decided whether color is appropriate; validateStream
    // would otherwise re-inspect process.stdout and strip it behind our back.
    out +=
      color && segment.style
        ? styleText(segment.style, segment.text, { validateStream: false })
        : segment.text;
  }
  return out;
}

/**
 * Render one frame. Pure — same state in, same string out — which is why the
 * animation can be unit-tested without a terminal.
 *
 * Too narrow a terminal drops trailing detail a piece at a time (elapsed, then
 * the file counts, then the label) rather than wrapping onto a second line: a
 * progress display that scrolls the report off the screen is worse than one
 * that says less.
 */
export function renderFrame(state: FrameState): string {
  const band = bandSegments(state);
  const counts = countsText(state.done, state.total);
  const label: Segment = { text: state.label.padEnd(LABEL_WIDTH), style: 'dim' };
  const gap: Segment = { text: ' ' };
  const indent: Segment = { text: '  ' };

  // Widest first; the first layout that fits wins.
  const tiers: Segment[][] = [];
  if (counts !== null) {
    tiers.push([
      indent,
      ...band,
      gap,
      label,
      gap,
      { text: counts, style: 'dim' },
      gap,
      { text: formatElapsed(state.elapsedMs), style: 'dim' },
    ]);
    tiers.push([indent, ...band, gap, label, gap, { text: counts, style: 'dim' }]);
  } else {
    tiers.push([
      indent,
      ...band,
      gap,
      label,
      gap,
      { text: formatElapsed(state.elapsedMs), style: 'dim' },
    ]);
  }
  tiers.push([indent, ...band, gap, { text: state.label, style: 'dim' }]);
  tiers.push([indent, ...band]);
  tiers.push([...band]);

  // Leave the last column free: writing into it wraps on many terminals.
  const budget = Math.max(1, state.columns - 1);
  const chosen = tiers.find((tier) => visibleLength(tier) <= budget) ?? tiers[tiers.length - 1]!;
  return paint(chosen, state.color);
}

// --- gating --------------------------------------------------------------

export interface ProgressGate {
  /** Whether stderr is a terminal. The animation is meaningless anywhere else. */
  readonly isTTY: boolean;
  /** The `--no-progress` flag. */
  readonly disabledByFlag: boolean;
  readonly env: Readonly<Partial<Record<string, string>>>;
}

/**
 * Whether to animate at all. Deliberately conservative: piped output, CI logs
 * and dumb terminals get nothing, because escape sequences in a log file are
 * garbage a human has to read around later.
 *
 * Precedence, highest first:
 * 1. `--no-progress` — an explicit flag beats everything.
 * 2. `SHORPROOF_PROGRESS=0` — off.
 * 3. `SHORPROOF_PROGRESS=1` — on, even without a detected terminal. For
 *    environments whose TTY detection is wrong, and the switch that lets the
 *    test suite prove the animation never reaches stdout.
 * 4. Otherwise: a terminal, not `TERM=dumb`, not CI.
 *
 * `NO_COLOR` is intentionally *not* consulted here — it is a statement about
 * color, not about motion, and the animation degrades to plain glyphs on its own.
 */
export function progressEnabled(gate: ProgressGate): boolean {
  if (gate.disabledByFlag) return false;
  const env = gate.env;
  if (env.SHORPROOF_PROGRESS === '0') return false;
  if (env.SHORPROOF_PROGRESS === '1') return true;
  if (!gate.isTTY) return false;
  if (env.TERM === 'dumb') return false;
  if (env.CI !== undefined && env.CI !== '' && env.CI !== 'false') return false;
  return true;
}

/**
 * Whether the box-drawing glyphs will render. Everywhere but Windows they do.
 * The legacy Windows console defaults to a non-UTF-8 code page and turns them
 * into mojibake, so Windows must positively identify itself as a modern
 * terminal (Windows Terminal, VS Code, ConEmu, an MSYS/Git-Bash shell) before
 * getting the Unicode set. Wrong-looking output is worse than plain output.
 */
export function unicodeSupported(
  platform: string,
  env: Readonly<Partial<Record<string, string>>>,
): boolean {
  if (env.SHORPROOF_ASCII === '1') return false;
  if (platform !== 'win32') return true;
  return Boolean(env.WT_SESSION ?? env.TERM_PROGRAM ?? env.TERM ?? env.ConEmuANSI);
}

// --- the live display ----------------------------------------------------

/** The slice of a TTY stream the display uses. Narrow enough to fake in a test. */
export interface ProgressStream {
  write(chunk: string): unknown;
  readonly columns?: number | undefined;
}

export interface ProgressDisplayOptions {
  readonly stream: ProgressStream;
  readonly color: boolean;
  readonly unicode: boolean;
  /** Injectable clock, for tests. */
  readonly now?: () => number;
}

export interface ProgressDisplay {
  /** Feed the display one engine progress event. */
  update(event: ScanProgressEvent): void;
  /** Stop animating, erase the line, restore the cursor. Idempotent. */
  stop(): void;
}

/**
 * Start animating. The returned handle must be stopped before anything is
 * written to stdout, so the report never lands on top of a half-drawn frame.
 */
export function startProgressDisplay(options: ProgressDisplayOptions): ProgressDisplay {
  const { stream, color, unicode } = options;
  const now = options.now ?? Date.now;
  const startedAt = now();

  let label = 'loading';
  let done = 0;
  let total: number | null = null;
  let tick = 0;
  let painted = false;
  let stopped = false;

  /** Erase the line and give the cursor back. Safe to call from an exit handler. */
  const restore = (): void => {
    try {
      stream.write(`${CLEAR_LINE}${SHOW_CURSOR}`);
    } catch {
      // A closed or broken stderr must not turn into a crash on the way out.
    }
  };

  const onExit = (): void => {
    if (painted && !stopped) restore();
  };

  /**
   * Taking over a signal means owing the process the exit it would have had:
   * the conventional 128 + signal number. The code is bound per registration
   * rather than read from the handler's argument, because an emitted event does
   * not always carry the signal name and a wrong exit code is a silent lie to
   * whatever is running us.
   */
  const handleSignal =
    (exitCode: number) =>
    (): void => {
      stop();
      process.exit(exitCode);
    };
  const onSigint = handleSignal(130);
  const onSigterm = handleSignal(143);

  const render = (): void => {
    const elapsedMs = now() - startedAt;
    if (!painted && elapsedMs < FIRST_PAINT_MS) return; // too fast to be worth showing
    if (!painted) {
      painted = true;
      stream.write(HIDE_CURSOR);
    }
    tick++;
    const frame = renderFrame({
      label,
      done,
      total,
      elapsedMs,
      tick,
      columns: stream.columns ?? 80,
      unicode,
      color,
    });
    stream.write(`${CLEAR_LINE}${frame}`);
  };

  const timer = setInterval(render, FRAME_MS);
  // Never keep the process alive for the sake of an animation.
  timer.unref?.();

  process.once('exit', onExit);
  process.once('SIGINT', onSigint);
  process.once('SIGTERM', onSigterm);

  function stop(): void {
    if (stopped) return;
    stopped = true;
    clearInterval(timer);
    process.off('exit', onExit);
    process.off('SIGINT', onSigint);
    process.off('SIGTERM', onSigterm);
    // Nothing was ever drawn on a fast scan — so leave stderr byte-for-byte empty.
    if (painted) restore();
  }

  return {
    update(event: ScanProgressEvent): void {
      if (stopped) return;
      switch (event.kind) {
        case 'scan-start':
          label = 'discovering';
          break;
        case 'discovered':
          total = event.files;
          break;
        case 'phase-start':
          label = event.scanner;
          break;
        case 'file':
          done = event.done;
          total = event.total;
          break;
        case 'phase-end':
          break;
        case 'scan-end':
          done = event.files;
          total = event.files;
          break;
      }
    },
    stop,
  };
}
