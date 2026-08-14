import { fileURLToPath } from 'node:url';
import { describe, it, expect } from 'vitest';
import { scan } from '../src/engine.ts';
import type { ScanProgressEvent } from '../src/progress.ts';
import {
  collapsedCells,
  progressEnabled,
  renderFrame,
  shimmerIndex,
  startProgressDisplay,
  unicodeSupported,
  type FrameState,
  type ProgressStream,
} from '../src/terminal/progress.ts';

/**
 * The progress display's contract, in three parts:
 *
 * 1. **It does not lie.** Forward motion comes only from finished files; an
 *    unknown total collapses nothing; the band fills only when the scan is done.
 * 2. **It does not damage anything.** Never a byte on stdout, never a byte at
 *    all on a scan too fast to be worth showing, never a line wider than the
 *    terminal, never a hidden cursor left behind.
 * 3. **It is reproducible.** `renderFrame` is pure and the shimmer is a hash,
 *    not `Math.random`, so frames can be asserted rather than eyeballed.
 */

const ESC = /\x1b\[[0-9;]*m/g;
const plain = (s: string): string => s.replace(ESC, '');

const BAND_CELLS = 12;
const FIXTURE = fileURLToPath(new URL('./fixtures/ast-jsonwebtoken', import.meta.url));

function frame(overrides: Partial<FrameState> = {}): FrameState {
  return {
    label: 'ast',
    done: 0,
    total: 100,
    elapsedMs: 500,
    tick: 3,
    columns: 80,
    unicode: true,
    color: false,
    ...overrides,
  };
}

/** A stderr stand-in that records every byte written to it. */
function fakeStream(columns?: number): ProgressStream & { written: string[] } {
  const written: string[] = [];
  return {
    written,
    columns,
    write(chunk: string) {
      written.push(chunk);
      return true;
    },
  };
}

describe('collapse: progress is real, never invented', () => {
  it('collapses nothing while the total is still unknown', () => {
    // The tree has not been walked yet. There is no honest fraction to draw, so
    // the band shows pure shimmer rather than a guess.
    expect(collapsedCells(0, null)).toBe(0);
    expect(collapsedCells(999, null)).toBe(0);
    expect(renderFrame(frame({ total: null, done: 0 }))).not.toContain('█');
  });

  it('fills completely only when every file is accounted for', () => {
    expect(collapsedCells(379, 380)).toBe(BAND_CELLS - 1);
    expect(collapsedCells(380, 380)).toBe(BAND_CELLS);
  });

  it('treats an empty scan as finished rather than as zero progress', () => {
    expect(collapsedCells(0, 0)).toBe(BAND_CELLS);
  });

  it('never goes backwards and never leaves the band', () => {
    let previous = 0;
    for (let done = 0; done <= 380; done++) {
      const cells = collapsedCells(done, 380);
      expect(cells).toBeGreaterThanOrEqual(previous);
      expect(cells).toBeGreaterThanOrEqual(0);
      expect(cells).toBeLessThanOrEqual(BAND_CELLS);
      previous = cells;
    }
  });

  it('draws exactly as many collapsed cells as the fraction earns', () => {
    const rendered = plain(renderFrame(frame({ done: 124, total: 380 })));
    const filled = (rendered.match(/█/g) ?? []).length;
    expect(filled).toBe(collapsedCells(124, 380));
    expect(filled).toBe(3);
  });

  it('moves the shimmer between frames without moving the progress', () => {
    const a = plain(renderFrame(frame({ done: 124, total: 380, tick: 7 })));
    const b = plain(renderFrame(frame({ done: 124, total: 380, tick: 8 })));
    expect(a).not.toBe(b); // liveness: something is always moving
    expect((a.match(/█/g) ?? []).length).toBe((b.match(/█/g) ?? []).length); // but not the bar
  });
});

describe('shimmer', () => {
  it('stays in range for every cell/frame pair', () => {
    // A signed intermediate here once indexed past the glyph array and painted
    // the literal text "undefined" into the band. This is that regression.
    // Violations are collected rather than asserted per iteration — 200k
    // assertions cost seconds, one assertion costs nothing and reports just as
    // precisely.
    const bad: string[] = [];
    for (let cell = 0; cell < 64; cell++) {
      for (let tick = 0; tick < 512; tick++) {
        for (const states of [2, 3, 4]) {
          const index = shimmerIndex(cell, tick, states);
          if (!Number.isInteger(index) || index < 0 || index >= states) {
            bad.push(`cell=${cell} tick=${tick} states=${states} -> ${index}`);
          }
        }
      }
    }
    expect(bad).toEqual([]);
  });

  it('is deterministic, so frames are testable', () => {
    expect(shimmerIndex(4, 9, 3)).toBe(shimmerIndex(4, 9, 3));
  });

  it('never renders a literal "undefined"', () => {
    for (let tick = 0; tick < 200; tick++) {
      for (const unicode of [true, false]) {
        expect(renderFrame(frame({ tick, unicode, done: 1, total: 380 }))).not.toContain('undefined');
      }
    }
  });
});

describe('renderFrame', () => {
  it('is pure: identical state renders identical output', () => {
    expect(renderFrame(frame())).toBe(renderFrame(frame()));
  });

  it('fits inside the terminal at every width, leaving the last column free', () => {
    for (let columns = 10; columns <= 120; columns++) {
      for (const total of [null, 380]) {
        const line = plain(renderFrame(frame({ columns, total, done: 124 })));
        expect(line).not.toContain('\n');
        // The band alone is the floor; below that a terminal is unusable anyway.
        expect(line.length, `columns=${columns} total=${total}`).toBeLessThanOrEqual(
          Math.max(columns - 1, BAND_CELLS + 2),
        );
      }
    }
  });

  it('sheds detail from the right as the terminal narrows', () => {
    const wide = plain(renderFrame(frame({ columns: 80, done: 124, total: 380 })));
    const medium = plain(renderFrame(frame({ columns: 44, done: 124, total: 380 })));
    const narrow = plain(renderFrame(frame({ columns: 32, done: 124, total: 380 })));

    expect(wide).toContain('124/380 files');
    expect(wide).toMatch(/0\.5s$/);
    expect(medium).toContain('124/380 files');
    expect(medium).not.toMatch(/0\.5s$/); // elapsed goes first
    expect(narrow).toContain('ast');
    expect(narrow).not.toContain('files'); // counts go next
  });

  it('stays inside ASCII when the terminal cannot be trusted with box drawing', () => {
    const line = renderFrame(frame({ unicode: false, done: 124, total: 380 }));
    expect(line).toMatch(/^[\x00-\x7f]*$/);
    expect(line).toContain('#');
  });

  it('emits no escape sequences when color is off, and does when it is on', () => {
    expect(renderFrame(frame({ color: false }))).not.toContain('\x1b[');
    expect(renderFrame(frame({ color: true }))).toContain('\x1b[');
  });

  it('right-aligns the running count so the line does not shift as it grows', () => {
    const early = plain(renderFrame(frame({ done: 4, total: 380 })));
    const later = plain(renderFrame(frame({ done: 371, total: 380 })));
    expect(early).toContain('  4/380 files');
    expect(later).toContain('371/380 files');
    expect(early.length).toBe(later.length);
  });
});

describe('when the display is allowed to run', () => {
  const base = { isTTY: true, disabledByFlag: false, env: {} };

  it('animates in a plain interactive terminal', () => {
    expect(progressEnabled(base)).toBe(true);
  });

  it('stays silent when output is piped, in CI, or on a dumb terminal', () => {
    expect(progressEnabled({ ...base, isTTY: false })).toBe(false);
    expect(progressEnabled({ ...base, env: { CI: 'true' } })).toBe(false);
    expect(progressEnabled({ ...base, env: { TERM: 'dumb' } })).toBe(false);
  });

  it('ignores a CI variable that is present but explicitly false', () => {
    expect(progressEnabled({ ...base, env: { CI: 'false' } })).toBe(true);
    expect(progressEnabled({ ...base, env: { CI: '' } })).toBe(true);
  });

  it('honours --no-progress above everything else', () => {
    expect(progressEnabled({ ...base, disabledByFlag: true })).toBe(false);
    expect(
      progressEnabled({ ...base, disabledByFlag: true, env: { SHORPROOF_PROGRESS: '1' } }),
    ).toBe(false);
  });

  it('lets the environment force it on or off', () => {
    expect(progressEnabled({ ...base, env: { SHORPROOF_PROGRESS: '0' } })).toBe(false);
    expect(progressEnabled({ ...base, isTTY: false, env: { SHORPROOF_PROGRESS: '1' } })).toBe(true);
  });
});

describe('unicode support', () => {
  it('trusts every platform except Windows', () => {
    expect(unicodeSupported('linux', {})).toBe(true);
    expect(unicodeSupported('darwin', {})).toBe(true);
  });

  it('makes Windows identify itself before getting box drawing', () => {
    // A legacy console renders these glyphs as mojibake; plain output beats wrong output.
    expect(unicodeSupported('win32', {})).toBe(false);
    expect(unicodeSupported('win32', { WT_SESSION: '1' })).toBe(true);
    expect(unicodeSupported('win32', { TERM_PROGRAM: 'vscode' })).toBe(true);
    expect(unicodeSupported('win32', { TERM: 'xterm' })).toBe(true);
  });

  it('can be forced to ASCII anywhere', () => {
    expect(unicodeSupported('linux', { SHORPROOF_ASCII: '1' })).toBe(false);
  });
});

describe('the live display', () => {
  it('writes nothing at all for a scan too fast to be worth showing', () => {
    // The whole anti-flash promise: a small project must not flicker, and if
    // nothing was ever drawn there is nothing to erase either.
    const stream = fakeStream(80);
    const display = startProgressDisplay({ stream, color: false, unicode: true });
    display.update({ kind: 'scan-start', scanners: ['deps'] });
    display.update({ kind: 'scan-end', files: 3, durationMs: 12 });
    display.stop();
    expect(stream.written).toEqual([]);
  });

  it('restores the cursor once it has drawn something', async () => {
    const stream = fakeStream(80);
    const display = startProgressDisplay({ stream, color: false, unicode: true });
    display.update({ kind: 'scan-start', scanners: ['ast'] });
    display.update({ kind: 'discovered', files: 10 });
    await new Promise((r) => setTimeout(r, 260)); // let a frame or two land
    expect(stream.written.join('')).toContain('\x1b[?25l'); // cursor hidden to draw

    display.stop();
    const out = stream.written.join('');
    expect(out).toContain('\x1b[?25h'); // and given back
    expect(out.endsWith('\x1b[?25h')).toBe(true); // as the very last thing
  });

  it('is safe to stop twice', async () => {
    const stream = fakeStream(80);
    const display = startProgressDisplay({ stream, color: false, unicode: true });
    display.update({ kind: 'discovered', files: 10 });
    await new Promise((r) => setTimeout(r, 200));
    display.stop();
    const after = stream.written.length;
    display.stop();
    display.update({ kind: 'file', scanner: 'ast', file: 'x.ts', done: 1, total: 10 });
    expect(stream.written.length).toBe(after);
  });
});

describe('engine progress events', () => {
  it('reports a coherent, honest sequence', async () => {
    const events: ScanProgressEvent[] = [];
    const result = await scan({ root: FIXTURE, onProgress: (e) => events.push(e) });

    expect(events[0]?.kind).toBe('scan-start');
    expect(events[events.length - 1]?.kind).toBe('scan-end');

    // The denominator is announced once, before any file is counted, and never
    // before the walk that produced it.
    const discoveredAt = events.findIndex((e) => e.kind === 'discovered');
    const firstFileAt = events.findIndex((e) => e.kind === 'file');
    expect(discoveredAt).toBeGreaterThan(-1);
    expect(discoveredAt).toBeLessThan(firstFileAt);

    const discovered = events[discoveredAt];
    const total = discovered.kind === 'discovered' ? discovered.files : -1;
    expect(total).toBeGreaterThan(0);

    // Every file event advances by exactly one, quotes the same total, and the
    // last one lands precisely on it: the bar can always reach its own end.
    const fileEvents = events.filter((e) => e.kind === 'file');
    fileEvents.forEach((e, i) => {
      expect(e.done).toBe(i + 1);
      expect(e.total).toBe(total);
    });
    expect(fileEvents.length).toBe(total);

    // Observation only — the result must not depend on anyone watching.
    const quiet = await scan({ root: FIXTURE });
    expect(result.findings).toEqual(quiet.findings);
  });

  it('stops when the caller aborts', async () => {
    const controller = new AbortController();
    controller.abort();
    await expect(scan({ root: FIXTURE, signal: controller.signal })).rejects.toThrow();
  });

  it('walks the tree once and hands each scanner only its own files', async () => {
    const perScanner = new Map<string, string[]>();
    await scan({
      root: FIXTURE,
      onProgress: (e) => {
        if (e.kind === 'file') {
          const list = perScanner.get(e.scanner) ?? [];
          list.push(e.file);
          perScanner.set(e.scanner, list);
        }
      },
    });

    const astFiles = perScanner.get('ast') ?? [];
    expect(astFiles.length).toBeGreaterThan(0);
    expect(astFiles.every((f) => /\.(js|cjs|mjs|jsx|ts|cts|mts|tsx)$/.test(f))).toBe(true);
    // No file is offered to two scanners — that would double-count the total.
    const seen = new Set<string>();
    for (const files of perScanner.values()) {
      for (const file of files) {
        expect(seen.has(file)).toBe(false);
        seen.add(file);
      }
    }
  });
});
