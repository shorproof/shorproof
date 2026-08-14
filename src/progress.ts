/**
 * Scan progress as **structured events**, never as printed strings.
 *
 * The engine reports what it is doing; deciding how that looks is somebody
 * else's job. The CLI turns these events into a terminal animation
 * (`src/terminal/progress.ts`); a future VS Code extension will map the same
 * events onto `vscode.window.withProgress` without a single line of ANSI in
 * between. That is the whole reason this file is data-only and I/O-free.
 *
 * Two honesty rules are baked into the event shape:
 *
 * 1. **No denominator before it is known.** The file total only appears in
 *    `discovered`, after the tree has actually been walked. Anything rendered
 *    before that must present itself as indeterminate — a progress bar that
 *    invents a percentage is lying, and this tool does not lie about findings
 *    either.
 * 2. **Counters mean completed work.** `file.done` counts files a scanner has
 *    finished with, cumulatively across the whole scan, so `done / total` is a
 *    real fraction rather than an animation frame.
 */

/** Everything the engine reports while a scan is running. Switch on `kind`. */
export type ScanProgressEvent =
  /** The scan began. The tree has not been walked yet, so no total exists. */
  | { readonly kind: 'scan-start'; readonly scanners: readonly string[] }
  /** The single tree walk finished: this is the first honest denominator. */
  | { readonly kind: 'discovered'; readonly files: number }
  /** A scanner started, with the number of files it owns (may be 0). */
  | { readonly kind: 'phase-start'; readonly scanner: string; readonly files: number }
  /** One file finished. `done`/`total` are cumulative across the whole scan. */
  | {
      readonly kind: 'file';
      readonly scanner: string;
      readonly file: string;
      readonly done: number;
      readonly total: number;
    }
  /** A scanner finished, with how many findings it contributed. */
  | { readonly kind: 'phase-end'; readonly scanner: string; readonly findings: number }
  /** The scan finished. */
  | { readonly kind: 'scan-end'; readonly files: number; readonly durationMs: number };

/** Receives progress events. Must not throw — the engine does not guard it. */
export type ProgressListener = (event: ScanProgressEvent) => void;
