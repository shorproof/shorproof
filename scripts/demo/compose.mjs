// Turn frame rows into indexed pixels using the glyph atlas.

const BG = [13, 17, 23]; // GitHub's dark canvas
const INK = [
  [201, 209, 217], // 1 text
  [110, 118, 129], // 2 dim
  [86, 214, 214], // 3 cyan   — review, and the collapsed progress band
  [255, 123, 114], // 4 red    — high
  [248, 81, 73], // 5 red bold — critical
  [210, 153, 34], // 6 yellow — medium
  [63, 185, 80], // 7 green  — safe
  [88, 166, 255], // 8 prompt
];

// Antialiased glyphs need intermediate shades, so each ink gets four blends
// against the background: 1 + 8*4 = 33 palette entries, well inside GIF's 256.
const LEVELS = 4;
export const palette = [BG];
for (const ink of INK) {
  for (let l = 1; l <= LEVELS; l++) {
    const t = l / LEVELS;
    palette.push(ink.map((c, i) => Math.round(BG[i] + (c - BG[i]) * t)));
  }
}

const indexFor = (colour, coverage) => {
  const level = Math.round((coverage / 255) * LEVELS);
  return level === 0 ? 0 : 1 + (colour - 1) * LEVELS + (level - 1);
};

export const PAD_X = 16;
export const PAD_Y = 14;

export function dimensions(cols, rows, atlasMeta) {
  return {
    width: cols * atlasMeta.cellW + PAD_X * 2,
    height: rows * atlasMeta.cellH + PAD_Y * 2,
  };
}

/** Compose one frame's rows into an indexed-colour buffer. */
export function compose(lines, cols, rows, meta, atlas) {
  const glyphAt = new Map([...meta.chars].map((c, i) => [c, i]));
  const { width, height } = dimensions(cols, rows, meta);
  const px = new Uint8Array(width * height); // 0 is the background

  lines.forEach((line, r) => {
    const baseY = PAD_Y + r * meta.cellH;
    const isPrompt = line.text.startsWith('$ ');
    for (let c = 0; c < line.text.length; c++) {
      const ch = line.text[c];
      if (ch === ' ') continue;
      const gi = glyphAt.get(ch);
      if (gi === undefined) continue;

      // A span wins over the row colour; the shell's `$` keeps its own.
      let colour = line.colour;
      if (isPrompt && c === 0) colour = 8;
      else if (line.spans) {
        for (const [from, to, spanColour] of line.spans) {
          if (c >= from && c < to) {
            colour = spanColour;
            break;
          }
        }
      }

      const baseX = PAD_X + c * meta.cellW;
      for (let y = 0; y < meta.cellH; y++) {
        const src = y * meta.width + gi * meta.cellW;
        const dst = (baseY + y) * width + baseX;
        for (let x = 0; x < meta.cellW; x++) {
          const a = atlas[src + x];
          if (a > 8) px[dst + x] = indexFor(colour, a);
        }
      }
    }
  });

  return px;
}
