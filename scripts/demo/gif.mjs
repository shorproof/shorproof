// A minimal animated-GIF89a writer: LZW, a global palette, per-frame delays,
// infinite looping, and per-frame sub-rectangles so that a frame which only
// changes a few rows costs only those rows.
//
// Written here rather than pulled in because the project ships with exactly two
// runtime dependencies and its demo asset should not quietly need a third.

/** GIF's variable-width LZW, LSB-first, packed into <=255-byte sub-blocks. */
export function lzwEncode(indexed, minCodeSize) {
  const clear = 1 << minCodeSize;
  const end = clear + 1;

  const out = [];
  let bitBuffer = 0;
  let bitCount = 0;
  let codeSize = minCodeSize + 1;

  const emit = (code) => {
    bitBuffer |= code << bitCount;
    bitCount += codeSize;
    while (bitCount >= 8) {
      out.push(bitBuffer & 0xff);
      bitBuffer >>= 8;
      bitCount -= 8;
    }
  };

  let dict = new Map();
  let next = end + 1;
  const resetDict = () => {
    dict = new Map();
    next = end + 1;
    codeSize = minCodeSize + 1;
  };

  emit(clear);
  resetDict();

  let prefix = indexed[0];
  for (let i = 1; i < indexed.length; i++) {
    const k = indexed[i];
    const key = prefix * 4096 + k;
    const found = dict.get(key);
    if (found !== undefined) {
      prefix = found;
      continue;
    }
    emit(prefix);
    if (next < 4096) {
      dict.set(key, next++);
      // Widen only once the *next* code would not fit.
      if (next > (1 << codeSize) && codeSize < 12) codeSize++;
    } else {
      emit(clear);
      resetDict();
    }
    prefix = k;
  }
  emit(prefix);
  emit(end);
  if (bitCount > 0) out.push(bitBuffer & 0xff);

  // Pack into sub-blocks.
  const blocks = [];
  for (let i = 0; i < out.length; i += 255) {
    const chunk = out.slice(i, i + 255);
    blocks.push(chunk.length, ...chunk);
  }
  blocks.push(0);
  return Uint8Array.from(blocks);
}

/**
 * @param {{width:number,height:number,palette:number[][],frames:{indexed:Uint8Array,delay:number}[]}} spec
 */
export function encodeGif({ width, height, palette, frames }) {
  const bytes = [];
  const push = (...b) => bytes.push(...b);
  const u16 = (n) => push(n & 0xff, (n >> 8) & 0xff);

  // A GIF colour table must be a power of two.
  let tableBits = 1;
  while (1 << tableBits < palette.length) tableBits++;
  const tableSize = 1 << tableBits;

  push(0x47, 0x49, 0x46, 0x38, 0x39, 0x61); // GIF89a
  u16(width);
  u16(height);
  push(0xf0 | (tableBits - 1), 0, 0); // global table present, no background, square pixels
  for (let i = 0; i < tableSize; i++) {
    const c = palette[i] ?? [0, 0, 0];
    push(c[0], c[1], c[2]);
  }

  // NETSCAPE2.0: loop forever.
  push(0x21, 0xff, 0x0b);
  push(...[...'NETSCAPE2.0'].map((c) => c.charCodeAt(0)));
  push(0x03, 0x01, 0x00, 0x00, 0x00);

  let previous = null;
  for (const frame of frames) {
    // Only the changed rectangle needs to travel; the rest is left in place.
    let x0 = 0;
    let y0 = 0;
    let w = width;
    let h = height;
    if (previous) {
      let minX = width;
      let minY = height;
      let maxX = -1;
      let maxY = -1;
      for (let y = 0; y < height; y++) {
        const row = y * width;
        for (let x = 0; x < width; x++) {
          if (frame.indexed[row + x] !== previous[row + x]) {
            if (x < minX) minX = x;
            if (x > maxX) maxX = x;
            if (y < minY) minY = y;
            if (y > maxY) maxY = y;
          }
        }
      }
      if (maxX < 0) {
        // Identical to the previous frame — extend its delay instead.
        minX = 0;
        minY = 0;
        maxX = 0;
        maxY = 0;
      }
      x0 = minX;
      y0 = minY;
      w = maxX - minX + 1;
      h = maxY - minY + 1;
    }

    const sub = new Uint8Array(w * h);
    for (let y = 0; y < h; y++) {
      for (let x = 0; x < w; x++) {
        sub[y * w + x] = frame.indexed[(y0 + y) * width + (x0 + x)];
      }
    }

    // Graphic control: no transparency, leave the frame in place.
    push(0x21, 0xf9, 0x04, 0x04);
    u16(frame.delay);
    push(0x00, 0x00);

    push(0x2c);
    u16(x0);
    u16(y0);
    u16(w);
    u16(h);
    push(0x00); // no local table, not interlaced

    const minCodeSize = Math.max(2, tableBits);
    push(minCodeSize);
    push(...lzwEncode(sub, minCodeSize));

    previous = frame.indexed;
  }

  push(0x3b); // trailer
  return Uint8Array.from(bytes);
}
