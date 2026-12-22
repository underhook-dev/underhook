/**
 * Minimal, zero-dependency RFC 1951 (DEFLATE) + RFC 1952 (gzip) decoder in pure ES2017 TypeScript.
 *
 * Uses only `Uint8Array` / `Uint16Array` / `Int32Array` so embedded WASM decompression works
 * identically across Next.js Edge Middleware (where `DecompressionStream` is disallowed by
 * Turbopack's Edge Runtime checker), Cloudflare Workers, Bun, Node, Deno, and browsers.
 */

const CODE_LENGTH_ORDER = new Uint8Array([16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15]);

const LENGTH_BASE = new Uint16Array([
  3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258,
]);

const LENGTH_EXTRA = new Uint8Array([
  0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
]);

const DIST_BASE = new Uint16Array([
  1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
  8193, 12289, 16385, 24577,
]);

const DIST_EXTRA = new Uint8Array([
  0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13,
]);

interface HuffmanTable {
  counts: Uint16Array;
  symbols: Uint16Array;
  maxBits: number;
}

function buildHuffman(lengths: Uint8Array, count: number): HuffmanTable {
  const counts = new Uint16Array(16);
  let maxBits = 0;
  for (let i = 0; i < count; i++) {
    const len = lengths[i];
    if (len > 15) {
      throw new Error(`Invalid Huffman code length: ${len}`);
    }
    if (len > 0) {
      counts[len]++;
      if (len > maxBits) maxBits = len;
    }
  }

  const offsets = new Uint16Array(16);
  let total = 0;
  for (let bits = 1; bits <= 15; bits++) {
    offsets[bits] = total;
    total += counts[bits];
  }

  const symbols = new Uint16Array(total);
  for (let sym = 0; sym < count; sym++) {
    const len = lengths[sym];
    if (len > 0) {
      symbols[offsets[len]++] = sym;
    }
  }

  return { counts, symbols, maxBits };
}

function buildFixedLitLenTable(): HuffmanTable {
  const lengths = new Uint8Array(288);
  lengths.fill(8, 0, 144);
  lengths.fill(9, 144, 256);
  lengths.fill(7, 256, 280);
  lengths.fill(8, 280, 288);
  return buildHuffman(lengths, 288);
}

function buildFixedDistTable(): HuffmanTable {
  const lengths = new Uint8Array(32);
  lengths.fill(5);
  return buildHuffman(lengths, 32);
}

const FIXED_LIT_LEN = buildFixedLitLenTable();
const FIXED_DIST = buildFixedDistTable();

class BitReader {
  private bytePos: number;
  private bitBuf = 0;
  private bitCount = 0;

  constructor(
    private readonly data: Uint8Array,
    startOffset: number,
  ) {
    this.bytePos = startOffset;
  }

  readBits(n: number): number {
    while (this.bitCount < n) {
      if (this.bytePos >= this.data.length) {
        throw new Error("Unexpected end of DEFLATE stream");
      }
      this.bitBuf |= this.data[this.bytePos++] << this.bitCount;
      this.bitCount += 8;
    }
    const value = this.bitBuf & ((1 << n) - 1);
    this.bitBuf >>>= n;
    this.bitCount -= n;
    return value;
  }

  alignToByte(): void {
    const drop = this.bitCount & 7;
    if (drop > 0) {
      this.bitBuf >>>= drop;
      this.bitCount -= drop;
    }
  }

  readAlignedUint16(): number {
    this.alignToByte();
    const lo = this.readBits(8);
    const hi = this.readBits(8);
    return lo | (hi << 8);
  }

  readAlignedBytes(len: number): Uint8Array {
    this.alignToByte();
    // Rewind any buffered whole bytes back into bytePos.
    const bufferedBytes = this.bitCount >>> 3;
    this.bytePos -= bufferedBytes;
    this.bitBuf = 0;
    this.bitCount = 0;
    if (this.bytePos + len > this.data.length) {
      throw new Error("Unexpected end of stored DEFLATE block");
    }
    const slice = this.data.subarray(this.bytePos, this.bytePos + len);
    this.bytePos += len;
    return slice;
  }

  decodeSymbol(table: HuffmanTable): number {
    let code = 0;
    let first = 0;
    let index = 0;
    for (let len = 1; len <= table.maxBits; len++) {
      code |= this.readBits(1);
      const count = table.counts[len];
      if (code - count < first) {
        return table.symbols[index + (code - first)];
      }
      index += count;
      first = (first + count) << 1;
      code <<= 1;
    }
    throw new Error("Invalid Huffman code in DEFLATE stream");
  }
}

function inflateRaw(data: Uint8Array, startOffset: number, sizeHint: number): Uint8Array {
  const reader = new BitReader(data, startOffset);
  let out = new Uint8Array(Math.max(sizeHint, 1024));
  let outPos = 0;

  const ensureCapacity = (extra: number): void => {
    const needed = outPos + extra;
    if (needed <= out.length) return;
    let nextLen = out.length * 2;
    while (nextLen < needed) {
      nextLen *= 2;
    }
    const grown = new Uint8Array(nextLen);
    grown.set(out.subarray(0, outPos));
    out = grown;
  };

  let isFinal = 0;
  while (isFinal === 0) {
    isFinal = reader.readBits(1);
    const blockType = reader.readBits(2);

    if (blockType === 0) {
      const len = reader.readAlignedUint16();
      const nlen = reader.readAlignedUint16();
      if ((len ^ nlen) !== 0xffff) {
        throw new Error("Corrupted stored DEFLATE block length");
      }
      const raw = reader.readAlignedBytes(len);
      ensureCapacity(len);
      out.set(raw, outPos);
      outPos += len;
      continue;
    }

    let litLenTable: HuffmanTable;
    let distTable: HuffmanTable;
    if (blockType === 1) {
      litLenTable = FIXED_LIT_LEN;
      distTable = FIXED_DIST;
    } else if (blockType === 2) {
      const hlit = reader.readBits(5) + 257;
      const hdist = reader.readBits(5) + 1;
      const hclen = reader.readBits(4) + 4;

      const codeLengths = new Uint8Array(19);
      for (let i = 0; i < hclen; i++) {
        codeLengths[CODE_LENGTH_ORDER[i]] = reader.readBits(3);
      }
      const codeLenTable = buildHuffman(codeLengths, 19);

      const allLengths = new Uint8Array(hlit + hdist);
      let idx = 0;
      while (idx < hlit + hdist) {
        const sym = reader.decodeSymbol(codeLenTable);
        if (sym < 16) {
          allLengths[idx++] = sym;
        } else if (sym === 16) {
          if (idx === 0) {
            throw new Error("Invalid repeat code in dynamic Huffman table");
          }
          const repeat = reader.readBits(2) + 3;
          const prev = allLengths[idx - 1];
          for (let r = 0; r < repeat; r++) {
            allLengths[idx++] = prev;
          }
        } else if (sym === 17) {
          const repeat = reader.readBits(3) + 3;
          idx += repeat;
        } else if (sym === 18) {
          const repeat = reader.readBits(7) + 11;
          idx += repeat;
        } else {
          throw new Error(`Invalid code-length symbol: ${sym}`);
        }
      }

      litLenTable = buildHuffman(allLengths.subarray(0, hlit), hlit);
      distTable = buildHuffman(allLengths.subarray(hlit, hlit + hdist), hdist);
    } else {
      throw new Error(`Invalid DEFLATE block type: ${blockType}`);
    }

    while (true) {
      const sym = reader.decodeSymbol(litLenTable);
      if (sym < 256) {
        ensureCapacity(1);
        out[outPos++] = sym;
      } else if (sym === 256) {
        break;
      } else {
        const lenIdx = sym - 257;
        if (lenIdx < 0 || lenIdx >= LENGTH_BASE.length) {
          throw new Error(`Invalid DEFLATE length symbol: ${sym}`);
        }
        const length = LENGTH_BASE[lenIdx] + (LENGTH_EXTRA[lenIdx] > 0 ? reader.readBits(LENGTH_EXTRA[lenIdx]) : 0);
        const distSym = reader.decodeSymbol(distTable);
        if (distSym >= DIST_BASE.length) {
          throw new Error(`Invalid DEFLATE distance symbol: ${distSym}`);
        }
        const dist = DIST_BASE[distSym] + (DIST_EXTRA[distSym] > 0 ? reader.readBits(DIST_EXTRA[distSym]) : 0);
        if (dist > outPos) {
          throw new Error("DEFLATE back-reference exceeds output buffer");
        }
        ensureCapacity(length);
        // Copy byte-by-byte to support overlapping RLE back-references (dist < length).
        for (let i = 0; i < length; i++) {
          out[outPos] = out[outPos - dist];
          outPos++;
        }
      }
    }
  }

  return out.subarray(0, outPos);
}

/** Decompress a single-member RFC 1952 gzip buffer into raw bytes. */
export function gunzipSync(gzipped: Uint8Array): Uint8Array {
  if (gzipped.length < 18 || gzipped[0] !== 0x1f || gzipped[1] !== 0x8b) {
    throw new Error("Invalid gzip magic header");
  }
  if (gzipped[2] !== 8) {
    throw new Error(`Unsupported gzip compression method: ${gzipped[2]}`);
  }

  const flags = gzipped[3];
  let offset = 10;

  // FEXTRA
  if ((flags & 0x04) !== 0) {
    const xlen = gzipped[offset] | (gzipped[offset + 1] << 8);
    offset += 2 + xlen;
  }
  // FNAME
  if ((flags & 0x08) !== 0) {
    while (offset < gzipped.length && gzipped[offset] !== 0) offset++;
    offset++;
  }
  // FCOMMENT
  if ((flags & 0x10) !== 0) {
    while (offset < gzipped.length && gzipped[offset] !== 0) offset++;
    offset++;
  }
  // FHCRC
  if ((flags & 0x02) !== 0) {
    offset += 2;
  }
  if (offset >= gzipped.length - 8) {
    throw new Error("Truncated gzip header");
  }

  const isize =
    (gzipped[gzipped.length - 4] |
      (gzipped[gzipped.length - 3] << 8) |
      (gzipped[gzipped.length - 2] << 16) |
      (gzipped[gzipped.length - 1] << 24)) >>>
    0;
  // Cap initial allocation hint at 8 MiB to avoid bogus allocation on malformed streams.
  const sizeHint = Math.min(isize, 8 * 1024 * 1024);
  const inflated = inflateRaw(gzipped, offset, sizeHint);

  if (inflated.byteLength >>> 0 !== isize) {
    throw new Error(`Gzip ISIZE mismatch: expected ${isize}, got ${inflated.byteLength}`);
  }
  return inflated;
}
