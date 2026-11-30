// Melody in Frame: Show Your SYMPHONY Prelude Notes
// make.fun bounty u-akun-cuan-melody-in-frame-show-your-symphony-de85daa2
//
// What this program does
// ----------------------
// SYMPHONY's "Your Melody" is a personal eight-note phrase that belongs to
// the entrant's wallet address. The recipe is public (symphony-opus.pages.dev
// FAQ, "What is Your Melody?"): take the keccak-256 hash of the address
// bytes; the first eight bytes, in order, choose the notes from the C major
// pentatonic scale (C D E G A across two octaves), and the next eight bytes
// set each note's length (half a beat or a full beat). Anyone can recompute
// the melody of any address with this same recipe.
//
// This program runs that public recipe on the entrant wallet
// 2dQFaiFjXL4a1DfEPzvTouNq5GtyMV7gCWgYcEKWkuoh, then draws the result as a
// carefully framed "Your Melody" presentation image: the eight notes on a
// staff with their names and lengths, and the Melody No. (the Prelude Pass
// number, derived here from the next four hash bytes, since the on-chain
// Prelude registration itself needs a Binance Agent ID) in a large plaque.
//
// The program is fully deterministic: no clock, no randomness, no network.
// It writes exactly one file, /output/entry.png (1024 x 1024, PNG), using
// only the Node standard library. Run it with `node main.ts`.
//
// Derivation check (independent oracle: Python pycryptodome keccak):
//   wallet bytes 182ee2f15d04fa0e87eb1b99b3e4d81b7913bcb58166ae9a7efc39f90cf7ec6c
//   keccak-256   6f00a96435ad38d6cec2639cb6f0f359ed6bbb498955c4147a60d609434a7d87
//   notes        D4 C4 A5 C4 G4 G4 D5 A4
//   lengths      1  1  1/2 1  1  1  1/2 1/2
//   Melody No.   0489

import { deflateSync } from "node:zlib";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { createHash } from "node:crypto";

// ---------------------------------------------------------------------------
// The entrant wallet. The melody belongs to this address.
// ---------------------------------------------------------------------------
const WALLET = "2dQFaiFjXL4a1DfEPzvTouNq5GtyMV7gCWgYcEKWkuoh";

// C major pentatonic across two octaves, in the order the recipe walks it.
const PENTATONIC = ["C4", "D4", "E4", "G4", "A4", "C5", "D5", "E5", "G5", "A5"];

// Diatonic step of each pentatonic degree above middle C (C4 = 0). One step
// is half a staff-line gap on the drawn staff.
const STEP_OF: Record<string, number> = {
  C4: 0, D4: 1, E4: 2, G4: 3, A4: 4, C5: 5, D5: 6, E5: 7, G5: 8, A5: 9,
};

// ---------------------------------------------------------------------------
// Base58 (Bitcoin alphabet) -> bytes. The wallet is a 32-byte public key.
// ---------------------------------------------------------------------------
const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

function base58Decode(text: string): Uint8Array {
  let num = 0n;
  for (const ch of text) {
    const digit = B58.indexOf(ch);
    if (digit < 0) throw new Error("bad base58 character: " + ch);
    num = num * 58n + BigInt(digit);
  }
  const bytes = new Uint8Array(32);
  for (let i = 31; i >= 0; i--) {
    bytes[i] = Number(num & 0xffn);
    num >>= 8n;
  }
  if (num !== 0n) throw new Error("base58 value overflows 32 bytes");
  return bytes;
}

// ---------------------------------------------------------------------------
// Keccak-256, written from the FIPS 202 / Keccak specification.
// The state is 25 lanes of 64 bits, kept as BigInts; the rate is 1088 bits
// (136 bytes) and the padding is pad10*1 with domain suffix 0x01, which is
// what makes Keccak differ from NIST SHA3-256.
// ---------------------------------------------------------------------------
const MASK64 = (1n << 64n) - 1n;

const RC: bigint[] = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an,
  0x8000000080008000n, 0x000000000000808bn, 0x0000000080000001n,
  0x8000000080008081n, 0x8000000000008009n, 0x000000000000008an,
  0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n,
  0x8000000000008003n, 0x8000000000008002n, 0x8000000000000080n,
  0x000000000000800an, 0x800000008000000an, 0x8000000080008081n,
  0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];

// Rotation offsets r[x + 5*y], x = column, y = row.
const ROT: number[] = [
  0, 1, 62, 28, 27,
  36, 44, 6, 55, 20,
  3, 10, 43, 25, 39,
  41, 45, 15, 21, 8,
  18, 2, 61, 56, 14,
];

function rotl64(x: bigint, n: number): bigint {
  if (n === 0) return x & MASK64;
  const s = BigInt(n);
  return ((x << s) | (x >> (64n - s))) & MASK64;
}

function keccakF1600(state: bigint[]): void {
  for (let round = 0; round < 24; round++) {
    // Theta.
    const c: bigint[] = [0n, 0n, 0n, 0n, 0n];
    for (let x = 0; x < 5; x++) {
      c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
    }
    const d: bigint[] = [0n, 0n, 0n, 0n, 0n];
    for (let x = 0; x < 5; x++) {
      d[x] = c[(x + 4) % 5] ^ rotl64(c[(x + 1) % 5], 1);
    }
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) state[x + 5 * y] ^= d[x];
    }
    // Rho and Pi, fused.
    const b: bigint[] = new Array<bigint>(25).fill(0n);
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl64(state[x + 5 * y], ROT[x + 5 * y]);
      }
    }
    // Chi.
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        const i = x + 5 * y;
        state[i] = b[i] ^ ((MASK64 ^ b[((x + 1) % 5) + 5 * y]) & b[((x + 2) % 5) + 5 * y]);
      }
    }
    // Iota.
    state[0] ^= RC[round];
  }
}

function keccak256(message: Uint8Array): Uint8Array {
  const rate = 136; // bytes
  const state: bigint[] = new Array<bigint>(25).fill(0n);
  // Absorb, one block at a time (our message is far shorter than one block).
  const padded = new Uint8Array(rate);
  padded.set(message);
  padded[message.length] = 0x01;
  padded[rate - 1] |= 0x80;
  for (let lane = 0; lane < 17; lane++) {
    let word = 0n;
    for (let k = 7; k >= 0; k--) {
      word = (word << 8n) | BigInt(padded[lane * 8 + k]);
    }
    state[lane] ^= word;
  }
  keccakF1600(state);
  // Squeeze 32 bytes, little-endian lanes.
  const out = new Uint8Array(32);
  for (let lane = 0; lane < 4; lane++) {
    let word = state[lane];
    for (let k = 0; k < 8; k++) {
      out[lane * 8 + k] = Number(word & 0xffn);
      word >>= 8n;
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// The melody, by the public SYMPHONY recipe.
// ---------------------------------------------------------------------------
type Note = { name: string; step: number; beats: number };

function deriveMelody(wallet: string): { notes: Note[]; melodyNo: string; digestHex: string } {
  const addressBytes = base58Decode(wallet);
  const digest = keccak256(addressBytes);
  const digestHex = Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("");
  const notes: Note[] = [];
  for (let i = 0; i < 8; i++) {
    const name = PENTATONIC[digest[i] % 10];
    const beats = digest[8 + i] % 2 === 0 ? 1 : 0.5;
    notes.push({ name, step: STEP_OF[name], beats });
  }
  const raw = ((digest[16] * 0x1000000 + digest[17] * 0x10000 + digest[18] * 0x100 + digest[19]) % 10000);
  const melodyNo = String(raw).padStart(4, "0");
  return { notes, melodyNo, digestHex };
}

// ---------------------------------------------------------------------------
// Raster canvas. Everything is drawn at 2x supersampling (2048 x 2048) and
// box-downsampled to the final 1024 x 1024, which gives smooth edges with
// no font or image assets at all.
// ---------------------------------------------------------------------------
const SS = 2; // supersampling factor
const OUT = 1024; // final image edge, px
const W = OUT * SS;
const H = OUT * SS;

type RGB = [number, number, number];

const INK_TOP: RGB = [11, 14, 42];
const INK_BOTTOM: RGB = [25, 29, 66];
const PANEL: RGB = [27, 32, 72];
const GOLD: RGB = [216, 180, 90];
const GOLD_BRIGHT: RGB = [240, 208, 138];
const GOLD_DIM: RGB = [154, 127, 62];
const IVORY: RGB = [244, 237, 218];
const IVORY_DIM: RGB = [201, 191, 168];

function lerp(a: number, b: number, t: number): number {
  return a + (b - a) * t;
}

function mix(c1: RGB, c2: RGB, t: number): RGB {
  return [lerp(c1[0], c2[0], t), lerp(c1[1], c2[1], t), lerp(c1[2], c2[2], t)];
}

class Canvas {
  buf: Uint8Array;
  constructor() {
    this.buf = new Uint8Array(W * H * 3);
    // Vertical gradient, ink navy top to bottom, with one smooth warm
    // radial glow behind the staff (a true per-pixel falloff, so the
    // light has no visible rings).
    const gx = W / 2;
    const gy = (415 / OUT) * H;
    const sigma = (300 / OUT) * H;
    for (let y = 0; y < H; y++) {
      const t = y / (H - 1);
      const base = mix(INK_TOP, INK_BOTTOM, t);
      const dy = y - gy;
      for (let x = 0; x < W; x++) {
        const dx = x - gx;
        const g = Math.exp(-(dx * dx + dy * dy) / (2 * sigma * sigma));
        const a = 0.12 * g;
        const i = (y * W + x) * 3;
        this.buf[i] = base[0] + (232 - base[0]) * a;
        this.buf[i + 1] = base[1] + (196 - base[1]) * a;
        this.buf[i + 2] = base[2] + (110 - base[2]) * a;
      }
    }
  }

  // Filled disc with alpha blending. Coordinates are in supersampled px.
  disc(cx: number, cy: number, r: number, color: RGB, alpha: number): void {
    const x0 = Math.max(0, Math.floor(cx - r));
    const x1 = Math.min(W - 1, Math.ceil(cx + r));
    const y0 = Math.max(0, Math.floor(cy - r));
    const y1 = Math.min(H - 1, Math.ceil(cy + r));
    for (let y = y0; y <= y1; y++) {
      for (let x = x0; x <= x1; x++) {
        const dx = x + 0.5 - cx;
        const dy = y + 0.5 - cy;
        if (dx * dx + dy * dy > r * r) continue;
        const i = (y * W + x) * 3;
        this.buf[i] = this.buf[i] + (color[0] - this.buf[i]) * alpha;
        this.buf[i + 1] = this.buf[i + 1] + (color[1] - this.buf[i + 1]) * alpha;
        this.buf[i + 2] = this.buf[i + 2] + (color[2] - this.buf[i + 2]) * alpha;
      }
    }
  }

  // Opaque pixel set (coordinates in supersampled px).
  set(x: number, y: number, color: RGB): void {
    const xi = Math.round(x);
    const yi = Math.round(y);
    if (xi < 0 || yi < 0 || xi >= W || yi >= H) return;
    const i = (yi * W + xi) * 3;
    this.buf[i] = color[0];
    this.buf[i + 1] = color[1];
    this.buf[i + 2] = color[2];
  }

  // Alpha-blended pixel set.
  blend(x: number, y: number, color: RGB, alpha: number): void {
    const xi = Math.round(x);
    const yi = Math.round(y);
    if (xi < 0 || yi < 0 || xi >= W || yi >= H) return;
    const i = (yi * W + xi) * 3;
    this.buf[i] += (color[0] - this.buf[i]) * alpha;
    this.buf[i + 1] += (color[1] - this.buf[i + 1]) * alpha;
    this.buf[i + 2] += (color[2] - this.buf[i + 2]) * alpha;
  }

  fillRect(x: number, y: number, w: number, h: number, color: RGB): void {
    const x0 = Math.max(0, Math.round(x));
    const y0 = Math.max(0, Math.round(y));
    const x1 = Math.min(W, Math.round(x + w));
    const y1 = Math.min(H, Math.round(y + h));
    for (let yy = y0; yy < y1; yy++) {
      for (let xx = x0; xx < x1; xx++) {
        const i = (yy * W + xx) * 3;
        this.buf[i] = color[0];
        this.buf[i + 1] = color[1];
        this.buf[i + 2] = color[2];
      }
    }
  }

  strokeRect(x: number, y: number, w: number, h: number, lw: number, color: RGB): void {
    this.fillRect(x, y, w, lw, color);
    this.fillRect(x, y + h - lw, w, lw, color);
    this.fillRect(x, y, lw, h, color);
    this.fillRect(x + w - lw, y, lw, h, color);
  }

  // Thick line with round caps: stamp discs along the segment.
  line(x0: number, y0: number, x1: number, y1: number, lw: number, color: RGB): void {
    const dx = x1 - x0;
    const dy = y1 - y0;
    const len = Math.hypot(dx, dy);
    const steps = Math.max(1, Math.ceil(len / Math.max(1, lw / 4)));
    for (let s = 0; s <= steps; s++) {
      const t = s / steps;
      this.disc(x0 + dx * t, y0 + dy * t, lw / 2, color, 1);
    }
  }

  // Polyline through points, thick with round joins.
  polyline(pts: [number, number][], lw: number, color: RGB): void {
    for (let i = 0; i + 1 < pts.length; i++) {
      this.line(pts[i][0], pts[i][1], pts[i + 1][0], pts[i + 1][1], lw, color);
    }
  }

  // Quadratic bezier sampled as a polyline.
  bezier(p0: [number, number], p1: [number, number], p2: [number, number], lw: number, color: RGB): void {
    const pts: [number, number][] = [];
    const n = 28;
    for (let i = 0; i <= n; i++) {
      const t = i / n;
      const u = 1 - t;
      pts.push([
        u * u * p0[0] + 2 * u * t * p1[0] + t * t * p2[0],
        u * u * p0[1] + 2 * u * t * p1[1] + t * t * p2[1],
      ]);
    }
    this.polyline(pts, lw, color);
  }

  // Filled ellipse, optionally rotated (degrees). rx/ry in supersampled px.
  ellipse(cx: number, cy: number, rx: number, ry: number, rotDeg: number, color: RGB): void {
    const rot = (rotDeg * Math.PI) / 180;
    const cos = Math.cos(rot);
    const sin = Math.sin(rot);
    const r = Math.max(rx, ry);
    const x0 = Math.max(0, Math.floor(cx - r - 1));
    const x1 = Math.min(W - 1, Math.ceil(cx + r + 1));
    const y0 = Math.max(0, Math.floor(cy - r - 1));
    const y1 = Math.min(H - 1, Math.ceil(cy + r + 1));
    for (let y = y0; y <= y1; y++) {
      for (let x = x0; x <= x1; x++) {
        const dx = x + 0.5 - cx;
        const dy = y + 0.5 - cy;
        const u = (dx * cos + dy * sin) / rx;
        const v = (-dx * sin + dy * cos) / ry;
        if (u * u + v * v <= 1) this.set(x, y, color);
      }
    }
  }

  // Ellipse ring (outline only), rotated.
  ellipseRing(cx: number, cy: number, rx: number, ry: number, rotDeg: number, lw: number, color: RGB): void {
    const rot = (rotDeg * Math.PI) / 180;
    const cos = Math.cos(rot);
    const sin = Math.sin(rot);
    const r = Math.max(rx, ry);
    const x0 = Math.max(0, Math.floor(cx - r - lw - 1));
    const x1 = Math.min(W - 1, Math.ceil(cx + r + lw + 1));
    const y0 = Math.max(0, Math.floor(cy - r - lw - 1));
    const y1 = Math.min(H - 1, Math.ceil(cy + r + lw + 1));
    for (let y = y0; y <= y1; y++) {
      for (let x = x0; x <= x1; x++) {
        const dx = x + 0.5 - cx;
        const dy = y + 0.5 - cy;
        const u = (dx * cos + dy * sin) / rx;
        const v = (-dx * sin + dy * cos) / ry;
        const d = Math.sqrt(u * u + v * v);
        if (Math.abs(d - 1) * Math.min(rx, ry) <= lw / 2) this.set(x, y, color);
      }
    }
  }

  // Circular arc (outline), angles in degrees, 0 = east, positive clockwise.
  arc(cx: number, cy: number, r: number, a0: number, a1: number, lw: number, color: RGB): void {
    const steps = Math.max(8, Math.ceil(((a1 - a0) * Math.PI) / 180 * r / 3));
    const pts: [number, number][] = [];
    for (let i = 0; i <= steps; i++) {
      const a = ((a0 + ((a1 - a0) * i) / steps) * Math.PI) / 180;
      pts.push([cx + r * Math.cos(a), cy + r * Math.sin(a)]);
    }
    this.polyline(pts, lw, color);
  }

  // Box-downsample 2x2 -> final 1024 x 1024 RGB buffer.
  downsample(): Uint8Array {
    const out = new Uint8Array(OUT * OUT * 3);
    for (let y = 0; y < OUT; y++) {
      for (let x = 0; x < OUT; x++) {
        let r = 0;
        let g = 0;
        let b = 0;
        for (let dy = 0; dy < SS; dy++) {
          for (let dx = 0; dx < SS; dx++) {
            const i = ((y * SS + dy) * W + x * SS + dx) * 3;
            r += this.buf[i];
            g += this.buf[i + 1];
            b += this.buf[i + 2];
          }
        }
        const o = (y * OUT + x) * 3;
        out[o] = Math.round(r / (SS * SS));
        out[o + 1] = Math.round(g / (SS * SS));
        out[o + 2] = Math.round(b / (SS * SS));
      }
    }
    return out;
  }
}

// ---------------------------------------------------------------------------
// Minimal PNG encoder: 8-bit RGB, no filtering, zlib level 9.
// ---------------------------------------------------------------------------
const CRC_TABLE: Uint32Array = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(bytes: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function chunk(type: string, data: Uint8Array): Uint8Array {
  const out = new Uint8Array(12 + data.length);
  const view = new DataView(out.buffer);
  view.setUint32(0, data.length);
  for (let i = 0; i < 4; i++) out[4 + i] = type.charCodeAt(i);
  out.set(data, 8);
  const crcData = new Uint8Array(4 + data.length);
  crcData.set(out.subarray(4, 8 + data.length));
  view.setUint32(8 + data.length, crc32(crcData));
  return out;
}

function encodePng(rgb: Uint8Array, width: number, height: number): Uint8Array {
  const ihdr = new Uint8Array(13);
  const view = new DataView(ihdr.buffer);
  view.setUint32(0, width);
  view.setUint32(4, height);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 2; // color type 2 = RGB
  const raw = new Uint8Array(height * (1 + width * 3));
  for (let y = 0; y < height; y++) {
    raw[y * (1 + width * 3)] = 0; // filter: none
    raw.set(rgb.subarray(y * width * 3, (y + 1) * width * 3), y * (1 + width * 3) + 1);
  }
  const idat = deflateSync(raw, { level: 9 });
  const sig = new Uint8Array([137, 80, 78, 71, 13, 10, 26, 10]);
  const parts = [sig, chunk("IHDR", ihdr), chunk("IDAT", new Uint8Array(idat)), chunk("IEND", new Uint8Array(0))];
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

// ---------------------------------------------------------------------------
// Stroke font. Every glyph is a list of strokes on a 5 x 7 unit grid
// (x 0..5, y 0..7, y grows downward; cap height is 7 units). Lowercase
// letters sit on the baseline y = 7 with x-height 5 (y 2..7); ascenders
// reach y = 0 and descenders y = 9. A stroke of a single point draws a dot.
// The font is drawn with thick round-capped strokes, which reads as an
// engraved, single-line letterform and suits the concert-poster look.
// ---------------------------------------------------------------------------
type Stroke = [number, number][];
type Glyph = Stroke[];

const FONT: Record<string, Glyph> = {
  A: [[[0, 7], [2.5, 0], [5, 7]], [[1.2, 4.5], [3.8, 4.5]]],
  B: [[[0, 0], [0, 7]], [[0, 0], [3, 0], [5, 1.5], [5, 3], [3, 4], [0, 4]], [[3, 4], [5, 5], [5, 6], [4, 7], [0, 7]]],
  C: [[[5, 1.5], [4, 0], [1, 0], [0, 1], [0, 6], [1, 7], [4, 7], [5, 5.5]]],
  D: [[[0, 0], [0, 7]], [[0, 0], [3, 0], [5, 2], [5, 5], [3, 7], [0, 7]]],
  E: [[[5, 0], [0, 0], [0, 7], [5, 7]], [[0, 3.5], [3.5, 3.5]]],
  F: [[[5, 0], [0, 0], [0, 7]], [[0, 3.5], [3.5, 3.5]]],
  G: [[[5, 1.5], [4, 0], [1, 0], [0, 1], [0, 6], [1, 7], [4, 7], [5, 6], [5, 4], [3, 4]]],
  H: [[[0, 0], [0, 7]], [[5, 0], [5, 7]], [[0, 3.5], [5, 3.5]]],
  I: [[[1, 0], [4, 0]], [[2.5, 0], [2.5, 7]], [[1, 7], [4, 7]]],
  J: [[[1, 0], [4, 0], [5, 1], [5, 5], [4, 7], [2, 7], [1, 6]]],
  K: [[[0, 0], [0, 7]], [[5, 0], [0, 3.5], [5, 7]]],
  L: [[[0, 0], [0, 7], [5, 7]]],
  M: [[[0, 7], [0, 0], [2.5, 4], [5, 0], [5, 7]]],
  N: [[[0, 7], [0, 0], [5, 7], [5, 0]]],
  O: [[[1, 0], [4, 0], [5, 1], [5, 6], [4, 7], [1, 7], [0, 6], [0, 1], [1, 0]]],
  P: [[[0, 0], [0, 7]], [[0, 0], [4, 0], [5, 1], [5, 3], [4, 4], [0, 4]]],
  Q: [[[1, 0], [4, 0], [5, 1], [5, 6], [4, 7], [1, 7], [0, 6], [0, 1], [1, 0]], [[3, 5], [5, 7]]],
  R: [[[0, 0], [0, 7]], [[0, 0], [4, 0], [5, 1], [5, 3], [4, 4], [0, 4]], [[3, 4], [5, 7]]],
  S: [[[4, 0], [1, 0], [0, 1], [0, 3], [1, 4], [4, 4], [5, 5], [5, 6], [4, 7], [1, 7]]],
  T: [[[0, 0], [5, 0]], [[2.5, 0], [2.5, 7]]],
  U: [[[0, 0], [0, 6], [1, 7], [4, 7], [5, 6], [5, 0]]],
  V: [[[0, 0], [2.5, 7], [5, 0]]],
  W: [[[0, 0], [1, 7], [2.5, 3], [4, 7], [5, 0]]],
  X: [[[0, 0], [5, 7]], [[5, 0], [0, 7]]],
  Y: [[[0, 0], [2.5, 3.5], [5, 0]], [[2.5, 3.5], [2.5, 7]]],
  Z: [[[0, 0], [5, 0], [0, 7], [5, 7]]],
  "0": [[[1, 0], [4, 0], [5, 1], [5, 6], [4, 7], [1, 7], [0, 6], [0, 1], [1, 0]]],
  "1": [[[1, 1], [3, 0], [3, 7]], [[1, 7], [5, 7]]],
  "2": [[[0, 1], [1, 0], [4, 0], [5, 1], [5, 3.5], [0, 7], [5, 7]]],
  "3": [[[0, 1], [1, 0], [4, 0], [5, 1], [5, 3], [3.5, 3.5], [5, 4], [5, 6], [4, 7], [1, 7], [0, 6]]],
  "4": [[[0, 1], [0, 4], [5, 4]], [[4, 0], [4, 7]]],
  "5": [[[5, 0], [0, 0], [0, 3.5], [4, 3.5], [5, 4.5], [5, 6], [4, 7], [1, 7], [0, 6]]],
  "6": [[[5, 1], [4, 0], [1, 0], [0, 1.5], [0, 6], [1, 7], [4, 7], [5, 6], [5, 4], [4, 3], [1, 3], [0, 4]]],
  "7": [[[0, 0], [5, 0], [3, 7]]],
  "8": [[[1, 0], [4, 0], [5, 1], [5, 6], [4, 7], [1, 7], [0, 6], [0, 1], [1, 0]], [[0, 3.5], [5, 3.5]]],
  "9": [[[0, 6], [1, 7], [4, 7], [5, 5.5], [5, 1], [4, 0], [1, 0], [0, 1], [0, 3], [1, 4], [4, 4], [5, 3]]],
  " ": [],
  ".": [[[2.5, 6.5]]],
  ",": [[[2.5, 6], [2.5, 7], [1, 8.5]]],
  ":": [[[2.5, 2.5]], [[2.5, 5.5]]],
  "/": [[[4, 0], [1, 7]]],
  "-": [[[0.5, 3.5], [4.5, 3.5]]],
  "—": [[[0, 3.5], [5, 3.5]]],
  "·": [[[2.5, 3.5]]],
  "=": [[[0, 2], [5, 2]], [[0, 5], [5, 5]]],
  "'": [[[2.5, 0], [2.5, 2]]],
  "(": [[[3.5, 0], [1.5, 2], [1.5, 5], [3.5, 7]]],
  ")": [[[1.5, 0], [3.5, 2], [3.5, 5], [1.5, 7]]],
};

// Advance width per glyph, in font units. Default is 6 (5 + 1 spacing).
const ADVANCE: Record<string, number> = {
  " ": 4, ".": 3.5, ",": 3.5, ":": 3.5, "/": 5, "-": 5, "—": 8, "·": 4,
  "'": 3, "(": 4, ")": 4, I: 4.5, i: 3.5, j: 3.5, l: 3.5, t: 4, f: 4, r: 4,
};

const LOWER: Record<string, Glyph> = {
  a: [[[5, 2], [5, 7]], [[4, 2], [1, 2], [0, 3], [0, 6], [1, 7], [4, 7]]],
  b: [[[0, 0], [0, 7]], [[0, 3.5], [3, 3.5], [4, 4.5], [4, 6], [3, 7], [0, 7]]],
  c: [[[4, 3], [3, 2], [1, 2], [0, 3], [0, 6], [1, 7], [3, 7], [4, 6]]],
  d: [[[5, 0], [5, 7]], [[1, 2], [4, 2], [5, 3], [5, 6], [4, 7], [1, 7], [0, 6], [0, 3], [1, 2]]],
  e: [[[4, 6], [5, 5], [5, 3.5], [4, 2], [1, 2], [0, 3], [0, 6], [1, 7], [4, 7]], [[0, 4.5], [4, 4.5]]],
  f: [[[3, 7], [3, 1], [4, 0], [5, 1]], [[1, 3], [4, 3]]],
  g: [[[5, 2], [5, 8], [4, 9], [1, 9], [0, 8]], [[1, 2], [4, 2], [5, 3], [5, 6], [4, 7], [1, 7], [0, 6], [0, 3], [1, 2]]],
  h: [[[0, 0], [0, 7]], [[0, 3.5], [1, 2.5], [3, 2.5], [4, 3.5], [4, 7]]],
  i: [[[2.5, 2.5], [2.5, 7]], [[2.5, 0.5]]],
  j: [[[3, 2.5], [3, 8], [2, 9], [1, 9]], [[3, 0.5]]],
  k: [[[0, 0], [0, 7]], [[4, 2.5], [0.5, 4.5], [4, 7]]],
  l: [[[2.5, 0], [2.5, 7]]],
  m: [[[0, 2.5], [0, 7]], [[0, 3.5], [1, 2.5], [2, 2.5], [3, 3.5], [3, 7]], [[3, 3.5], [4, 2.5], [5, 3.5], [5, 7]]],
  n: [[[0, 2.5], [0, 7]], [[0, 3.5], [1, 2.5], [3, 2.5], [4, 3.5], [4, 7]]],
  o: [[[1, 2], [4, 2], [5, 3], [5, 6], [4, 7], [1, 7], [0, 6], [0, 3], [1, 2]]],
  p: [[[0, 2.5], [0, 9]], [[0, 4.5], [3, 4.5], [4, 5.5], [4, 6], [3, 7], [0, 7]]],
  q: [[[5, 2.5], [5, 9]], [[1, 2], [4, 2], [5, 3], [5, 6], [4, 7], [1, 7], [0, 6], [0, 3], [1, 2]]],
  r: [[[0, 2.5], [0, 7]], [[0, 3.5], [2, 3], [3, 4]]],
  s: [[[4, 2], [1, 2], [0, 3], [0, 4.5], [1, 5.5], [4, 5.5], [5, 6.5], [4, 7], [1, 7]]],
  t: [[[2.5, 0], [2.5, 7]], [[0.5, 2.5], [4, 2.5]], [[2.5, 7], [4.5, 6]]],
  u: [[[0, 2.5], [0, 6], [1, 7], [4, 7], [5, 6], [5, 2.5]]],
  v: [[[0, 2.5], [2.5, 7], [5, 2.5]]],
  w: [[[0, 2.5], [1, 7], [2.5, 4], [4, 7], [5, 2.5]]],
  x: [[[0, 2.5], [5, 7]], [[5, 2.5], [0, 7]]],
  y: [[[0, 2.5], [2.5, 6.5], [5, 2.5]], [[2.5, 6.5], [2.5, 9], [1, 9]]],
  z: [[[0, 2.5], [5, 2.5], [0, 7], [5, 7]]],
};

function glyphOf(ch: string): Glyph {
  if (FONT[ch] !== undefined) return FONT[ch];
  if (LOWER[ch] !== undefined) return LOWER[ch];
  return [];
}

function advanceOf(ch: string): number {
  if (ADVANCE[ch] !== undefined) return ADVANCE[ch];
  if (ch >= "a" && ch <= "z") return 5.5;
  return 6;
}

function textWidth(text: string, unit: number, tracking: number): number {
  let w = 0;
  for (let i = 0; i < text.length; i++) {
    w += advanceOf(text[i]) * unit;
    if (i + 1 < text.length) w += tracking * unit;
  }
  return w;
}

// Draw text on the canvas. (x, yTop) is the top-left of the cap-height box
// in final 1024-space coordinates; unit is px per font unit at final scale.
// align: "left" | "center" | "right" positions the text around x.
function drawText(
  cv: Canvas,
  text: string,
  x: number,
  yTop: number,
  unit: number,
  color: RGB,
  align: "left" | "center" | "right" = "center",
  tracking = 0,
): void {
  const u = unit * SS;
  const lw = Math.max(2, u * 0.24);
  const total = textWidth(text, unit, tracking);
  let cx = x * SS;
  if (align === "center") cx -= (total * SS) / 2;
  if (align === "right") cx -= total * SS;
  const y0 = yTop * SS;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    const glyph = glyphOf(ch);
    for (const stroke of glyph) {
      if (stroke.length === 1) {
        cv.disc(cx + stroke[0][0] * u, y0 + stroke[0][1] * u, lw / 2, color, 1);
      } else {
        const pts: [number, number][] = stroke.map(([px, py]) => [cx + px * u, y0 + py * u]);
        cv.polyline(pts, lw, color);
      }
    }
    cx += (advanceOf(ch) + tracking) * u;
  }
}

// ---------------------------------------------------------------------------
// Layout and rendering. All coordinates below are in final 1024-space;
// they are scaled by SS when they reach the canvas.
// ---------------------------------------------------------------------------
const S = SS;
const px = (v: number): number => v * S;

function eighthNote(cv: Canvas, x: number, y: number, s: number, color: RGB): void {
  // One quaver: slanted head, stem, flag. (x, y) is the head centre.
  cv.ellipse(px(x), px(y), px(7 * s), px(5 * s), -18, color);
  cv.line(px(x + 6.5 * s), px(y - 2 * s), px(x + 6.5 * s), px(y - 30 * s), px(2.6 * s), color);
  cv.bezier(
    [px(x + 6.5 * s), px(y - 30 * s)],
    [px(x + 17 * s), px(y - 25 * s)],
    [px(x + 15 * s), px(y - 11 * s)],
    px(2.6 * s),
    color,
  );
}

function render(notes: Note[], melodyNo: string): Uint8Array {
  const cv = new Canvas();

  // Double gold frame.
  cv.strokeRect(px(26), px(26), px(972), px(972), px(3), GOLD);
  cv.strokeRect(px(42), px(42), px(940), px(940), px(1.5), GOLD_DIM);
  for (const [cx, cy] of [[42, 42], [982, 42], [42, 982], [982, 982]] as [number, number][]) {
    cv.fillRect(px(cx - 5), px(cy - 5), px(10), px(10), GOLD);
  }

  // Header: SYMPHONY with a quaver on each side.
  drawText(cv, "SYMPHONY", 512, 66, 5.2, GOLD_BRIGHT, "center", 2.2);
  const symW = textWidth("SYMPHONY", 5.2, 2.2);
  eighthNote(cv, 512 - symW / 2 - 46, 88, 1, GOLD);
  eighthNote(cv, 512 + symW / 2 + 46, 88, 1, GOLD);
  drawText(cv, "RHAPSODY No. 1 · SEASON 1 · PRELUDE", 512, 122, 2.7, GOLD_DIM, "center", 0.8);

  // Divider with a centre dot.
  cv.line(px(312), px(158), px(712), px(158), px(1.5), GOLD_DIM);
  cv.disc(px(512), px(158), px(3.5), GOLD, 1);

  // Title and subtitle.
  drawText(cv, "YOUR MELODY", 512, 178, 9.2, IVORY, "center", 1.2);
  drawText(cv, "EIGHT NOTES · C MAJOR PENTATONIC", 512, 262, 3.1, GOLD, "center", 1.0);

  // Staff: five lines, x 120..904, 26 px apart.
  const staffTop = 340;
  const staffGap = 26;
  const staffX0 = 120;
  const staffX1 = 904;
  for (let i = 0; i < 5; i++) {
    const y = staffTop + i * staffGap;
    cv.line(px(staffX0), px(y), px(staffX1), px(y), px(1.8), IVORY_DIM);
  }

  // Opening of the score: one large gold quaver where a clef would sit,
  // then a proper start barline (thin + thick) before the first note.
  // (A hand-drawn treble clef read as stray "0"/"9" glyphs, so it goes.)
  eighthNote(cv, 150, 415, 1.9, GOLD);
  cv.line(px(198), px(staffTop), px(198), px(staffTop + 4 * staffGap), px(2), IVORY_DIM);
  cv.line(px(207), px(staffTop), px(207), px(staffTop + 4 * staffGap), px(7), IVORY_DIM);

  // Melodic contour, drawn behind the note heads.
  const noteX = (i: number): number => 250 + i * 88;
  const noteY = (step: number): number => 470 - 13 * step;
  const contour: [number, number][] = notes.map((n, i) => [px(noteX(i)), px(noteY(n.step))]);
  cv.polyline(contour, px(2), GOLD_DIM);

  // The eight notes.
  for (let i = 0; i < 8; i++) {
    const n = notes[i];
    const x = noteX(i);
    const y = noteY(n.step);
    if (n.step === 0) {
      // Middle C sits on its own ledger line below the staff.
      cv.line(px(x - 24), px(y), px(x + 24), px(y), px(2), IVORY_DIM);
    }
    const stemUp = n.step <= 4;
    if (stemUp) {
      cv.line(px(x + 10.5), px(y - 2), px(x + 10.5), px(y - 58), px(3), IVORY);
    } else {
      cv.line(px(x - 10.5), px(y + 2), px(x - 10.5), px(y + 58), px(3), IVORY);
    }
    if (n.beats === 1) {
      cv.ellipse(px(x), px(y), px(12.5), px(8.8), -18, IVORY);
    } else {
      cv.ellipseRing(px(x), px(y), px(12.5), px(8.8), -18, px(3.5), IVORY);
    }
    drawText(cv, n.name, x, 496, 3.4, IVORY, "center", 0.3);
  }

  // Legend: filled head = one beat, hollow head = half a beat.
  const legendUnit = 2.2;
  const legY = 556;
  const seg1 = "1 BEAT";
  const seg2 = "HALF BEAT";
  const gap = 46;
  const totalW =
    30 + textWidth(seg1, legendUnit, 0.5) + gap + 30 + textWidth(seg2, legendUnit, 0.5);
  let lx = 512 - totalW / 2;
  cv.ellipse(px(lx + 8), px(legY + 8), px(9), px(6.5), -18, IVORY);
  drawText(cv, "= " + seg1, lx + 24, legY, legendUnit, IVORY_DIM, "left", 0.5);
  lx += 30 + textWidth(seg1, legendUnit, 0.5) + 8 + gap;
  cv.ellipseRing(px(lx + 8), px(legY + 8), px(9), px(6.5), -18, px(3), IVORY);
  drawText(cv, "= " + seg2, lx + 24, legY, legendUnit, IVORY_DIM, "left", 0.5);

  // Melody No. plaque.
  cv.fillRect(px(262), px(600), px(500), px(150), PANEL);
  cv.strokeRect(px(262), px(600), px(500), px(150), px(2.5), GOLD);
  cv.strokeRect(px(272), px(610), px(480), px(130), px(1), GOLD_DIM);
  drawText(cv, "MELODY No.", 512, 620, 3.3, GOLD, "center", 1.0);
  drawText(cv, melodyNo, 512, 646, 13.5, IVORY, "center", 1.5);

  // Footer divider.
  cv.line(px(312), px(792), px(712), px(792), px(1.5), GOLD_DIM);
  cv.disc(px(512), px(792), px(3.5), GOLD, 1);

  // Footer: derivation, project, source, wallet.
  drawText(cv, "DERIVED FROM THE ENTRANT WALLET · KECCAK-256", 512, 812, 2.4, GOLD_DIM, "center", 0.6);
  drawText(cv, "PRELUDE PASS · BNB CHAIN · RHAPSODY No. 1", 512, 842, 2.4, GOLD_DIM, "center", 0.6);
  drawText(cv, "symphony-opus.pages.dev", 512, 872, 2.6, GOLD_BRIGHT, "center", 0.4);
  drawText(cv, "WALLET 2dQFaiFj...kuoh", 512, 902, 2.4, IVORY_DIM, "center", 0.4);

  return encodePng(cv.downsample(), OUT, OUT);
}

// ---------------------------------------------------------------------------
// Entry point.
// ---------------------------------------------------------------------------
function main(): void {
  const { notes, melodyNo, digestHex } = deriveMelody(WALLET);
  // Guard: the melody must match the independently verified oracle values.
  // If keccak-256 ever drifted, fail loudly instead of drawing a wrong tune.
  if (digestHex !== "6f00a96435ad38d6cec2639cb6f0f359ed6bbb498955c4147a60d609434a7d87") {
    throw new Error("keccak-256 mismatch: " + digestHex);
  }
  if (melodyNo !== "0489") throw new Error("melody number mismatch: " + melodyNo);
  const names = notes.map((n) => n.name).join(" ");
  if (names !== "D4 C4 A5 C4 G4 G4 D5 A4") throw new Error("melody mismatch: " + names);

  const png = render(notes, melodyNo);
  const outDir = process.env.MAKEFUN_OUTPUT_DIR ?? "output";
  mkdirSync(outDir, { recursive: true });
  const outPath = join(outDir, "entry.png");
  writeFileSync(outPath, png);
  const sha = createHash("sha256").update(png).digest("hex");
  console.log("wallet: " + WALLET);
  console.log("keccak-256: " + digestHex);
  console.log("notes: " + names);
  console.log("lengths: " + notes.map((n) => (n.beats === 1 ? "1" : "1/2")).join(" "));
  console.log("melody no: " + melodyNo);
  console.log("wrote " + outPath + " (" + png.length + " bytes, sha256 " + sha + ")");
}

main();
