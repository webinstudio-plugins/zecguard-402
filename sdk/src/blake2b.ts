/**
 * Pure TypeScript RFC 7693 BLAKE2b implementation with arbitrary output length (1..64)
 * and 16-byte personalization support required by Zcash ZIP-316 F4Jumble.
 *
 * Uses 32-bit word pairs (lo, hi) for fast, deterministic, allocation-light execution.
 */

const IV_LO = new Uint32Array([
  0xf3bcc908, 0x84caa73b, 0xfe94f82b, 0x5f1d36f1,
  0xade682d1, 0x2b3e6c1f, 0xfb41bd6b, 0x137e2179
]);

const IV_HI = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
]);

const SIGMA = new Uint8Array([
  0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
  14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3,
  11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4,
  7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8,
  9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13,
  2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9,
  12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11,
  13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10,
  6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5,
  10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0,
  0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
  14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3
]);

function readU32LE(buf: Uint8Array, offset: number): number {
  return (
    ((buf[offset] ?? 0) |
      ((buf[offset + 1] ?? 0) << 8) |
      ((buf[offset + 2] ?? 0) << 16) |
      ((buf[offset + 3] ?? 0) << 24)) >>>
    0
  );
}

// Reusable scratch buffers (safe for single-threaded synchronous hash calls)
const V_LO = new Uint32Array(16);
const V_HI = new Uint32Array(16);
const M_LO = new Uint32Array(16);
const M_HI = new Uint32Array(16);

function add64(
  aLo: number,
  aHi: number,
  bLo: number,
  bHi: number,
  outIdx: number
): void {
  const lo = (aLo + bLo) >>> 0;
  const carry = lo < aLo ? 1 : 0;
  V_LO[outIdx] = lo;
  V_HI[outIdx] = (aHi + bHi + carry) >>> 0;
}

function mixG(
  a: number,
  b: number,
  c: number,
  d: number,
  ix: number,
  iy: number
): void {
  let aLo = V_LO[a]!;
  let aHi = V_HI[a]!;
  let bLo = V_LO[b]!;
  let bHi = V_HI[b]!;
  let cLo = V_LO[c]!;
  let cHi = V_HI[c]!;
  let dLo = V_LO[d]!;
  let dHi = V_HI[d]!;

  // v[a] = v[a] + v[b] + m[ix]
  let tLo = (aLo + bLo) >>> 0;
  let tHi = (aHi + bHi + (tLo < aLo ? 1 : 0)) >>> 0;
  const xLo = M_LO[ix]!;
  const xHi = M_HI[ix]!;
  aLo = (tLo + xLo) >>> 0;
  aHi = (tHi + xHi + (aLo < tLo ? 1 : 0)) >>> 0;

  // v[d] = rotr64(v[d] ^ v[a], 32)
  let eLo = (dLo ^ aLo) >>> 0;
  let eHi = (dHi ^ aHi) >>> 0;
  dLo = eHi;
  dHi = eLo;

  // v[c] = v[c] + v[d]
  tLo = (cLo + dLo) >>> 0;
  cHi = (cHi + dHi + (tLo < cLo ? 1 : 0)) >>> 0;
  cLo = tLo;

  // v[b] = rotr64(v[b] ^ v[c], 24)
  eLo = (bLo ^ cLo) >>> 0;
  eHi = (bHi ^ cHi) >>> 0;
  bLo = ((eLo >>> 24) | (eHi << 8)) >>> 0;
  bHi = ((eHi >>> 24) | (eLo << 8)) >>> 0;

  // v[a] = v[a] + v[b] + m[iy]
  tLo = (aLo + bLo) >>> 0;
  tHi = (aHi + bHi + (tLo < aLo ? 1 : 0)) >>> 0;
  const yLo = M_LO[iy]!;
  const yHi = M_HI[iy]!;
  aLo = (tLo + yLo) >>> 0;
  aHi = (tHi + yHi + (aLo < tLo ? 1 : 0)) >>> 0;

  // v[d] = rotr64(v[d] ^ v[a], 16)
  eLo = (dLo ^ aLo) >>> 0;
  eHi = (dHi ^ aHi) >>> 0;
  dLo = ((eLo >>> 16) | (eHi << 16)) >>> 0;
  dHi = ((eHi >>> 16) | (eLo << 16)) >>> 0;

  // v[c] = v[c] + v[d]
  tLo = (cLo + dLo) >>> 0;
  cHi = (cHi + dHi + (tLo < cLo ? 1 : 0)) >>> 0;
  cLo = tLo;

  // v[b] = rotr64(v[b] ^ v[c], 63)  === rotl64(..., 1)
  eLo = (bLo ^ cLo) >>> 0;
  eHi = (bHi ^ cHi) >>> 0;
  bLo = ((eLo << 1) | (eHi >>> 31)) >>> 0;
  bHi = ((eHi << 1) | (eLo >>> 31)) >>> 0;

  V_LO[a] = aLo;
  V_HI[a] = aHi;
  V_LO[b] = bLo;
  V_HI[b] = bHi;
  V_LO[c] = cLo;
  V_HI[c] = cHi;
  V_LO[d] = dLo;
  V_HI[d] = dHi;
}

function compress(
  hLo: Uint32Array,
  hHi: Uint32Array,
  block: Uint8Array,
  tLo: number,
  tHi: number,
  isLast: boolean
): void {
  for (let i = 0; i < 8; i++) {
    V_LO[i] = hLo[i]!;
    V_HI[i] = hHi[i]!;
    V_LO[i + 8] = IV_LO[i]!;
    V_HI[i + 8] = IV_HI[i]!;
  }

  V_LO[12] = (V_LO[12]! ^ tLo) >>> 0;
  V_HI[12] = (V_HI[12]! ^ tHi) >>> 0;
  if (isLast) {
    V_LO[14] = (~V_LO[14]!) >>> 0;
    V_HI[14] = (~V_HI[14]!) >>> 0;
  }

  for (let i = 0; i < 16; i++) {
    M_LO[i] = readU32LE(block, i * 8);
    M_HI[i] = readU32LE(block, i * 8 + 4);
  }

  for (let r = 0; r < 12; r++) {
    const s = r * 16;
    mixG(0, 4, 8, 12, SIGMA[s]!, SIGMA[s + 1]!);
    mixG(1, 5, 9, 13, SIGMA[s + 2]!, SIGMA[s + 3]!);
    mixG(2, 6, 10, 14, SIGMA[s + 4]!, SIGMA[s + 5]!);
    mixG(3, 7, 11, 15, SIGMA[s + 6]!, SIGMA[s + 7]!);
    mixG(0, 5, 10, 15, SIGMA[s + 8]!, SIGMA[s + 9]!);
    mixG(1, 6, 11, 12, SIGMA[s + 10]!, SIGMA[s + 11]!);
    mixG(2, 7, 8, 13, SIGMA[s + 12]!, SIGMA[s + 13]!);
    mixG(3, 4, 9, 14, SIGMA[s + 14]!, SIGMA[s + 15]!);
  }

  for (let i = 0; i < 8; i++) {
    hLo[i] = (hLo[i]! ^ V_LO[i]! ^ V_LO[i + 8]!) >>> 0;
    hHi[i] = (hHi[i]! ^ V_HI[i]! ^ V_HI[i + 8]!) >>> 0;
  }
}

export interface Blake2bOptions {
  outLen?: number;
  personalization?: Uint8Array;
}

/**
 * Compute RFC 7693 BLAKE2b digest with optional 16-byte personalization.
 */
export function blake2b(
  input: Uint8Array,
  options: Blake2bOptions = {}
): Uint8Array {
  const outLen = options.outLen ?? 64;
  if (!Number.isInteger(outLen) || outLen < 1 || outLen > 64) {
    throw new RangeError(`BLAKE2b outLen must be integer 1..64, got ${outLen}`);
  }
  const pers = options.personalization;
  if (pers !== undefined && pers.length !== 16) {
    throw new RangeError(
      `BLAKE2b personalization must be exactly 16 bytes, got ${pers.length}`
    );
  }

  const hLo = new Uint32Array(IV_LO);
  const hHi = new Uint32Array(IV_HI);

  // Parameter block word 0: outLen | (keyLen=0 << 8) | (fanout=1 << 16) | (depth=1 << 24)
  hLo[0] = (hLo[0]! ^ (0x01010000 | outLen)) >>> 0;

  if (pers !== undefined) {
    hLo[6] = (hLo[6]! ^ readU32LE(pers, 0)) >>> 0;
    hHi[6] = (hHi[6]! ^ readU32LE(pers, 4)) >>> 0;
    hLo[7] = (hLo[7]! ^ readU32LE(pers, 8)) >>> 0;
    hHi[7] = (hHi[7]! ^ readU32LE(pers, 12)) >>> 0;
  }

  const block = new Uint8Array(128);
  let tLo = 0;
  let tHi = 0;
  let offset = 0;

  if (input.length === 0) {
    compress(hLo, hHi, block, 0, 0, true);
  } else {
    while (input.length - offset > 128) {
      block.set(input.subarray(offset, offset + 128));
      const nextLo = (tLo + 128) >>> 0;
      if (nextLo < tLo) tHi = (tHi + 1) >>> 0;
      tLo = nextLo;
      compress(hLo, hHi, block, tLo, tHi, false);
      offset += 128;
    }

    const rem = input.length - offset;
    block.fill(0);
    block.set(input.subarray(offset));
    const nextLo = (tLo + rem) >>> 0;
    if (nextLo < tLo) tHi = (tHi + 1) >>> 0;
    tLo = nextLo;
    compress(hLo, hHi, block, tLo, tHi, true);
  }

  const out = new Uint8Array(outLen);
  for (let i = 0; i < outLen; i++) {
    const wordIdx = i >>> 3;
    const byteInWord = i & 7;
    const w = byteInWord < 4 ? hLo[wordIdx]! : hHi[wordIdx]!;
    out[i] = (w >>> ((byteInWord & 3) * 8)) & 0xff;
  }
  // Keep unused helper reference clean
  void add64;
  return out;
}
