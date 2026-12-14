import { blake2b } from "./blake2b.js";

/**
 * Exact ZIP-316 4-round unkeyed Feistel F4Jumble & F4Jumble^-1 implementation.
 *
 * Spec: https://zips.z.cash/zip-0316#jumbling
 *   l_H = 64
 *   38 <= l_M <= (2^16 + 1) * 64 = 4,194,368
 *   l_L = min(64, floor(l_M / 2))
 *   l_R = l_M - l_L
 *   H_i(u) = BLAKE2b-(8 * l_L)("UA_F4Jumble_H" || [i, 0, 0], u)
 *   G_i(u) = first l_R bytes of concat_{j=0..ceil(l_R/64)-1}
 *            BLAKE2b-512("UA_F4Jumble_G" || [i] || I2LEOSP_16(j), u)
 */

const L_H = 64;
export const F4JUMBLE_MIN_LEN = 38;
export const F4JUMBLE_MAX_LEN = (65536 + 1) * L_H; // 4,194,368

const PERS_H_PREFIX = new TextEncoder().encode("UA_F4Jumble_H"); // 13 bytes
const PERS_G_PREFIX = new TextEncoder().encode("UA_F4Jumble_G"); // 13 bytes

function hRound(round: 0 | 1, lL: number, input: Uint8Array): Uint8Array {
  const pers = new Uint8Array(16);
  pers.set(PERS_H_PREFIX, 0);
  pers[13] = round;
  pers[14] = 0;
  pers[15] = 0;
  return blake2b(input, { outLen: lL, personalization: pers });
}

function gRound(round: 0 | 1, lR: number, input: Uint8Array): Uint8Array {
  const out = new Uint8Array(lR);
  const chunks = Math.ceil(lR / L_H);
  const pers = new Uint8Array(16);
  pers.set(PERS_G_PREFIX, 0);
  pers[13] = round;

  let offset = 0;
  for (let j = 0; j < chunks; j++) {
    pers[14] = j & 0xff;
    pers[15] = (j >>> 8) & 0xff;
    const digest = blake2b(input, { outLen: L_H, personalization: pers });
    const take = Math.min(L_H, lR - offset);
    out.set(digest.subarray(0, take), offset);
    offset += take;
  }
  return out;
}

function xorInto(target: Uint8Array, mask: Uint8Array): void {
  for (let i = 0; i < target.length; i++) {
    target[i] = target[i]! ^ mask[i]!;
  }
}

export function f4Jumble(message: Uint8Array): Uint8Array {
  const lM = message.length;
  if (lM < F4JUMBLE_MIN_LEN || lM > F4JUMBLE_MAX_LEN) {
    throw new RangeError(
      `F4Jumble length ${lM} outside ZIP-316 bounds [${F4JUMBLE_MIN_LEN}, ${F4JUMBLE_MAX_LEN}]`
    );
  }
  const lL = Math.min(L_H, Math.floor(lM / 2));
  const lR = lM - lL;

  const left = message.slice(0, lL); // a
  const right = message.slice(lL); // b

  // x = b ^ G_0(a)
  xorInto(right, gRound(0, lR, left));
  // y = a ^ H_0(x)
  xorInto(left, hRound(0, lL, right));
  // d = x ^ G_1(y)
  xorInto(right, gRound(1, lR, left));
  // c = y ^ H_1(d)
  xorInto(left, hRound(1, lL, right));

  const out = new Uint8Array(lM);
  out.set(left, 0);
  out.set(right, lL);
  return out;
}

export function f4JumbleInverse(jumbled: Uint8Array): Uint8Array {
  const lM = jumbled.length;
  if (lM < F4JUMBLE_MIN_LEN || lM > F4JUMBLE_MAX_LEN) {
    throw new RangeError(
      `F4Jumble^-1 length ${lM} outside ZIP-316 bounds [${F4JUMBLE_MIN_LEN}, ${F4JUMBLE_MAX_LEN}]`
    );
  }
  const lL = Math.min(L_H, Math.floor(lM / 2));
  const lR = lM - lL;

  const left = jumbled.slice(0, lL); // c
  const right = jumbled.slice(lL); // d

  // y = c ^ H_1(d)
  xorInto(left, hRound(1, lL, right));
  // x = d ^ G_1(y)
  xorInto(right, gRound(1, lR, left));
  // a = y ^ H_0(x)
  xorInto(left, hRound(0, lL, right));
  // b = x ^ G_0(a)
  xorInto(right, gRound(0, lR, left));

  const out = new Uint8Array(lM);
  out.set(left, 0);
  out.set(right, lL);
  return out;
}
