/**
 * Strict BIP-173 (Bech32) and BIP-350 (Bech32m) encoder/decoder
 * compliant with Zcash ZIP-173 and ZIP-316 (ignoring the 90-character limit
 * for variable-length Unified Addresses while preserving strict case,
 * checksum, and trailing-padding bit validation).
 */

const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const CHARSET_MAP = new Int8Array(128).fill(-1);
for (let i = 0; i < CHARSET.length; i++) {
  CHARSET_MAP[CHARSET.charCodeAt(i)] = i;
}

const GENERATOR = [
  0x3b6a57b2,
  0x26508e6d,
  0x1ea119fa,
  0x3d4233dd,
  0x2a1462b3
] as const;

export const BECH32_CONST = 1;
export const BECH32M_CONST = 0x2bc830a3;

export type Bech32Encoding = "bech32" | "bech32m";

export interface Bech32DecodeResult {
  hrp: string;
  words: Uint8Array;
  bytes: Uint8Array;
  encoding: Bech32Encoding;
}

function polymod(values: number[]): number {
  let chk = 1;
  for (let i = 0; i < values.length; i++) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ values[i]!;
    for (let j = 0; j < 5; j++) {
      if ((top >>> j) & 1) {
        chk ^= GENERATOR[j]!;
      }
    }
  }
  return chk >>> 0;
}

function hrpExpand(hrp: string): number[] {
  const ret: number[] = [];
  for (let i = 0; i < hrp.length; i++) {
    ret.push(hrp.charCodeAt(i) >>> 5);
  }
  ret.push(0);
  for (let i = 0; i < hrp.length; i++) {
    ret.push(hrp.charCodeAt(i) & 31);
  }
  return ret;
}

function createChecksum(
  hrp: string,
  words: Uint8Array,
  encoding: Bech32Encoding
): number[] {
  const target = encoding === "bech32m" ? BECH32M_CONST : BECH32_CONST;
  const values = hrpExpand(hrp);
  for (let i = 0; i < words.length; i++) values.push(words[i]!);
  for (let i = 0; i < 6; i++) values.push(0);
  const mod = (polymod(values) ^ target) >>> 0;
  const ret: number[] = [];
  for (let p = 0; p < 6; p++) {
    ret.push((mod >>> (5 * (5 - p))) & 31);
  }
  return ret;
}

export function convertBits(
  data: Uint8Array,
  fromBits: number,
  toBits: number,
  pad: boolean
): Uint8Array | null {
  let acc = 0;
  let bits = 0;
  const maxv = (1 << toBits) - 1;
  const out: number[] = [];

  for (let i = 0; i < data.length; i++) {
    const value = data[i]!;
    if (value < 0 || value >>> fromBits !== 0) {
      return null;
    }
    acc = (acc << fromBits) | value;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      out.push((acc >>> bits) & maxv);
    }
  }

  if (pad) {
    if (bits > 0) {
      out.push((acc << (toBits - bits)) & maxv);
    }
  } else {
    // ZIP-316 / BIP-173: incomplete group at end MUST be < fromBits (<=4 bits for 5->8) and all zeroes
    if (bits >= fromBits) {
      return null;
    }
    if (((acc << (toBits - bits)) & maxv) !== 0) {
      return null;
    }
  }

  return new Uint8Array(out);
}

export function bech32Encode(
  hrp: string,
  bytes: Uint8Array,
  encoding: Bech32Encoding
): string {
  const lowerHrp = hrp.toLowerCase();
  if (lowerHrp.length === 0 || lowerHrp.length > 83) {
    throw new RangeError("Invalid Bech32 HRP length");
  }
  for (let i = 0; i < lowerHrp.length; i++) {
    const c = lowerHrp.charCodeAt(i);
    if (c < 33 || c > 126) {
      throw new RangeError("Invalid ASCII character in Bech32 HRP");
    }
  }
  const words = convertBits(bytes, 8, 5, true);
  if (!words) {
    throw new Error("Failed converting 8-bit bytes to 5-bit Bech32 words");
  }
  const checksum = createChecksum(lowerHrp, words, encoding);
  let out = lowerHrp + "1";
  for (let i = 0; i < words.length; i++) {
    out += CHARSET[words[i]!];
  }
  for (let i = 0; i < checksum.length; i++) {
    out += CHARSET[checksum[i]!];
  }
  return out;
}

export interface Bech32DecodeOptions {
  /** ZIP-316 Unified Addresses explicitly ignore BIP-173's 90-char limit (default: Infinity). */
  maxLength?: number;
}

export function bech32Decode(
  input: string,
  options: Bech32DecodeOptions = {}
): { ok: true; value: Bech32DecodeResult } | { ok: false; error: string } {
  const maxLength = options.maxLength ?? Number.POSITIVE_INFINITY;
  if (input.length < 8) {
    return { ok: false, error: "Bech32 string too short" };
  }
  if (input.length > maxLength) {
    return { ok: false, error: `Bech32 string exceeds maxLength (${maxLength})` };
  }

  let hasLower = false;
  let hasUpper = false;
  for (let i = 0; i < input.length; i++) {
    const c = input.charCodeAt(i);
    if (c < 33 || c > 126) {
      return { ok: false, error: "Bech32 contains non-printable or non-ASCII character" };
    }
    if (c >= 97 && c <= 122) hasLower = true;
    if (c >= 65 && c <= 90) hasUpper = true;
  }
  if (hasLower && hasUpper) {
    return { ok: false, error: "Bech32 string mixes uppercase and lowercase characters" };
  }

  const normalized = input.toLowerCase();
  const sep = normalized.lastIndexOf("1");
  if (sep < 1) {
    return { ok: false, error: "Bech32 missing or empty HRP separator '1'" };
  }
  if (sep + 7 > normalized.length) {
    return { ok: false, error: "Bech32 data part shorter than 6 checksum chars" };
  }

  const hrp = normalized.slice(0, sep);
  const dataPart = normalized.slice(sep + 1);
  const dataVals: number[] = [];

  for (let i = 0; i < dataPart.length; i++) {
    const code = dataPart.charCodeAt(i);
    const val = code < 128 ? CHARSET_MAP[code]! : -1;
    if (val === -1) {
      return { ok: false, error: `Invalid Bech32 character '${dataPart[i]}' at index ${sep + 1 + i}` };
    }
    dataVals.push(val);
  }

  const check = polymod([...hrpExpand(hrp), ...dataVals]);
  let encoding: Bech32Encoding;
  if (check === BECH32_CONST) {
    encoding = "bech32";
  } else if (check === BECH32M_CONST) {
    encoding = "bech32m";
  } else {
    return { ok: false, error: "Invalid Bech32/Bech32m checksum" };
  }

  const words = new Uint8Array(dataVals.slice(0, dataVals.length - 6));
  const bytes = convertBits(words, 5, 8, false);
  if (!bytes) {
    return { ok: false, error: "Invalid non-zero or overlong trailing Bech32 padding bits" };
  }

  return {
    ok: true,
    value: { hrp, words, bytes, encoding }
  };
}
