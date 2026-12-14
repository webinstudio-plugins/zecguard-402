import { base58CheckDecode } from "./base58check.js";
import { bech32Decode, bech32Encode } from "./bech32.js";
import { F4JUMBLE_MAX_LEN, F4JUMBLE_MIN_LEN, f4Jumble, f4JumbleInverse } from "./f4jumble.js";

/**
 * ZIP-316 Unified Address encoder/decoder & unified Zcash address classifier.
 *
 * Receiver typecodes per ZIP-316:
 *   0x00 -> Transparent P2PKH (20 bytes)
 *   0x01 -> Transparent P2SH  (20 bytes)
 *   0x02 -> Sapling           (43 bytes)
 *   0x03 -> Orchard           (43 bytes)  [Highest priority shielded pool]
 */

export type ZcashNetwork = "mainnet" | "testnet" | "regtest";

export type ReceiverKind = "p2pkh" | "p2sh" | "sapling" | "orchard" | "unknown";

export interface UnifiedReceiver {
  typecode: number;
  kind: ReceiverKind;
  data: Uint8Array;
}

export interface DecodedUnifiedAddress {
  hrp: "u" | "utest" | "uregtest";
  network: ZcashNetwork;
  receivers: UnifiedReceiver[];
  hasOrchard: boolean;
  hasSapling: boolean;
  hasTransparent: boolean;
  preferredPool: "orchard" | "sapling";
}

export type ZcashAddressClassification =
  | {
      valid: true;
      kind: "unified";
      network: ZcashNetwork;
      isShielded: true;
      supportsMemo: true;
      normalized: string;
      unified: DecodedUnifiedAddress;
    }
  | {
      valid: true;
      kind: "sapling";
      network: ZcashNetwork;
      isShielded: true;
      supportsMemo: true;
      normalized: string;
      rawBytes: Uint8Array;
    }
  | {
      valid: true;
      kind: "transparent_p2pkh" | "transparent_p2sh";
      network: ZcashNetwork;
      isShielded: false;
      supportsMemo: false;
      normalized: string;
      rawBytes: Uint8Array;
    }
  | {
      valid: false;
      kind: "sprout_deprecated" | "invalid";
      errorCode: string;
      error: string;
    };

const UA_HRP_TO_NETWORK: Record<string, ZcashNetwork> = {
  u: "mainnet",
  utest: "testnet",
  uregtest: "regtest"
};

const SAPLING_HRP_TO_NETWORK: Record<string, ZcashNetwork> = {
  zs: "mainnet",
  ztestsapling: "testnet",
  zregtestsapling: "regtest"
};

function readCompactSize(
  buf: Uint8Array,
  offset: number
): { value: number; nextOffset: number } | null {
  if (offset >= buf.length) return null;
  const first = buf[offset]!;
  if (first < 253) {
    return { value: first, nextOffset: offset + 1 };
  }
  if (first === 253) {
    if (offset + 3 > buf.length) return null;
    const v = buf[offset + 1]! | (buf[offset + 2]! << 8);
    if (v < 253) return null; // non-canonical CompactSize
    return { value: v, nextOffset: offset + 3 };
  }
  if (first === 254) {
    if (offset + 5 > buf.length) return null;
    const v =
      (buf[offset + 1]! |
        (buf[offset + 2]! << 8) |
        (buf[offset + 3]! << 16) |
        (buf[offset + 4]! << 24)) >>>
      0;
    if (v <= 0xffff) return null; // non-canonical
    return { value: v, nextOffset: offset + 5 };
  }
  // 0xff 64-bit typecodes/lengths are disallowed in ZIP-316 (max typecode 0x02000000)
  return null;
}

function writeCompactSize(value: number): Uint8Array {
  if (value < 0 || !Number.isInteger(value) || value > 0x02000000) {
    throw new RangeError(`CompactSize out of ZIP-316 range: ${value}`);
  }
  if (value < 253) {
    return new Uint8Array([value]);
  }
  if (value <= 0xffff) {
    return new Uint8Array([253, value & 0xff, (value >>> 8) & 0xff]);
  }
  return new Uint8Array([
    254,
    value & 0xff,
    (value >>> 8) & 0xff,
    (value >>> 16) & 0xff,
    (value >>> 24) & 0xff
  ]);
}

function buildHrpPadding(hrp: string): Uint8Array {
  const pad = new Uint8Array(16);
  const ascii = new TextEncoder().encode(hrp.toLowerCase());
  if (ascii.length > 16) {
    throw new RangeError("ZIP-316 HRP exceeds 16 bytes");
  }
  pad.set(ascii, 0);
  return pad;
}

function typecodeToKind(typecode: number): ReceiverKind {
  switch (typecode) {
    case 0x00:
      return "p2pkh";
    case 0x01:
      return "p2sh";
    case 0x02:
      return "sapling";
    case 0x03:
      return "orchard";
    default:
      return "unknown";
  }
}

export function encodeUnifiedAddress(
  hrp: "u" | "utest" | "uregtest",
  receivers: Array<{ typecode: number; data: Uint8Array }>
): string {
  if (receivers.length === 0) {
    throw new Error("Unified Address must contain at least one receiver");
  }

  const sorted = [...receivers].sort((a, b) => a.typecode - b.typecode);
  let hasP2pkh = false;
  let hasP2sh = false;
  let hasShielded = false;
  let prevTypecode = -1;

  const chunks: Uint8Array[] = [];
  let totalLen = 0;

  for (const r of sorted) {
    if (r.typecode === prevTypecode) {
      throw new Error(`Duplicate ZIP-316 receiver typecode 0x${r.typecode.toString(16)}`);
    }
    prevTypecode = r.typecode;

    if (r.typecode === 0x00) {
      if (r.data.length !== 20) throw new Error("P2PKH receiver must be 20 bytes");
      hasP2pkh = true;
    } else if (r.typecode === 0x01) {
      if (r.data.length !== 20) throw new Error("P2SH receiver must be 20 bytes");
      hasP2sh = true;
    } else if (r.typecode === 0x02) {
      if (r.data.length !== 43) throw new Error("Sapling receiver must be 43 bytes");
      hasShielded = true;
    } else if (r.typecode === 0x03) {
      if (r.data.length !== 43) throw new Error("Orchard receiver must be 43 bytes");
      hasShielded = true;
    }

    const tcBytes = writeCompactSize(r.typecode);
    const lenBytes = writeCompactSize(r.data.length);
    chunks.push(tcBytes, lenBytes, r.data);
    totalLen += tcBytes.length + lenBytes.length + r.data.length;
  }

  if (hasP2pkh && hasP2sh) {
    throw new Error("ZIP-316 forbids both P2PKH (0x00) and P2SH (0x01) in one UA");
  }
  if (!hasShielded) {
    throw new Error("ZIP-316 Unified Address MUST include at least one shielded receiver");
  }

  const padding = buildHrpPadding(hrp);
  const rawWithPad = new Uint8Array(totalLen + 16);
  let off = 0;
  for (const c of chunks) {
    rawWithPad.set(c, off);
    off += c.length;
  }
  rawWithPad.set(padding, off);

  const jumbled = f4Jumble(rawWithPad);
  return bech32Encode(hrp, jumbled, "bech32m");
}

export function decodeUnifiedAddress(
  address: string
):
  | { ok: true; value: DecodedUnifiedAddress }
  | { ok: false; errorCode: string; error: string } {
  const decoded = bech32Decode(address, { maxLength: Number.POSITIVE_INFINITY });
  if (!decoded.ok) {
    return { ok: false, errorCode: "ZIP316_BECH32M_INVALID", error: decoded.error };
  }

  const { hrp, bytes, encoding } = decoded.value;
  const network = UA_HRP_TO_NETWORK[hrp];
  if (!network) {
    return {
      ok: false,
      errorCode: "ZIP316_UNKNOWN_HRP",
      error: `Unrecognized Unified Address HRP '${hrp}'`
    };
  }

  if (encoding !== "bech32m") {
    return {
      ok: false,
      errorCode: "ZIP316_MUST_USE_BECH32M",
      error: "Unified Address used legacy Bech32 checksum instead of required Bech32m"
    };
  }

  if (bytes.length < F4JUMBLE_MIN_LEN || bytes.length > F4JUMBLE_MAX_LEN) {
    return {
      ok: false,
      errorCode: "ZIP316_INVALID_LENGTH",
      error: `Unified Address payload length ${bytes.length} outside F4Jumble bounds`
    };
  }

  const unjumbled = f4JumbleInverse(bytes);
  const expectedPad = buildHrpPadding(hrp);
  const trailing = unjumbled.subarray(unjumbled.length - 16);
  for (let i = 0; i < 16; i++) {
    if (trailing[i] !== expectedPad[i]) {
      return {
        ok: false,
        errorCode: "ZIP316_INVALID_HRP_PADDING",
        error: "ZIP-316 trailing 16-byte HRP padding mismatch after F4Jumble^-1"
      };
    }
  }

  const raw = unjumbled.subarray(0, unjumbled.length - 16);
  const receivers: UnifiedReceiver[] = [];
  let offset = 0;
  let prevTypecode = -1;
  let hasP2pkh = false;
  let hasP2sh = false;
  let hasSapling = false;
  let hasOrchard = false;

  while (offset < raw.length) {
    const tc = readCompactSize(raw, offset);
    if (!tc) {
      return {
        ok: false,
        errorCode: "ZIP316_MALFORMED_TLV",
        error: "Malformed CompactSize typecode in Unified Address"
      };
    }
    offset = tc.nextOffset;
    if (tc.value > 0x02000000) {
      return {
        ok: false,
        errorCode: "ZIP316_TYPECODE_OUT_OF_RANGE",
        error: `ZIP-316 typecode 0x${tc.value.toString(16)} exceeds maximum 0x02000000`
      };
    }
    if (tc.value <= prevTypecode) {
      return {
        ok: false,
        errorCode: "ZIP316_UNSORTED_OR_DUPLICATE_TYPECODE",
        error: `ZIP-316 receiver typecodes must be strictly ascending without duplicates`
      };
    }
    prevTypecode = tc.value;

    const len = readCompactSize(raw, offset);
    if (!len) {
      return {
        ok: false,
        errorCode: "ZIP316_MALFORMED_TLV",
        error: "Malformed CompactSize receiver length in Unified Address"
      };
    }
    offset = len.nextOffset;
    if (offset + len.value > raw.length) {
      return {
        ok: false,
        errorCode: "ZIP316_TRUNCATED_RECEIVER",
        error: "Unified Address receiver length exceeds remaining raw payload"
      };
    }

    const data = raw.slice(offset, offset + len.value);
    offset += len.value;

    if (tc.value === 0x00) {
      if (data.length !== 20) {
        return { ok: false, errorCode: "ZIP316_INVALID_RECEIVER_LEN", error: "P2PKH receiver must be 20 bytes" };
      }
      hasP2pkh = true;
    } else if (tc.value === 0x01) {
      if (data.length !== 20) {
        return { ok: false, errorCode: "ZIP316_INVALID_RECEIVER_LEN", error: "P2SH receiver must be 20 bytes" };
      }
      hasP2sh = true;
    } else if (tc.value === 0x02) {
      if (data.length !== 43) {
        return { ok: false, errorCode: "ZIP316_INVALID_RECEIVER_LEN", error: "Sapling receiver must be 43 bytes" };
      }
      hasSapling = true;
    } else if (tc.value === 0x03) {
      if (data.length !== 43) {
        return { ok: false, errorCode: "ZIP316_INVALID_RECEIVER_LEN", error: "Orchard receiver must be 43 bytes" };
      }
      hasOrchard = true;
    }

    receivers.push({
      typecode: tc.value,
      kind: typecodeToKind(tc.value),
      data
    });
  }

  if (receivers.length === 0) {
    return {
      ok: false,
      errorCode: "ZIP316_EMPTY_RECEIVERS",
      error: "Unified Address contains zero receivers"
    };
  }
  if (hasP2pkh && hasP2sh) {
    return {
      ok: false,
      errorCode: "ZIP316_P2PKH_AND_P2SH_CONFLICT",
      error: "ZIP-316 forbids both P2PKH and P2SH receivers in one Unified Address"
    };
  }
  if (!hasOrchard && !hasSapling) {
    return {
      ok: false,
      errorCode: "ZIP316_NO_SHIELDED_RECEIVER",
      error: "ZIP-316 forbids transparent-only Unified Addresses (must contain Orchard or Sapling receiver)"
    };
  }

  return {
    ok: true,
    value: {
      hrp: hrp as "u" | "utest" | "uregtest",
      network,
      receivers,
      hasOrchard,
      hasSapling,
      hasTransparent: hasP2pkh || hasP2sh,
      preferredPool: hasOrchard ? "orchard" : "sapling"
    }
  };
}

/**
 * Cryptographically classify any Zcash payment address (Unified, Sapling, Transparent, Sprout).
 */
export function classifyZcashAddress(address: string): ZcashAddressClassification {
  if (!address || address.length < 20) {
    return {
      valid: false,
      kind: "invalid",
      errorCode: "ADDRESS_TOO_SHORT",
      error: "Address is empty or shorter than minimum Zcash address length"
    };
  }

  // Strict ASCII printable check before anything else
  for (let i = 0; i < address.length; i++) {
    const c = address.charCodeAt(i);
    if (c < 33 || c > 126) {
      return {
        valid: false,
        kind: "invalid",
        errorCode: "ADDRESS_NON_ASCII",
        error: "Address contains whitespace, control, or non-ASCII characters"
      };
    }
  }

  const lower = address.toLowerCase();

  // 1. Unified Addresses (u1..., utest1..., uregtest1...)
  if (
    lower.startsWith("u1") ||
    lower.startsWith("utest1") ||
    lower.startsWith("uregtest1")
  ) {
    const ua = decodeUnifiedAddress(address);
    if (!ua.ok) {
      return {
        valid: false,
        kind: "invalid",
        errorCode: ua.errorCode,
        error: ua.error
      };
    }
    return {
      valid: true,
      kind: "unified",
      network: ua.value.network,
      isShielded: true,
      supportsMemo: true,
      normalized: lower,
      unified: ua.value
    };
  }

  // 2. Sapling Shielded Addresses (zs1..., ztestsapling1..., zregtestsapling1...)
  if (
    lower.startsWith("zs1") ||
    lower.startsWith("ztestsapling1") ||
    lower.startsWith("zregtestsapling1")
  ) {
    const b32 = bech32Decode(address, { maxLength: 96 });
    if (!b32.ok) {
      return {
        valid: false,
        kind: "invalid",
        errorCode: "SAPLING_BECH32_INVALID",
        error: b32.error
      };
    }
    const net = SAPLING_HRP_TO_NETWORK[b32.value.hrp];
    if (!net) {
      return {
        valid: false,
        kind: "invalid",
        errorCode: "SAPLING_UNKNOWN_HRP",
        error: `Unknown Sapling HRP '${b32.value.hrp}'`
      };
    }
    if (b32.value.encoding !== "bech32") {
      return {
        valid: false,
        kind: "invalid",
        errorCode: "SAPLING_MUST_USE_BECH32",
        error: "Sapling address must use Bech32 checksum (ZIP-173), not Bech32m"
      };
    }
    if (b32.value.bytes.length !== 43) {
      return {
        valid: false,
        kind: "invalid",
        errorCode: "SAPLING_INVALID_PAYLOAD_LEN",
        error: `Sapling address payload must be 43 bytes, got ${b32.value.bytes.length}`
      };
    }
    return {
      valid: true,
      kind: "sapling",
      network: net,
      isShielded: true,
      supportsMemo: true,
      normalized: lower,
      rawBytes: b32.value.bytes
    };
  }

  // 3. Base58Check Transparent (t1, t3, tm, t2) & Deprecated Sprout (zc, zt)
  if (
    address.startsWith("t1") ||
    address.startsWith("t3") ||
    address.startsWith("tm") ||
    address.startsWith("t2") ||
    address.startsWith("zc") ||
    address.startsWith("zt")
  ) {
    const b58 = base58CheckDecode(address);
    if (!b58.ok) {
      return {
        valid: false,
        kind: "invalid",
        errorCode: "BASE58CHECK_INVALID",
        error: b58.error
      };
    }
    const p = b58.payload;
    if (p.length < 2) {
      return {
        valid: false,
        kind: "invalid",
        errorCode: "BASE58CHECK_SHORT_PAYLOAD",
        error: "Base58Check payload shorter than 2-byte version prefix"
      };
    }
    const v0 = p[0]!;
    const v1 = p[1]!;

    // Sprout (ZIP-211 deprecated, MUST be rejected by ZIP-321)
    if ((v0 === 0x16 && v1 === 0x9a) || (v0 === 0x16 && v1 === 0xb6)) {
      return {
        valid: false,
        kind: "sprout_deprecated",
        errorCode: "ZIP321_SPROUT_FORBIDDEN",
        error: "Sprout addresses (zc/zt) are prohibited in ZIP-321 payment requests (ZIP-211)"
      };
    }

    if (p.length !== 22) {
      return {
        valid: false,
        kind: "invalid",
        errorCode: "TRANSPARENT_INVALID_LEN",
        error: `Transparent address payload must be 22 bytes (2-byte version + 20-byte hash), got ${p.length}`
      };
    }

    if (v0 === 0x1c && v1 === 0xb8) {
      return {
        valid: true,
        kind: "transparent_p2pkh",
        network: "mainnet",
        isShielded: false,
        supportsMemo: false,
        normalized: address,
        rawBytes: p.subarray(2)
      };
    }
    if (v0 === 0x1c && v1 === 0xbd) {
      return {
        valid: true,
        kind: "transparent_p2sh",
        network: "mainnet",
        isShielded: false,
        supportsMemo: false,
        normalized: address,
        rawBytes: p.subarray(2)
      };
    }
    if (v0 === 0x1d && v1 === 0x25) {
      return {
        valid: true,
        kind: "transparent_p2pkh",
        network: "testnet",
        isShielded: false,
        supportsMemo: false,
        normalized: address,
        rawBytes: p.subarray(2)
      };
    }
    if (v0 === 0x1c && v1 === 0xba) {
      return {
        valid: true,
        kind: "transparent_p2sh",
        network: "testnet",
        isShielded: false,
        supportsMemo: false,
        normalized: address,
        rawBytes: p.subarray(2)
      };
    }

    return {
      valid: false,
      kind: "invalid",
      errorCode: "UNKNOWN_BASE58_VERSION",
      error: `Unrecognized Base58Check Zcash version bytes [0x${v0.toString(16)}, 0x${v1.toString(16)}]`
    };
  }

  return {
    valid: false,
    kind: "invalid",
    errorCode: "UNKNOWN_ADDRESS_FORMAT",
    error: "Unrecognized Zcash address prefix or encoding"
  };
}
