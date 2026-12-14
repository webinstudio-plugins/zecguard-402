import {
  classifyZcashAddress,
  type ZcashAddressClassification,
  type ZcashNetwork
} from "./zip316.js";

/**
 * Strict RFC / ZIP-321 Payment Request URI Parser & Canonical Serializer.
 * Spec: https://zips.z.cash/zip-0321
 *
 * Enforces:
 * - Strict `zcash:` scheme (rejects `zcash://` authority, fragments `#`, whitespace/control/non-ASCII)
 * - Exact `BigInt` zatoshi integer arithmetic (1 ZEC = 100,000,000 zatoshis, max 21,000,000 ZEC)
 * - Unpadded RFC 4648 §5 base64url memos (<= 512 bytes decoded, canonical trailing zero bits)
 * - Strict `paramindex` grammar ("." NONZERO 0*3DIGIT -> .1 .. .9999)
 * - Duplicate parameter rejection (including hier-part address + ?address= collision)
 * - Orphan parameter rejection (every index with params MUST have an address)
 * - Percent-encoding forbidden outside `qchar` fields (label, message, otherparam)
 * - Strict `req-*` unknown critical parameter rejection + `amount`/`req-asset` conflict rejection
 * - Transparent + memo prohibition per ZIP-321
 * - Sprout rejection (ZIP-211) & cross-network mixing rejection
 */

export const ZATOSHIS_PER_ZEC = 100_000_000n;
export const MAX_ZEC_ZATOSHIS = 21_000_000n * ZATOSHIS_PER_ZEC; // 2,100,000,000,000,000n
export const MAX_MEMO_BYTES = 512;

export interface Zip321Payment {
  /** 0 represents the unindexed/default payment; 1..9999 represent .1 .. .9999 */
  paramIndex: number;
  address: string;
  addressInfo: Extract<ZcashAddressClassification, { valid: true }>;
  /** Exact integer zatoshis via BigInt (undefined if amount omitted per ZIP-321 optional amount) */
  amountZatoshis?: bigint;
  /** Canonical decimal ZEC string if amount present */
  amountZec?: string;
  /** Decoded raw memo bytes (<= 512 bytes) */
  memoBytes?: Uint8Array;
  /** UTF-8 decoded memo text (if valid UTF-8) */
  memoText?: string;
  /** Raw unpadded base64url memo string */
  memoBase64Url?: string;
  label?: string;
  message?: string;
  otherParams: Record<string, string>;
}

export interface Zip321ParseRequest {
  rawUri: string;
  network: ZcashNetwork;
  payments: Zip321Payment[];
  totalZatoshis: bigint;
}

export type Zip321ParseResult =
  | { ok: true; request: Zip321ParseRequest }
  | {
      ok: false;
      errorCode: string;
      message: string;
      detail?: string;
    };

export interface Zip321ParseOptions {
  /** If specified, reject any address belonging to a different Zcash network. */
  expectedNetwork?: ZcashNetwork;
  /** Optional allowlist of supported `req-*` extension parameter base names (default: empty). */
  supportedReqParams?: readonly string[];
  /** Maximum total payments permitted in a single URI (default: 2109 per ZIP-321 Sapling note). */
  maxPayments?: number;
}

const AMOUNT_REGEX = /^[0-9]+(?:\.[0-9]{1,8})?$/;
const BASE64URL_UNPADDED_REGEX = /^[A-Za-z0-9_-]*$/;
const ADDRESS_CHARS_REGEX = /^[A-Za-z0-9]+$/;
const PARAM_INDEX_REGEX = /^[1-9][0-9]{0,3}$/;
const PARAM_NAME_REGEX = /^[A-Za-z][A-Za-z0-9-]*$/;

const UTF8_FATAL_DECODER = new TextDecoder("utf-8", { fatal: true });

export function parseZecAmountToZatoshis(
  amountStr: string
): { ok: true; zatoshis: bigint; canonical: string } | { ok: false; errorCode: string; message: string } {
  if (!AMOUNT_REGEX.test(amountStr)) {
    return {
      ok: false,
      errorCode: "ZIP321_INVALID_AMOUNT_SYNTAX",
      message: `Amount '${amountStr}' violates ZIP-321 grammar (1*DIGIT [ "." 1*8DIGIT ])`
    };
  }

  const dotIdx = amountStr.indexOf(".");
  let wholePart: string;
  let fracPart: string;
  if (dotIdx === -1) {
    wholePart = amountStr;
    fracPart = "";
  } else {
    wholePart = amountStr.slice(0, dotIdx);
    fracPart = amountStr.slice(dotIdx + 1);
  }

  // Prevent gigantic DoS integer strings before BigInt parsing
  const trimmedWhole = wholePart.replace(/^0+(?=\d)/, "");
  if (trimmedWhole.length > 10) {
    return {
      ok: false,
      errorCode: "ZIP321_AMOUNT_EXCEEDS_MAX_MONEY",
      message: `Amount '${amountStr}' exceeds Zcash MAX_MONEY (21,000,000 ZEC)`
    };
  }

  const wholeBig = BigInt(trimmedWhole);
  const fracPadded = fracPart.padEnd(8, "0");
  const fracBig = BigInt(fracPadded);
  const zatoshis = wholeBig * ZATOSHIS_PER_ZEC + fracBig;

  if (zatoshis < 0n || zatoshis > MAX_ZEC_ZATOSHIS) {
    return {
      ok: false,
      errorCode: "ZIP321_AMOUNT_EXCEEDS_MAX_MONEY",
      message: `Amount '${amountStr}' (${zatoshis} zatoshis) exceeds Zcash MAX_MONEY (21,000,000 ZEC)`
    };
  }

  return {
    ok: true,
    zatoshis,
    canonical: formatZatoshisToZec(zatoshis)
  };
}

export function formatZatoshisToZec(zatoshis: bigint): string {
  if (zatoshis < 0n || zatoshis > MAX_ZEC_ZATOSHIS) {
    throw new RangeError(`Zatoshis ${zatoshis} out of Zcash MAX_MONEY range`);
  }
  const whole = zatoshis / ZATOSHIS_PER_ZEC;
  const frac = zatoshis % ZATOSHIS_PER_ZEC;
  if (frac === 0n) {
    return whole.toString();
  }
  const fracStr = frac.toString().padStart(8, "0").replace(/0+$/, "");
  return `${whole.toString()}.${fracStr}`;
}

export function encodeBase64UrlUnpadded(bytes: Uint8Array): string {
  return Buffer.from(bytes)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

export function decodeBase64UrlUnpaddedStrict(
  encoded: string
): { ok: true; bytes: Uint8Array } | { ok: false; errorCode: string; message: string } {
  if (!BASE64URL_UNPADDED_REGEX.test(encoded)) {
    return {
      ok: false,
      errorCode: "ZIP321_INVALID_MEMO_BASE64URL",
      message: "Memo contains disallowed characters (standard base64 '+', '/', padding '=', or non-base64url chars are forbidden)"
    };
  }
  if (encoded.length % 4 === 1) {
    return {
      ok: false,
      errorCode: "ZIP321_INVALID_MEMO_BASE64URL",
      message: "Unpadded base64url string has impossible length (mod 4 === 1)"
    };
  }

  // Convert unpadded base64url -> standard base64 and verify canonical round-trip (rejects non-zero trailing bits)
  const padded = encoded
    .replace(/-/g, "+")
    .replace(/_/g, "/")
    .padEnd(encoded.length + ((4 - (encoded.length % 4)) % 4), "=");
  const bytes = new Uint8Array(Buffer.from(padded, "base64"));

  const roundTrip = encodeBase64UrlUnpadded(bytes);
  if (roundTrip !== encoded) {
    return {
      ok: false,
      errorCode: "ZIP321_NON_CANONICAL_MEMO_BASE64URL",
      message: "Memo base64url contains non-zero trailing padding bits (malleability vector)"
    };
  }

  if (bytes.length > MAX_MEMO_BYTES) {
    return {
      ok: false,
      errorCode: "ZIP321_MEMO_TOO_LONG",
      message: `Decoded memo is ${bytes.length} bytes, exceeding ZIP-321 maximum of ${MAX_MEMO_BYTES} bytes`
    };
  }

  return { ok: true, bytes };
}

function decodeQCharStrict(
  raw: string
): { ok: true; decoded: string } | { ok: false; errorCode: string; message: string } {
  // Validate RFC 3986 qchar / percent encoding without permissive fallback
  const outBytes: number[] = [];
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i]!;
    const code = raw.charCodeAt(i);
    if (code < 0x21 || code > 0x7e) {
      return {
        ok: false,
        errorCode: "ZIP321_INVALID_QCHAR",
        message: `Illegal unencoded character 0x${code.toString(16)} in qchar parameter`
      };
    }
    if (ch === "%") {
      if (i + 2 >= raw.length) {
        return {
          ok: false,
          errorCode: "ZIP321_MALFORMED_PERCENT_ENCODING",
          message: "Truncated percent-encoding sequence in qchar parameter"
        };
      }
      const hex = raw.slice(i + 1, i + 3);
      if (!/^[0-9A-Fa-f]{2}$/.test(hex)) {
        return {
          ok: false,
          errorCode: "ZIP321_MALFORMED_PERCENT_ENCODING",
          message: `Invalid percent-encoding '%${hex}' in qchar parameter`
        };
      }
      outBytes.push(parseInt(hex, 16));
      i += 2;
    } else if (ch === "&" || ch === "#" || ch === "[" || ch === "]") {
      return {
        ok: false,
        errorCode: "ZIP321_INVALID_QCHAR",
        message: `Disallowed raw character '${ch}' in qchar parameter`
      };
    } else {
      outBytes.push(code);
    }
  }

  try {
    const decoded = UTF8_FATAL_DECODER.decode(new Uint8Array(outBytes));
    return { ok: true, decoded };
  } catch {
    return {
      ok: false,
      errorCode: "ZIP321_INVALID_UTF8_QCHAR",
      message: "Percent-decoded qchar parameter is not valid UTF-8"
    };
  }
}

export function parseZip321Uri(
  uri: string,
  options: Zip321ParseOptions = {}
): Zip321ParseResult {
  if (typeof uri !== "string" || uri.length === 0) {
    return {
      ok: false,
      errorCode: "ZIP321_EMPTY_URI",
      message: "Payment URI is empty"
    };
  }

  // Reject any non-ASCII, whitespace, control, or invisible characters in raw URI immediately
  for (let i = 0; i < uri.length; i++) {
    const c = uri.charCodeAt(i);
    if (c < 0x21 || c > 0x7e) {
      return {
        ok: false,
        errorCode: "ZIP321_ILLEGAL_URI_CHAR",
        message: `Raw ZIP-321 URI contains illegal character U+${c.toString(16).toUpperCase().padStart(4, "0")} at offset ${i}`
      };
    }
  }

  if (uri.includes("#")) {
    return {
      ok: false,
      errorCode: "ZIP321_FRAGMENT_FORBIDDEN",
      message: "ZIP-321 URIs must not contain '#' fragment components"
    };
  }

  // ABNF "zcash:" scheme check (case-insensitive per RFC 5234 / RFC 3986)
  if (uri.length < 7 || uri.slice(0, 6).toLowerCase() !== "zcash:") {
    return {
      ok: false,
      errorCode: "ZIP321_INVALID_SCHEME",
      message: "URI must start with the 'zcash:' scheme"
    };
  }

  const rest = uri.slice(6);
  if (rest.startsWith("//")) {
    return {
      ok: false,
      errorCode: "ZIP321_AUTHORITY_FORBIDDEN",
      message: "ZIP-321 URIs are non-hierarchical and MUST NOT contain '//' authority syntax"
    };
  }

  const qIdx = rest.indexOf("?");
  const hierAddr = qIdx === -1 ? rest : rest.slice(0, qIdx);
  const queryStr = qIdx === -1 ? null : rest.slice(qIdx + 1);

  if (hierAddr.length === 0 && (queryStr === null || queryStr.length === 0)) {
    return {
      ok: false,
      errorCode: "ZIP321_MISSING_RECIPIENT",
      message: "ZIP-321 URI contains neither a hier-part address nor query parameters"
    };
  }

  const supportedReq = new Set(options.supportedReqParams ?? []);
  const maxPayments = options.maxPayments ?? 2109;

  interface Bucket {
    seenKeys: Set<string>;
    address?: string;
    amountRaw?: string;
    memoRaw?: string;
    label?: string;
    message?: string;
    hasReqAsset?: boolean;
    otherParams: Record<string, string>;
  }

  const buckets = new Map<number, Bucket>();
  const getBucket = (idx: number): Bucket => {
    let b = buckets.get(idx);
    if (!b) {
      b = { seenKeys: new Set<string>(), otherParams: {} };
      buckets.set(idx, b);
    }
    return b;
  };

  if (hierAddr.length > 0) {
    if (!ADDRESS_CHARS_REGEX.test(hierAddr)) {
      return {
        ok: false,
        errorCode: "ZIP321_INVALID_ADDRESS_SYNTAX",
        message: "hier-part zcashaddress contains disallowed characters (percent-encoding is forbidden in addresses)"
      };
    }
    const b0 = getBucket(0);
    b0.seenKeys.add("address");
    b0.address = hierAddr;
  }

  if (queryStr !== null) {
    if (queryStr.length === 0) {
      return {
        ok: false,
        errorCode: "ZIP321_EMPTY_QUERY",
        message: "Trailing '?' with empty query string is invalid in strict ZIP-321"
      };
    }

    const segments = queryStr.split("&");
    for (const seg of segments) {
      if (seg.length === 0) {
        return {
          ok: false,
          errorCode: "ZIP321_EMPTY_PARAM_SEGMENT",
          message: "Empty query segment (leading, trailing, or consecutive '&') is forbidden"
        };
      }

      const eqIdx = seg.indexOf("=");
      if (eqIdx === -1) {
        return {
          ok: false,
          errorCode: "ZIP321_MISSING_EQUALS",
          message: `Query parameter '${seg}' is missing '=' delimiter`
        };
      }

      const fullKey = seg.slice(0, eqIdx);
      const rawVal = seg.slice(eqIdx + 1);

      if (fullKey.includes("%")) {
        return {
          ok: false,
          errorCode: "ZIP321_PERCENT_IN_KEY_FORBIDDEN",
          message: `Percent-encoding is forbidden in parameter key '${fullKey}'`
        };
      }

      // Split base key and optional paramindex
      const dotIdx = fullKey.indexOf(".");
      let baseKey: string;
      let paramIndex = 0;

      if (dotIdx === -1) {
        baseKey = fullKey;
      } else {
        baseKey = fullKey.slice(0, dotIdx);
        const idxPart = fullKey.slice(dotIdx + 1);
        if (!PARAM_INDEX_REGEX.test(idxPart)) {
          return {
            ok: false,
            errorCode: "ZIP321_INVALID_PARAMINDEX",
            message: `Invalid paramindex '.${idxPart}' on key '${fullKey}' (must be .1 .. .9999 with no leading zero)`
          };
        }
        paramIndex = parseInt(idxPart, 10);
      }

      if (!PARAM_NAME_REGEX.test(baseKey)) {
        return {
          ok: false,
          errorCode: "ZIP321_INVALID_PARAM_NAME",
          message: `Invalid parameter name '${baseKey}'`
        };
      }

      const bucket = getBucket(paramIndex);
      if (bucket.seenKeys.has(baseKey)) {
        return {
          ok: false,
          errorCode: "ZIP321_DUPLICATE_PARAMETER",
          message: `Duplicate parameter '${fullKey}' violates ZIP-321 uniqueness rule`
        };
      }
      bucket.seenKeys.add(baseKey);

      if (baseKey === "address") {
        if (!ADDRESS_CHARS_REGEX.test(rawVal)) {
          return {
            ok: false,
            errorCode: "ZIP321_INVALID_ADDRESS_SYNTAX",
            message: `Parameter '${fullKey}' contains illegal characters (percent-encoding forbidden)`
          };
        }
        bucket.address = rawVal;
      } else if (baseKey === "amount") {
        if (rawVal.includes("%")) {
          return {
            ok: false,
            errorCode: "ZIP321_PERCENT_IN_AMOUNT_FORBIDDEN",
            message: `Percent-encoding is forbidden in '${fullKey}'`
          };
        }
        bucket.amountRaw = rawVal;
      } else if (baseKey === "memo") {
        if (rawVal.includes("%")) {
          return {
            ok: false,
            errorCode: "ZIP321_PERCENT_IN_MEMO_FORBIDDEN",
            message: `Percent-encoding is forbidden in '${fullKey}'`
          };
        }
        bucket.memoRaw = rawVal;
      } else if (baseKey === "label") {
        const dec = decodeQCharStrict(rawVal);
        if (!dec.ok) return dec;
        bucket.label = dec.decoded;
      } else if (baseKey === "message") {
        const dec = decodeQCharStrict(rawVal);
        if (!dec.ok) return dec;
        bucket.message = dec.decoded;
      } else if (baseKey.startsWith("req-")) {
        if (!supportedReq.has(baseKey)) {
          return {
            ok: false,
            errorCode: "ZIP321_UNKNOWN_REQUIRED_PARAM",
            message: `Unsupported critical required parameter '${fullKey}' — ZIP-321 mandates rejecting entire URI`
          };
        }
        if (baseKey === "req-asset") {
          bucket.hasReqAsset = true;
        }
        const dec = decodeQCharStrict(rawVal);
        if (!dec.ok) return dec;
        bucket.otherParams[baseKey] = dec.decoded;
      } else {
        const dec = decodeQCharStrict(rawVal);
        if (!dec.ok) return dec;
        bucket.otherParams[baseKey] = dec.decoded;
      }
    }
  }

  if (buckets.size === 0) {
    return {
      ok: false,
      errorCode: "ZIP321_NO_PAYMENTS",
      message: "ZIP-321 URI contains zero payments"
    };
  }
  if (buckets.size > maxPayments) {
    return {
      ok: false,
      errorCode: "ZIP321_TOO_MANY_PAYMENTS",
      message: `URI requests ${buckets.size} payments, exceeding limit of ${maxPayments}`
    };
  }

  const sortedIndices = [...buckets.keys()].sort((a, b) => a - b);
  const payments: Zip321Payment[] = [];
  let detectedNetwork: ZcashNetwork | null = options.expectedNetwork ?? null;
  let totalZatoshis = 0n;

  for (const idx of sortedIndices) {
    const bucket = buckets.get(idx)!;
    if (!bucket.address) {
      const idxLabel = idx === 0 ? "(default index)" : `.${idx}`;
      return {
        ok: false,
        errorCode: "ZIP321_MISSING_ADDRESS_FOR_INDEX",
        message: `Parameters present at paramindex ${idxLabel} without a matching address parameter`
      };
    }

    if (bucket.hasReqAsset && bucket.amountRaw !== undefined) {
      return {
        ok: false,
        errorCode: "ZIP321_AMOUNT_AND_ASSET_CONFLICT",
        message: `Both 'amount' and 'req-asset' specified at paramindex ${idx} (prohibited by ZIP-321)`
      };
    }

    const addrInfo = classifyZcashAddress(bucket.address);
    if (!addrInfo.valid) {
      return {
        ok: false,
        errorCode: addrInfo.errorCode,
        message: `Invalid Zcash address at paramindex ${idx}: ${addrInfo.error}`,
        detail: bucket.address
      };
    }

    if (detectedNetwork === null) {
      detectedNetwork = addrInfo.network;
    } else if (detectedNetwork !== addrInfo.network) {
      return {
        ok: false,
        errorCode: "ZIP321_NETWORK_MISMATCH",
        message: `Network mismatch at paramindex ${idx}: expected '${detectedNetwork}', got '${addrInfo.network}'`
      };
    }

    let amountZatoshis: bigint | undefined;
    let amountZec: string | undefined;
    if (bucket.amountRaw !== undefined) {
      const amt = parseZecAmountToZatoshis(bucket.amountRaw);
      if (!amt.ok) return amt;
      amountZatoshis = amt.zatoshis;
      amountZec = amt.canonical;
      totalZatoshis += amountZatoshis;
      if (totalZatoshis > MAX_ZEC_ZATOSHIS) {
        return {
          ok: false,
          errorCode: "ZIP321_TOTAL_EXCEEDS_MAX_MONEY",
          message: "Aggregate multi-payment total exceeds Zcash MAX_MONEY (21,000,000 ZEC)"
        };
      }
    }

    let memoBytes: Uint8Array | undefined;
    let memoText: string | undefined;
    let memoBase64Url: string | undefined;
    if (bucket.memoRaw !== undefined) {
      if (!addrInfo.supportsMemo) {
        return {
          ok: false,
          errorCode: "ZIP321_MEMO_ON_TRANSPARENT_FORBIDDEN",
          message: `ZIP-321 forbids attaching a memo to a transparent address (${addrInfo.kind}) at paramindex ${idx}`
        };
      }
      const m = decodeBase64UrlUnpaddedStrict(bucket.memoRaw);
      if (!m.ok) return m;
      memoBytes = m.bytes;
      memoBase64Url = bucket.memoRaw;
      try {
        memoText = UTF8_FATAL_DECODER.decode(memoBytes);
      } catch {
        // Binary memos are allowed in ZIP-321; omit memoText if non-UTF-8 binary
      }
    }

    payments.push({
      paramIndex: idx,
      address: bucket.address,
      addressInfo: addrInfo,
      amountZatoshis,
      amountZec,
      memoBytes,
      memoText,
      memoBase64Url,
      label: bucket.label,
      message: bucket.message,
      otherParams: bucket.otherParams
    });
  }

  return {
    ok: true,
    request: {
      rawUri: uri,
      network: detectedNetwork!,
      payments,
      totalZatoshis
    }
  };
}

export interface SerializePaymentInput {
  address: string;
  amountZatoshis?: bigint;
  memo?: string | Uint8Array;
  label?: string;
  message?: string;
}

function encodeQChar(value: string): string {
  return encodeURIComponent(value).replace(/[!'()*]/g, (c) =>
    "%" + c.charCodeAt(0).toString(16).toUpperCase()
  );
}

/**
 * Canonical ZIP-321 serializer with pre-serialization validation.
 */
export function serializeZip321Uri(payments: SerializePaymentInput[]): string {
  if (payments.length === 0) {
    throw new Error("At least one payment is required to serialize a ZIP-321 URI");
  }

  const queryParts: string[] = [];
  let hierAddr = "";

  for (let i = 0; i < payments.length; i++) {
    const p = payments[i]!;
    const suffix = i === 0 ? "" : `.${i}`;
    if (i === 0 && payments.length === 1) {
      hierAddr = p.address;
    } else {
      queryParts.push(`address${suffix}=${p.address}`);
    }

    if (p.amountZatoshis !== undefined) {
      queryParts.push(`amount${suffix}=${formatZatoshisToZec(p.amountZatoshis)}`);
    }
    if (p.memo !== undefined) {
      const bytes =
        typeof p.memo === "string"
          ? new TextEncoder().encode(p.memo)
          : p.memo;
      if (bytes.length > MAX_MEMO_BYTES) {
        throw new RangeError(
          `Memo length ${bytes.length} exceeds ZIP-321 maximum of ${MAX_MEMO_BYTES} bytes`
        );
      }
      queryParts.push(`memo${suffix}=${encodeBase64UrlUnpadded(bytes)}`);
    }
    if (p.label !== undefined) {
      queryParts.push(`label${suffix}=${encodeQChar(p.label)}`);
    }
    if (p.message !== undefined) {
      queryParts.push(`message${suffix}=${encodeQChar(p.message)}`);
    }
  }

  const uri =
    queryParts.length > 0
      ? `zcash:${hierAddr}?${queryParts.join("&")}`
      : `zcash:${hierAddr}`;

  const check = parseZip321Uri(uri);
  if (!check.ok) {
    throw new Error(
      `Serialized ZIP-321 URI failed self-verification [${check.errorCode}]: ${check.message}`
    );
  }
  return uri;
}
