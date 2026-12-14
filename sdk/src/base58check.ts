import { createHash } from "node:crypto";

const BASE58_ALPHABET =
  "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE58_MAP = new Int8Array(128).fill(-1);
for (let i = 0; i < BASE58_ALPHABET.length; i++) {
  BASE58_MAP[BASE58_ALPHABET.charCodeAt(i)] = i;
}

function sha256d(data: Uint8Array): Uint8Array {
  const first = createHash("sha256").update(data).digest();
  return new Uint8Array(createHash("sha256").update(first).digest());
}

export function base58CheckEncode(payload: Uint8Array): string {
  const checksum = sha256d(payload);
  const full = new Uint8Array(payload.length + 4);
  full.set(payload, 0);
  full.set(checksum.subarray(0, 4), payload.length);

  let leadingZeros = 0;
  while (leadingZeros < full.length && full[leadingZeros] === 0) {
    leadingZeros++;
  }

  let num = 0n;
  for (let i = 0; i < full.length; i++) {
    num = (num << 8n) | BigInt(full[i]!);
  }

  let encoded = "";
  while (num > 0n) {
    const rem = Number(num % 58n);
    num = num / 58n;
    encoded = BASE58_ALPHABET[rem]! + encoded;
  }

  return "1".repeat(leadingZeros) + encoded;
}

export function base58CheckDecode(
  input: string
): { ok: true; payload: Uint8Array } | { ok: false; error: string } {
  if (input.length < 6) {
    return { ok: false, error: "Base58Check string too short" };
  }

  let leadingOnes = 0;
  while (leadingOnes < input.length && input[leadingOnes] === "1") {
    leadingOnes++;
  }

  let num = 0n;
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    if (code >= 128) {
      return { ok: false, error: "Base58Check contains non-ASCII character" };
    }
    const digit = BASE58_MAP[code]!;
    if (digit === -1) {
      return { ok: false, error: `Invalid Base58 character '${input[i]}'` };
    }
    num = num * 58n + BigInt(digit);
  }

  const rawBytes: number[] = [];
  while (num > 0n) {
    rawBytes.push(Number(num & 0xffn));
    num >>= 8n;
  }
  rawBytes.reverse();

  const decoded = new Uint8Array(leadingOnes + rawBytes.length);
  decoded.set(rawBytes, leadingOnes);

  if (decoded.length < 5) {
    return { ok: false, error: "Base58Check decoded length too short for checksum" };
  }

  const payload = decoded.subarray(0, decoded.length - 4);
  const providedChecksum = decoded.subarray(decoded.length - 4);
  const expectedChecksum = sha256d(payload);

  for (let i = 0; i < 4; i++) {
    if (providedChecksum[i] !== expectedChecksum[i]) {
      return { ok: false, error: "Invalid Base58Check SHA-256d checksum" };
    }
  }

  return { ok: true, payload };
}
