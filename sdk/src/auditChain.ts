import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign,
  verify,
  type KeyObject
} from "node:crypto";

/**
 * Tamper-Evident Ed25519 + SHA-256 Hash-Chained Audit Ledger for Shielded Agent Payments.
 *
 * Logs every HTTP 402 decision (ALLOW_SHIELDED, BLOCK_TRANSPARENT_DOWNGRADE,
 * BLOCK_PROMPT_INJECTION, BLOCK_ZIP321_INVALID, SETTLED_HTTP_200, BLOCKED_HTTP_403)
 * without exposing private viewing keys or raw user secrets (hashes URI/recipient).
 */

export interface AuditEventPayload {
  action: string;
  verdict: string;
  uriSha256: string;
  selectedPools: string[];
  totalZatoshis: string;
  threatCodes: string[];
  httpStatus?: number;
  challengeId?: string;
}

export interface AuditChainEntry {
  seq: number;
  timestampIso: string;
  prevHash: string;
  payload: AuditEventPayload;
  eventHash: string;
  signatureBase64: string;
}

export interface AuditVerificationResult {
  valid: boolean;
  checkedEntries: number;
  failedSeq?: number;
  reason?: string;
}

const GENESIS_HASH = "0".repeat(64);

function canonicalizeEvent(
  seq: number,
  timestampIso: string,
  prevHash: string,
  payload: AuditEventPayload
): string {
  return JSON.stringify({
    seq,
    timestampIso,
    prevHash,
    payload: {
      action: payload.action,
      verdict: payload.verdict,
      uriSha256: payload.uriSha256,
      selectedPools: payload.selectedPools,
      totalZatoshis: payload.totalZatoshis,
      threatCodes: payload.threatCodes,
      httpStatus: payload.httpStatus ?? null,
      challengeId: payload.challengeId ?? null
    }
  });
}

export function sha256Hex(data: string | Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

export class Ed25519AuditChain {
  private readonly privateKey: KeyObject;
  private readonly publicKey: KeyObject;
  public readonly publicKeyPem: string;
  private readonly entries: AuditChainEntry[] = [];

  constructor(privateKeyPem?: string) {
    if (privateKeyPem) {
      this.privateKey = createPrivateKey(privateKeyPem);
      this.publicKey = createPublicKey(this.privateKey);
    } else {
      const pair = generateKeyPairSync("ed25519");
      this.privateKey = pair.privateKey;
      this.publicKey = pair.publicKey;
    }
    this.publicKeyPem = this.publicKey
      .export({ type: "spki", format: "pem" })
      .toString();
  }

  public append(payload: AuditEventPayload, timestampIso = new Date().toISOString()): AuditChainEntry {
    const seq = this.entries.length + 1;
    const prevHash =
      this.entries.length === 0
        ? GENESIS_HASH
        : this.entries[this.entries.length - 1]!.eventHash;

    const canonical = canonicalizeEvent(seq, timestampIso, prevHash, payload);
    const eventHash = sha256Hex(canonical);
    const sig = sign(null, Buffer.from(eventHash, "utf8"), this.privateKey);

    const entry: AuditChainEntry = {
      seq,
      timestampIso,
      prevHash,
      payload,
      eventHash,
      signatureBase64: sig.toString("base64")
    };
    this.entries.push(entry);
    return entry;
  }

  public getEntries(): readonly AuditChainEntry[] {
    return this.entries;
  }

  public verifyAll(): AuditVerificationResult {
    return verifyAuditChain(this.entries, this.publicKeyPem);
  }
}

export function verifyAuditChain(
  entries: readonly AuditChainEntry[],
  publicKeyPem: string
): AuditVerificationResult {
  const pubKey = createPublicKey(publicKeyPem);
  let expectedPrev = GENESIS_HASH;

  for (let i = 0; i < entries.length; i++) {
    const e = entries[i]!;
    if (e.seq !== i + 1) {
      return {
        valid: false,
        checkedEntries: i,
        failedSeq: e.seq,
        reason: `Sequence mismatch at index ${i}: expected ${i + 1}, got ${e.seq}`
      };
    }
    if (e.prevHash !== expectedPrev) {
      return {
        valid: false,
        checkedEntries: i,
        failedSeq: e.seq,
        reason: `Broken SHA-256 hash chain at seq ${e.seq}`
      };
    }
    const canonical = canonicalizeEvent(
      e.seq,
      e.timestampIso,
      e.prevHash,
      e.payload
    );
    const recomputed = sha256Hex(canonical);
    if (recomputed !== e.eventHash) {
      return {
        valid: false,
        checkedEntries: i,
        failedSeq: e.seq,
        reason: `Payload hash tamper detected at seq ${e.seq}`
      };
    }
    const sigOk = verify(
      null,
      Buffer.from(e.eventHash, "utf8"),
      pubKey,
      Buffer.from(e.signatureBase64, "base64")
    );
    if (!sigOk) {
      return {
        valid: false,
        checkedEntries: i,
        failedSeq: e.seq,
        reason: `Invalid Ed25519 signature at seq ${e.seq}`
      };
    }
    expectedPrev = e.eventHash;
  }

  return {
    valid: true,
    checkedEntries: entries.length
  };
}
