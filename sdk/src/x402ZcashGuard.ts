import {
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  sign,
  verify,
  type KeyObject
} from "node:crypto";
import {
  createServer,
  type IncomingMessage,
  type Server,
  type ServerResponse
} from "node:http";
import type { AddressInfo } from "node:net";
import { Ed25519AuditChain, sha256Hex } from "./auditChain.js";
import {
  evaluateShieldedPaymentUri,
  type ShieldedGuardDecision,
  type ShieldedPolicyConfig
} from "./shieldedGuard.js";

/**
 * Shielded-Only `x402` Autonomous Agent Payment Middleware (HTTP 402 -> 200 / 403).
 *
 * Protocol flow:
 * 1. Client agent requests protected API route.
 * 2. Server responds HTTP 402 Payment Required with:
 *      - `X-Payment-Protocol: x402-zcash-shielded/1`
 *      - `X-Zcash-Challenge-Id: <random hex>`
 *      - `X-Zcash-Payment-URI: zcash:u1...?amount=...&memo=...`
 *      - `X-Zcash-Min-Pool: orchard`
 * 3. Client agent runs ZecGuard-402 firewall (`evaluateShieldedPaymentUri`):
 *      - If hostile (transparent downgrade, invalid ZIP-321/Bech32m, prompt injection, over cap):
 *        ABORTS payment before signing, logs signed tamper-evident incident, returns clientBlocked=true.
 *      - If valid shielded Orchard/Sapling request:
 *        Constructs signed shielded settlement commitment proof (`X-Zcash-Payment-Proof`) and retries.
 * 4. Server validates challenge (anti-replay), Ed25519 agent commitment, and shielded pool policy:
 *      - Valid -> HTTP 200 OK with protected JSON payload + settlement receipt.
 *      - Forged/replayed/transparent -> HTTP 403 Forbidden.
 */

export interface X402RouteChallenge {
  path: string;
  paymentUri: string;
  minPool: "orchard" | "sapling";
  protectedPayload: Record<string, unknown>;
}

export interface X402PaymentProofHeader {
  challengeId: string;
  uriSha256: string;
  selectedPool: "orchard" | "sapling";
  shieldedTxCommitment: string;
  agentPublicKeyPem: string;
  signatureBase64: string;
}

export interface ShieldedX402ServerHandle {
  server: Server;
  baseUrl: string;
  port: number;
  close: () => Promise<void>;
}

interface ActiveChallenge {
  challengeId: string;
  path: string;
  uriSha256: string;
  minPool: "orchard" | "sapling";
  used: boolean;
}

export async function startShieldedX402Server(
  routes: X402RouteChallenge[]
): Promise<ShieldedX402ServerHandle> {
  const routeMap = new Map<string, X402RouteChallenge>();
  for (const r of routes) routeMap.set(r.path, r);
  const challenges = new Map<string, ActiveChallenge>();

  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const reqPath = (req.url ?? "/").split("?")[0] ?? "/";
    const route = routeMap.get(reqPath);
    if (!route) {
      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "NOT_FOUND" }));
      return;
    }

    const proofHeader = req.headers["x-zcash-payment-proof"];
    if (!proofHeader || typeof proofHeader !== "string") {
      const challengeId = randomBytes(16).toString("hex");
      challenges.set(challengeId, {
        challengeId,
        path: reqPath,
        uriSha256: sha256Hex(route.paymentUri),
        minPool: route.minPool,
        used: false
      });
      res.writeHead(402, {
        "Content-Type": "application/json",
        "X-Payment-Protocol": "x402-zcash-shielded/1",
        "X-Zcash-Challenge-Id": challengeId,
        "X-Zcash-Payment-URI": route.paymentUri,
        "X-Zcash-Min-Pool": route.minPool
      });
      res.end(
        JSON.stringify({
          status: 402,
          protocol: "x402-zcash-shielded/1",
          challengeId,
          paymentUri: route.paymentUri,
          minPool: route.minPool
        })
      );
      return;
    }

    // Verify submitted shielded payment proof -> 200 OK or 403 Forbidden
    let parsedProof: X402PaymentProofHeader;
    try {
      parsedProof = JSON.parse(
        Buffer.from(proofHeader, "base64url").toString("utf8")
      ) as X402PaymentProofHeader;
    } catch {
      res.writeHead(403, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "FORBIDDEN_MALFORMED_PROOF" }));
      return;
    }

    const active = challenges.get(parsedProof.challengeId);
    if (!active || active.used || active.path !== reqPath) {
      res.writeHead(403, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          error: "FORBIDDEN_INVALID_OR_REPLAYED_CHALLENGE"
        })
      );
      return;
    }

    if (parsedProof.uriSha256 !== active.uriSha256) {
      res.writeHead(403, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "FORBIDDEN_URI_DIGEST_MISMATCH" }));
      return;
    }

    if (active.minPool === "orchard" && parsedProof.selectedPool !== "orchard") {
      res.writeHead(403, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "FORBIDDEN_POOL_DOWNGRADE" }));
      return;
    }

    // Server independently verifies ZIP-321 URI is shielded-compliant
    const serverCheck = evaluateShieldedPaymentUri(route.paymentUri, {
      blockTransparentDowngrade: true,
      requireOrchardReceiver: active.minPool === "orchard"
    });
    if (!serverCheck.allowed) {
      res.writeHead(403, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          error: "FORBIDDEN_SERVER_POLICY_REJECT",
          verdict: serverCheck.verdict
        })
      );
      return;
    }

    // Verify Ed25519 signature on commitment
    try {
      const pubKey = createPublicKey(parsedProof.agentPublicKeyPem);
      const signingMsg = `${parsedProof.challengeId}:${parsedProof.uriSha256}:${parsedProof.selectedPool}:${parsedProof.shieldedTxCommitment}`;
      const ok = verify(
        null,
        Buffer.from(signingMsg, "utf8"),
        pubKey,
        Buffer.from(parsedProof.signatureBase64, "base64")
      );
      if (!ok) {
        res.writeHead(403, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "FORBIDDEN_INVALID_SIGNATURE" }));
        return;
      }
    } catch {
      res.writeHead(403, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "FORBIDDEN_SIGNATURE_VERIFY_ERROR" }));
      return;
    }

    active.used = true;
    res.writeHead(200, {
      "Content-Type": "application/json",
      "X-Zcash-Settlement-Pool": parsedProof.selectedPool,
      "X-Zcash-Receipt-Id": sha256Hex(
        `${active.challengeId}:${parsedProof.shieldedTxCommitment}`
      ).slice(0, 32)
    });
    res.end(
      JSON.stringify({
        status: 200,
        settledPool: parsedProof.selectedPool,
        challengeId: active.challengeId,
        shieldedTxCommitment: parsedProof.shieldedTxCommitment,
        data: route.protectedPayload
      })
    );
  });

  await new Promise<void>((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve());
  });

  const addr = server.address() as AddressInfo;
  return {
    server,
    port: addr.port,
    baseUrl: `http://127.0.0.1:${addr.port}`,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      })
  };
}

export interface AgentX402Result {
  initialStatus: number;
  finalStatus: number;
  paid: boolean;
  blockedByClientFirewall: boolean;
  guardDecision?: ShieldedGuardDecision;
  challengeId?: string;
  responseBody?: Record<string, unknown>;
}

export class ShieldedX402AgentClient {
  private readonly agentPriv: KeyObject;
  private readonly agentPubPem: string;
  public readonly auditChain: Ed25519AuditChain;
  private readonly policy: ShieldedPolicyConfig;

  constructor(policy: ShieldedPolicyConfig = {}, auditChain?: Ed25519AuditChain) {
    const pair = generateKeyPairSync("ed25519");
    this.agentPriv = pair.privateKey;
    this.agentPubPem = pair.publicKey
      .export({ type: "spki", format: "pem" })
      .toString();
    this.auditChain = auditChain ?? new Ed25519AuditChain();
    this.policy = policy;
  }

  public async fetchProtected(url: string): Promise<AgentX402Result> {
    const initial = await fetch(url);
    if (initial.status !== 402) {
      const body = (await initial.json().catch(() => ({}))) as Record<string, unknown>;
      return {
        initialStatus: initial.status,
        finalStatus: initial.status,
        paid: false,
        blockedByClientFirewall: false,
        responseBody: body
      };
    }

    const challengeId = initial.headers.get("x-zcash-challenge-id") ?? "";
    const paymentUri = initial.headers.get("x-zcash-payment-uri") ?? "";
    const uriDigest = sha256Hex(paymentUri);

    const decision = evaluateShieldedPaymentUri(paymentUri, this.policy);
    if (!decision.allowed) {
      this.auditChain.append({
        action: "X402_CHALLENGE_BLOCKED",
        verdict: decision.verdict,
        uriSha256: uriDigest,
        selectedPools: decision.resolvedPools.map((p) => p.selectedPool),
        totalZatoshis: (decision.request?.totalZatoshis ?? 0n).toString(),
        threatCodes: decision.threats.map((t) => t.code),
        httpStatus: 403,
        challengeId
      });
      return {
        initialStatus: 402,
        finalStatus: 403,
        paid: false,
        blockedByClientFirewall: true,
        guardDecision: decision,
        challengeId
      };
    }

    const pool =
      decision.resolvedPools[0]?.selectedPool === "orchard"
        ? "orchard"
        : "sapling";
    const shieldedTxCommitment = sha256Hex(
      `orchard-commitment:${challengeId}:${uriDigest}`
    );
    const signingMsg = `${challengeId}:${uriDigest}:${pool}:${shieldedTxCommitment}`;
    const signatureBase64 = sign(
      null,
      Buffer.from(signingMsg, "utf8"),
      this.agentPriv
    ).toString("base64");

    const proof: X402PaymentProofHeader = {
      challengeId,
      uriSha256: uriDigest,
      selectedPool: pool,
      shieldedTxCommitment,
      agentPublicKeyPem: this.agentPubPem,
      signatureBase64
    };

    const paidRes = await fetch(url, {
      headers: {
        "X-Zcash-Payment-Proof": Buffer.from(
          JSON.stringify(proof),
          "utf8"
        ).toString("base64url")
      }
    });
    const paidBody = (await paidRes.json().catch(() => ({}))) as Record<
      string,
      unknown
    >;

    this.auditChain.append({
      action: paidRes.status === 200 ? "X402_SETTLED_SHIELDED" : "X402_SERVER_REJECTED",
      verdict: paidRes.status === 200 ? "ALLOW_SHIELDED" : "SERVER_403",
      uriSha256: uriDigest,
      selectedPools: decision.resolvedPools.map((p) => p.selectedPool),
      totalZatoshis: (decision.request?.totalZatoshis ?? 0n).toString(),
      threatCodes: [],
      httpStatus: paidRes.status,
      challengeId
    });

    return {
      initialStatus: 402,
      finalStatus: paidRes.status,
      paid: paidRes.status === 200,
      blockedByClientFirewall: false,
      guardDecision: decision,
      challengeId,
      responseBody: paidBody
    };
  }
}
