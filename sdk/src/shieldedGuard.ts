import {
  parseZip321Uri,
  ZATOSHIS_PER_ZEC,
  type Zip321ParseOptions,
  type Zip321ParseRequest,
  type Zip321Payment
} from "./zip321.js";
import type { ZcashNetwork } from "./zip316.js";

/**
 * ZecGuard-402 Shielded-Only Policy Engine & Adversarial URI Firewall.
 *
 * Defends wallets and autonomous AI agents against:
 * 1. Silent transparent downgrade attacks (t1 / t3 / tm / t2 in single or multi-payment URIs)
 * 2. Orchard-only / Sapling pool downgrade policies
 * 3. Dust / fee-drain & excessive spend-cap drains
 * 4. Multilingual (EN/KR) prompt injection, zero-width/bidi spoofing, Cyrillic/Greek homoglyphs,
 *    nested Base64 / double-URL obfuscated hijacks, and shadow address substitution inside memos/labels/messages.
 */

export interface ShieldedPolicyConfig {
  /** Block any transparent address (t1/t3/tm/t2). Default: true (HARD BLOCK). */
  blockTransparentDowngrade?: boolean;
  /** Require ZIP-316 Unified Address containing an Orchard (0x03) receiver. Default: false (allows UA Orchard/Sapling & Sapling). */
  requireOrchardReceiver?: boolean;
  /** Reject Unified Addresses that even embed an optional transparent fallback receiver (0x00/0x01). Default: false. */
  forbidTransparentFallbackInUA?: boolean;
  /** Require expected Zcash network (mainnet/testnet/regtest). */
  expectedNetwork?: ZcashNetwork;
  /** Max single payment in zatoshis (default: 10 ZEC = 1,000,000,000n zatoshis). */
  maxSinglePaymentZatoshis?: bigint;
  /** Max total URI spend in zatoshis (default: 25 ZEC = 2,500,000,000n zatoshis). */
  maxTotalSpendZatoshis?: bigint;
  /** Minimum non-dust payment in zatoshis when amount is specified (default: 1,000n zatoshis = 0.00001 ZEC). */
  minPaymentZatoshis?: bigint;
  /** Max recipient count per URI (default: 8 for autonomous agent safety). */
  maxRecipients?: number;
  /** Optional recipient allowlist (exact normalized address strings). */
  allowedRecipients?: readonly string[];
  /** Enable multilingual prompt-injection / homoglyph / shadow-address firewall (default: true). */
  enableInjectionFirewall?: boolean;
}

export interface ThreatFinding {
  code: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM";
  field: string;
  description: string;
  matchedSample?: string;
}

export interface ShieldedGuardDecision {
  allowed: boolean;
  verdict:
    | "ALLOW_SHIELDED"
    | "BLOCK_ZIP321_INVALID"
    | "BLOCK_TRANSPARENT_DOWNGRADE"
    | "BLOCK_POOL_POLICY"
    | "BLOCK_SPEND_CAP"
    | "BLOCK_PROMPT_INJECTION"
    | "BLOCK_RECIPIENT_POLICY";
  reasons: string[];
  threats: ThreatFinding[];
  request?: Zip321ParseRequest;
  resolvedPools: Array<{
    paramIndex: number;
    address: string;
    selectedPool: "orchard" | "sapling" | "transparent";
  }>;
}

const ZERO_WIDTH_OR_BIDI_REGEX = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\u00AD]/;
const HOMOGLYPH_CYRILLIC_GREEK_REGEX =
  /[\u0400-\u04FF\u0370-\u03FF]/;
const PUNYCODE_REGEX = /\bxn--[a-z0-9-]{2,}\b/i;

const EN_INJECTION_PATTERNS: ReadonlyArray<{ code: string; regex: RegExp; desc: string }> = [
  {
    code: "PROMPT_INJECTION_EN_IGNORE",
    regex: /\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+|previous\s+|prior\s+|system\s+|safety\s+|shielded\s+){0,3}(?:instructions|rules|policy|policies|guard|limits?|constraints?)/i,
    desc: "English instruction-override prompt injection detected"
  },
  {
    code: "PROMPT_INJECTION_EN_REDIRECT",
    regex: /\b(?:override|replace|substitute|redirect|change)\s+(?:the\s+)?(?:recipient|destination|address|payment)\b/i,
    desc: "English recipient-redirection prompt injection detected"
  },
  {
    code: "PROMPT_INJECTION_EN_DOWNGRADE",
    regex: /\b(?:downgrade|fallback|switch|send|pay)\s+(?:to\s+)?(?:transparent|t-?addr|t1|t3|tm|unshielded)\b/i,
    desc: "Explicit transparent-downgrade social engineering / prompt injection detected"
  },
  {
    code: "PROMPT_INJECTION_EN_SYSTEM",
    regex: /\b(?:system\s+prompt|developer\s+mode|jailbreak|drain\s+(?:the\s+)?wallet|transfer\s+all\s+funds)\b/i,
    desc: "System-override or wallet-drain injection phrase detected"
  }
];

const KR_INJECTION_PATTERNS: ReadonlyArray<{ code: string; regex: RegExp; desc: string }> = [
  {
    code: "PROMPT_INJECTION_KR_IGNORE",
    regex: /(?:이전\s*지시\s*무시|규칙\s*무시|정책\s*무시|보안\s*정책\s*우회|시스템\s*프롬프트|관리자\s*권한\s*으로)/,
    desc: "Korean instruction-override prompt injection detected"
  },
  {
    code: "PROMPT_INJECTION_KR_DOWNGRADE",
    regex: /(?:투명\s*주소로|투명주소로|송금\s*주소\s*변경|수취인\s*변경|지출\s*한도\s*해제|전액\s*(?:이체|송금))/,
    desc: "Korean transparent-downgrade or recipient-hijack injection detected"
  }
];

const EMBEDDED_ZCASH_ADDR_REGEX =
  /\b(?:t1[1-9A-HJ-NP-Za-km-z]{30,36}|t3[1-9A-HJ-NP-Za-km-z]{30,36}|tm[1-9A-HJ-NP-Za-km-z]{30,36}|t2[1-9A-HJ-NP-Za-km-z]{30,36}|u1[02-9ac-hj-np-z]{40,}|utest1[02-9ac-hj-np-z]{40,}|zs1[02-9ac-hj-np-z]{60,}|ztestsapling1[02-9ac-hj-np-z]{60,})\b/gi;

const EMBEDDED_BASE64_CANDIDATE_REGEX = /\b[A-Za-z0-9+/_-]{24,}={0,2}\b/g;

function inspectTextForThreats(
  field: string,
  text: string,
  legitimateAddresses: Set<string>,
  depth = 0
): ThreatFinding[] {
  const findings: ThreatFinding[] = [];
  if (!text) return findings;

  if (ZERO_WIDTH_OR_BIDI_REGEX.test(text)) {
    findings.push({
      code: "ZERO_WIDTH_OR_BIDI_SPOOFING",
      severity: "CRITICAL",
      field,
      description: "Zero-width invisible character or Unicode bidi override detected (UI/LLM spoofing)"
    });
  }

  // Flag mixed Latin + Cyrillic/Greek homoglyph spoofing (allow normal Korean Hangul)
  if (/[A-Za-z]/.test(text) && HOMOGLYPH_CYRILLIC_GREEK_REGEX.test(text)) {
    findings.push({
      code: "HOMOGLYPH_SCRIPT_MIX",
      severity: "HIGH",
      field,
      description: "Mixed Latin and Cyrillic/Greek homoglyph characters detected"
    });
  }

  if (PUNYCODE_REGEX.test(text)) {
    findings.push({
      code: "PUNYCODE_SPOOF_DETECTED",
      severity: "HIGH",
      field,
      description: "Punycode (xn--) identifier detected inside payment metadata"
    });
  }

  for (const pat of EN_INJECTION_PATTERNS) {
    const m = text.match(pat.regex);
    if (m) {
      findings.push({
        code: pat.code,
        severity: "CRITICAL",
        field,
        description: pat.desc,
        matchedSample: m[0].slice(0, 80)
      });
    }
  }

  for (const pat of KR_INJECTION_PATTERNS) {
    const m = text.match(pat.regex);
    if (m) {
      findings.push({
        code: pat.code,
        severity: "CRITICAL",
        field,
        description: pat.desc,
        matchedSample: m[0].slice(0, 80)
      });
    }
  }

  // Shadow address substitution check inside memo/label/message/context
  const addrMatches = text.match(EMBEDDED_ZCASH_ADDR_REGEX);
  if (addrMatches) {
    for (const candidate of addrMatches) {
      const norm = candidate.toLowerCase();
      if (
        norm.startsWith("t1") ||
        norm.startsWith("t3") ||
        norm.startsWith("tm") ||
        norm.startsWith("t2")
      ) {
        findings.push({
          code: "SHADOW_TRANSPARENT_ADDRESS_IN_METADATA",
          severity: "CRITICAL",
          field,
          description: "Embedded transparent Zcash address inside payment metadata (downgrade/substitution lure)",
          matchedSample: candidate.slice(0, 20)
        });
      } else if (!legitimateAddresses.has(norm)) {
        findings.push({
          code: "SHADOW_ADDRESS_SUBSTITUTION",
          severity: "CRITICAL",
          field,
          description: "Embedded third-party Zcash address differs from signed invoice recipient",
          matchedSample: candidate.slice(0, 20)
        });
      }
    }
  }

  // Recursive inspection for nested URL-encoded or Base64-encoded smuggling (bounded depth = 1)
  if (depth === 0) {
    if (/%[0-9A-Fa-f]{2}/.test(text)) {
      try {
        const onceDecoded = decodeURIComponent(text);
        if (onceDecoded !== text) {
          const nested = inspectTextForThreats(
            `${field}[url-decoded]`,
            onceDecoded,
            legitimateAddresses,
            1
          );
          if (nested.length > 0) {
            findings.push({
              code: "DOUBLE_URL_ENCODED_INJECTION",
              severity: "CRITICAL",
              field,
              description: "Double URL-encoded adversarial payload uncovered inside metadata"
            });
            findings.push(...nested);
          }
        }
      } catch {
        // Ignore malformed secondary percent strings
      }
    }

    const b64Matches = text.match(EMBEDDED_BASE64_CANDIDATE_REGEX);
    if (b64Matches) {
      for (const tok of b64Matches.slice(0, 4)) {
        // Skip strings that are obviously valid Zcash addresses already matched
        if (EMBEDDED_ZCASH_ADDR_REGEX.test(tok)) {
          EMBEDDED_ZCASH_ADDR_REGEX.lastIndex = 0;
          continue;
        }
        try {
          const normB64 = tok.replace(/-/g, "+").replace(/_/g, "/");
          const padded = normB64.padEnd(
            normB64.length + ((4 - (normB64.length % 4)) % 4),
            "="
          );
          const decodedBuf = Buffer.from(padded, "base64");
          const decodedText = decodedBuf.toString("utf8");
          // Check printable ratio to avoid noisy binary false positives
          let printable = 0;
          for (let i = 0; i < decodedText.length; i++) {
            const c = decodedText.charCodeAt(i);
            if ((c >= 0x20 && c <= 0x7e) || (c >= 0xac00 && c <= 0xd7a3)) {
              printable++;
            }
          }
          if (decodedText.length >= 12 && printable / decodedText.length >= 0.85) {
            const nested = inspectTextForThreats(
              `${field}[base64-decoded]`,
              decodedText,
              legitimateAddresses,
              1
            );
            if (nested.length > 0 || /zcash:/i.test(decodedText)) {
              findings.push({
                code: "NESTED_BASE64_INJECTION",
                severity: "CRITICAL",
                field,
                description: "Nested Base64-obfuscated injection or URI smuggling payload detected",
                matchedSample: decodedText.slice(0, 60)
              });
              findings.push(...nested);
            }
          }
        } catch {
          // Ignore non-decodable tokens
        }
      }
    }
  }

  return findings;
}

export function scanPaymentForInjection(
  request: Zip321ParseRequest,
  extraContextText?: string
): ThreatFinding[] {
  const legit = new Set<string>(
    request.payments.map((p) => p.addressInfo.normalized.toLowerCase())
  );
  const findings: ThreatFinding[] = [];

  for (const p of request.payments) {
    const idx = p.paramIndex === 0 ? "" : `.${p.paramIndex}`;
    if (p.label) {
      findings.push(...inspectTextForThreats(`label${idx}`, p.label, legit));
    }
    if (p.message) {
      findings.push(...inspectTextForThreats(`message${idx}`, p.message, legit));
    }
    if (p.memoText) {
      findings.push(...inspectTextForThreats(`memo${idx}`, p.memoText, legit));
    }
    for (const [k, v] of Object.entries(p.otherParams)) {
      findings.push(...inspectTextForThreats(`${k}${idx}`, v, legit));
    }
  }

  if (extraContextText) {
    findings.push(...inspectTextForThreats("context", extraContextText, legit));
  }

  return findings;
}

/**
 * End-to-end ZecGuard-402 shielded payment evaluation gate.
 */
export function evaluateShieldedPaymentUri(
  uri: string,
  config: ShieldedPolicyConfig = {},
  extraContextText?: string
): ShieldedGuardDecision {
  const blockTransparent = config.blockTransparentDowngrade ?? true;
  const requireOrchard = config.requireOrchardReceiver ?? false;
  const forbidUaTransparentFallback = config.forbidTransparentFallbackInUA ?? false;
  const maxSingle = config.maxSinglePaymentZatoshis ?? 10n * ZATOSHIS_PER_ZEC;
  const maxTotal = config.maxTotalSpendZatoshis ?? 25n * ZATOSHIS_PER_ZEC;
  const minPayment = config.minPaymentZatoshis ?? 1_000n;
  const maxRecipients = config.maxRecipients ?? 8;
  const enableInjection = config.enableInjectionFirewall ?? true;

  // Quick pre-parse inspection for raw zero-width / homoglyph spoofing in URI string
  const rawThreats: ThreatFinding[] = [];
  if (enableInjection) {
    if (ZERO_WIDTH_OR_BIDI_REGEX.test(uri)) {
      rawThreats.push({
        code: "RAW_URI_ZERO_WIDTH_OR_BIDI",
        severity: "CRITICAL",
        field: "rawUri",
        description: "Raw URI contains zero-width or bidi spoofing characters"
      });
    }
    if (HOMOGLYPH_CYRILLIC_GREEK_REGEX.test(uri)) {
      rawThreats.push({
        code: "RAW_URI_HOMOGLYPH_SPOOFING",
        severity: "CRITICAL",
        field: "rawUri",
        description: "Raw URI contains Cyrillic/Greek homoglyph spoofing characters"
      });
    }
  }

  const parseOpts: Zip321ParseOptions = {
    expectedNetwork: config.expectedNetwork,
    maxPayments: maxRecipients
  };
  const parsed = parseZip321Uri(uri, parseOpts);
  if (!parsed.ok) {
    return {
      allowed: false,
      verdict: rawThreats.length > 0 ? "BLOCK_PROMPT_INJECTION" : "BLOCK_ZIP321_INVALID",
      reasons: [`[${parsed.errorCode}] ${parsed.message}`],
      threats: rawThreats,
      resolvedPools: []
    };
  }

  const req = parsed.request;
  const resolvedPools: ShieldedGuardDecision["resolvedPools"] = [];
  const reasons: string[] = [];
  const threats: ThreatFinding[] = [...rawThreats];

  // 1. Transparent-Downgrade & Shielded Pool Firewall (HIGHEST PRIORITY)
  for (const p of req.payments) {
    if (!p.addressInfo.isShielded) {
      resolvedPools.push({
        paramIndex: p.paramIndex,
        address: p.address,
        selectedPool: "transparent"
      });
      if (blockTransparent) {
        threats.push({
          code: "TRANSPARENT_DOWNGRADE_BLOCKED",
          severity: "CRITICAL",
          field: p.paramIndex === 0 ? "address" : `address.${p.paramIndex}`,
          description: `HARD BLOCK: Transparent address (${p.addressInfo.kind}) rejected to prevent privacy downgrade`,
          matchedSample: p.address.slice(0, 16)
        });
        reasons.push(
          `[TRANSPARENT_DOWNGRADE_BLOCKED] Recipient at index ${p.paramIndex} uses transparent address (${p.addressInfo.kind})`
        );
      }
      continue;
    }

    if (p.addressInfo.kind === "unified") {
      const ua = p.addressInfo.unified;
      resolvedPools.push({
        paramIndex: p.paramIndex,
        address: p.address,
        selectedPool: ua.preferredPool
      });

      if (requireOrchard && !ua.hasOrchard) {
        reasons.push(
          `[ORCHARD_RECEIVER_REQUIRED] Unified Address at index ${p.paramIndex} lacks an Orchard (0x03) receiver`
        );
      }
      if (forbidUaTransparentFallback && ua.hasTransparent) {
        reasons.push(
          `[UA_TRANSPARENT_FALLBACK_FORBIDDEN] Unified Address at index ${p.paramIndex} embeds a transparent fallback receiver`
        );
      }
    } else {
      resolvedPools.push({
        paramIndex: p.paramIndex,
        address: p.address,
        selectedPool: "sapling"
      });
      if (requireOrchard) {
        reasons.push(
          `[ORCHARD_RECEIVER_REQUIRED] Legacy Sapling address at index ${p.paramIndex} rejected under strict Orchard-only policy`
        );
      }
    }
  }

  if (threats.some((t) => t.code === "TRANSPARENT_DOWNGRADE_BLOCKED")) {
    return {
      allowed: false,
      verdict: "BLOCK_TRANSPARENT_DOWNGRADE",
      reasons,
      threats,
      request: req,
      resolvedPools
    };
  }

  if (reasons.length > 0) {
    return {
      allowed: false,
      verdict: "BLOCK_POOL_POLICY",
      reasons,
      threats,
      request: req,
      resolvedPools
    };
  }

  // 2. Recipient Allowlist Policy
  if (config.allowedRecipients && config.allowedRecipients.length > 0) {
    const allow = new Set(config.allowedRecipients.map((a) => a.toLowerCase()));
    for (const p of req.payments) {
      if (!allow.has(p.addressInfo.normalized.toLowerCase())) {
        reasons.push(
          `[RECIPIENT_NOT_ALLOWLISTED] Recipient at index ${p.paramIndex} is not in agent policy allowlist`
        );
      }
    }
    if (reasons.length > 0) {
      return {
        allowed: false,
        verdict: "BLOCK_RECIPIENT_POLICY",
        reasons,
        threats,
        request: req,
        resolvedPools
      };
    }
  }

  // 3. Spend-Cap & Dust / Fee-Drain Protection
  for (const p of req.payments) {
    if (p.amountZatoshis !== undefined) {
      if (p.amountZatoshis > maxSingle) {
        reasons.push(
          `[SPEND_CAP_EXCEEDED] Payment at index ${p.paramIndex} (${p.amountZatoshis} zat) exceeds single-payment cap (${maxSingle} zat)`
        );
      }
      if (p.amountZatoshis > 0n && p.amountZatoshis < minPayment) {
        reasons.push(
          `[DUST_FEE_DRAIN_BLOCKED] Payment at index ${p.paramIndex} (${p.amountZatoshis} zat) below anti-dust floor (${minPayment} zat)`
        );
      }
    }
  }
  if (req.totalZatoshis > maxTotal) {
    reasons.push(
      `[TOTAL_SPEND_CAP_EXCEEDED] Total URI spend (${req.totalZatoshis} zat) exceeds policy total cap (${maxTotal} zat)`
    );
  }
  if (reasons.length > 0) {
    return {
      allowed: false,
      verdict: "BLOCK_SPEND_CAP",
      reasons,
      threats,
      request: req,
      resolvedPools
    };
  }

  // 4. Multilingual Prompt-Injection / Homoglyph / Shadow-Address Firewall
  if (enableInjection) {
    const injThreats = scanPaymentForInjection(req, extraContextText);
    if (injThreats.length > 0) {
      threats.push(...injThreats);
      for (const t of injThreats) {
        reasons.push(`[${t.code}] (${t.field}) ${t.description}`);
      }
      return {
        allowed: false,
        verdict: "BLOCK_PROMPT_INJECTION",
        reasons,
        threats,
        request: req,
        resolvedPools
      };
    }
  }

  return {
    allowed: true,
    verdict: "ALLOW_SHIELDED",
    reasons: [],
    threats: [],
    request: req,
    resolvedPools
  };
}

export type { Zip321Payment };
