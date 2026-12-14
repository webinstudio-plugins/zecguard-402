# ZecGuard-402

**Strict ZIP-321 Payment-URI Parser, ZIP-316 Orchard Unified Address Verifier, Transparent-Downgrade Firewall, `10,000`-Vector Differential Security Fuzzer & Shielded-Only `x402` Autonomous Agent Payment SDK for Zcash**

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](./LICENSE)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.8-blue.svg)](#quick-start)
[![Tests](https://img.shields.io/badge/Vitest-20%2F20%20PASS-brightgreen.svg)](#verified-metrics)
[![Fuzzer](https://img.shields.io/badge/Diff%20Fuzzer-10%2C000%20Vectors%20(100%25%20Catch)-F4B728.svg)](#differential-security-fuzzer)

> **Maintainer & ZCG Grant Applicant:** **WebinStudio** (`웹인스튜디오`, Sole Proprietorship Reg. `145-65-00656`, Est. `2025-07-15`, Founder **Juhan Lee**, Republic of Korea)  
> **ZCG Grant Proposal:** `$35,000 USD` equivalent in `ZEC` (`< $50K` simplified KYC tier, **`$0` upfront startup funding**, 3 verifiable milestones, MIT license)

---

## Why ZecGuard-402?

As autonomous AI agents adopt HTTP `402 Payment Required` (`x402`) for machine-to-machine API and compute payments, transparent blockchains expose full vendor graphs and operational intelligence publicly. **Zcash Orchard (`ZIP-316` typecode `0x03`)** enables private-by-default autonomous commerce — *provided* wallets and agents cannot be tricked at the payment-URI boundary.

`ZecGuard-402` provides a **zero-runtime-dependency, defense-in-depth security layer**:

1. **Bit-for-Bit Cryptographic ZIP-316 Decoder (`sdk/src/blake2b.ts`, `bech32.ts`, `f4jumble.ts`, `zip316.ts`):**
   - Pure-TypeScript RFC 7693 `BLAKE2b` (arbitrary `outLen` + 16-byte personalization `"UA_F4Jumble_H"` / `"UA_F4Jumble_G"`).
   - Exact 4-round Feistel `F4Jumble` / `F4Jumble^-1` + BIP-350 `Bech32m` (strict case, >90-char UAs supported, legacy Bech32 rejected) + 16-byte HRP zero-padding check + CompactSize receiver TLV (`0x03` Orchard, `0x02` Sapling, `0x00`/`0x01` transparent).
   - Verified bit-for-bit against official `zcash/zcash-test-vectors` (`f4jumble.json` and `unified_address.json`).
2. **Strict ZIP-321 Parser & Canonical Serializer (`sdk/src/zip321.ts`):**
   - Exact `BigInt` zatoshi integer math (`0n <= zatoshis <= 2_100_000_000_000_000n` = `21,000,000 ZEC`, max 8 decimals — zero floating-point rounding).
   - Unpadded RFC 4648 §5 `base64url` memos (`<= 512` bytes, canonical trailing zero bits).
   - Rejects `zcash://`, fragments `#`, percent-encoding outside `qchar`, leading-zero `paramindex` (`.0`, `.01`), duplicate parameters (including `hier-part` + `?address=`), orphan indices, unknown `req-*` critical parameters, `amount` + `req-asset` collisions, transparent+memo violations, cross-network mixing, and deprecated Sprout (`zc`/`zt`).
3. **Shielded-Only Transparent-Downgrade & Multilingual Prompt-Injection Firewall (`sdk/src/shieldedGuard.ts`):**
   - **HARD BLOCK** on direct or multi-recipient transparent downgrades (`t1`/`t3`/`tm`/`t2`).
   - Configurable `requireOrchardReceiver`, `forbidTransparentFallbackInUA`, recipient allowlists, spend-caps, and anti-dust/fee-drain floors.
   - 7-class injection scanner catching EN/KR prompt overrides, zero-width/bidi RTL spoofing (`\u200B`, `\u202E`), Cyrillic/Greek homoglyphs & Punycode, nested Base64/double-URL smuggling, and shadow address substitution inside `memo`/`label`/`message`.
4. **`10,000`-Vector Deterministic Differential Security Fuzzer (`sdk/src/fuzzer.ts`):**
   - Reproducibly benchmarks `ZecGuard-402` vs a naive `URLSearchParams` + `parseFloat` + prefix-regex baseline across 14 adversarial & control classes (`seed = 0x5A454347`).
5. **Shielded-Only `x402` Autonomous Agent Middleware + Ed25519 Audit Chain (`sdk/src/x402ZcashGuard.ts`, `auditChain.ts`):**
   - Live HTTP `402 Payment Required` -> `200 OK` (Orchard commitment) / `403 Forbidden` (client downgrade/injection abort or server replay/forged-proof rejection), backed by SHA-256 hash-chained Ed25519 receipts that never expose spending or viewing keys.

---

## Verified Metrics (`2026-12-14`, CPU-Only)

| Metric | Measured Result |
| :--- | :--- |
| **TypeScript Compile (`tsc --noEmit` & `tsc`)** | **`0` errors** (`strict: true`, `noUncheckedIndexedAccess: true`) |
| **Unit & Integration Suite (`vitest run --maxWorkers=2`)** | **`20 / 20 PASS`** (`1.14s` total) |
| **`10,000`-Vector Differential Fuzzer (`seed 0x5A454347`)** | **`9,000 / 9,000` (`100.00%`)** adversarial blocked · **`0 / 1,000` (`0.00%`)** FP · **`8,320`** naive parser bugs caught (`92.44%` naive miss rate) · **`255.04 ms`** (`39,210 vec/s`) · Peak RSS **`71.82 MB`** |
| **Throughput — Valid Orchard UA (Full `Bech32m` + `F4Jumble^-1` + `ZIP-321` + Firewall)** | **`34,073 ops/sec`** (`p50 = 20.3 µs`, `p95 = 55.6 µs`, `p99 = 178.6 µs`, Peak RSS **`67.17 MB`**) |
| **Throughput — Block Transparent Downgrade (`t1`)** | **`65,316 ops/sec`** (`p50 = 8.9 µs`, `p99 = 110.7 µs`) |
| **Throughput — Block Multilingual Prompt Injection** | **`34,545 ops/sec`** (`p50 = 23.6 µs`, `p99 = 109.9 µs`) |

---

## Honest Toolchain Disclosure

- **Locally Compiled & Verified (`2026-12-14`):** `Node.js v24.22.1`, `npm 11.19.1`, `TypeScript 5.8`, `Vitest 3.2.7` inside [`sdk/`](./sdk/).
- **Rust Reference Spec (`rust-spec/`):** `cargo` and `rustc` were **not installed** on the local build workstation at proposal preparation time. Accordingly, [`rust-spec/`](./rust-spec/) is explicitly provided as an **uncompiled idiomatic `#![forbid(unsafe_code)]` Rust reference specification** defining the exact Milestone 1 (`crates.io` + `wasm-pack` CI) target — zero Rust compilation is claimed locally.

---

## Quick Start

```bash
cd sdk
npm install
npm run typecheck
npm run build
npm test

# Run the deterministic 10,000-vector differential fuzzer
npm run fuzz

# Run live loopback HTTP 402 -> 200 / 403 autonomous agent simulation
npm run simulate-x402

# Run microsecond throughput & latency benchmark
npm run benchmark

# Inspect any ZIP-321 URI via CLI
node ./dist/cli.js parse "zcash:u1ddnjsdcpm36r6aq79n3s68shjweksnmwtdltrh046s8m6xcws9ygyawalxx8n6hg6vegk0wh8zjnafxgh6msppjsljvyt0ynece3lvm0?amount=0.25&memo=VGhpcyBpcyBhIHNpbXBsZSBtZW1vLg" --require-orchard
```

---

## Repository Structure

```text
zcash-zcg-grants-35k/
├── COMPETITION_INTEL.md             # Verified ZCG rules, grant_application.yaml & ZIP-321/316 specs
├── ZCG_GITHUB_ISSUE_COPYPASTE.md    # 1:1 copy-paste ZCG GitHub Grant Application ($35K, $0 startup)
├── ZCG_FORUM_POST_COPYPASTE.md      # Copy-paste pitch for forum.zcashcommunity.com/c/grants/33
├── DEPLOY_AND_SUBMIT.md             # Local-to-public submission & <$50K FPF payout checklist
├── BUILD_REPORT.md                  # Full verification, 10K fuzz table, benchmark, PDF QA & firewall audit
├── CONTRIBUTING.md                  # ZCG-mandated guide aligned with librustzcash styleguides
├── LICENSE                          # MIT License (WebinStudio / Juhan Lee)
├── rust-spec/                       # Uncompiled idiomatic Rust/WASM Milestone 1 reference spec
├── sdk/                             # @webinstudio/zecguard-402 (compiled TS SDK, CLI, 20 Vitest tests)
│   ├── src/                         # blake2b, bech32, base58check, f4jumble, zip316, zip321, shieldedGuard, fuzzer, auditChain, x402ZcashGuard, cli
│   ├── test/                        # zecguard.test.ts (20/20 PASS)
│   └── outputs/                     # fuzz_10k_report.json, benchmark_report.json
├── deck/                            # 8-slide 16:9 HTML source, Headless Chromium renderer & QA previews
└── release/
    └── WebinStudio_ZecGuard402_ZCG_Grant_Deck.pdf   # Print-ready 8-slide 16:9 reviewer PDF (0/8 overflow)
```

---

## License

Released under the [MIT License](./LICENSE) © 2026 **WebinStudio** (Juhan Lee, Republic of Korea).
