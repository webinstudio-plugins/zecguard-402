# Contributing to ZecGuard-402

Thank you for your interest in contributing to **ZecGuard-402** (maintained by **WebinStudio** under the MIT License).

In alignment with Zcash Community Grants (ZCG) standards, this repository follows the engineering discipline, review culture, and style conventions established by [`zcash/librustzcash`](https://github.com/zcash/librustzcash/blob/main/CONTRIBUTING.md#styleguides).

---

## 1. Style Guides & Language Standards

- **TypeScript (`sdk/`):**
  - Strict compiler mode (`"strict": true`, `"noUncheckedIndexedAccess": true`, `"exactOptionalPropertyTypes": false`).
  - Zero floating-point arithmetic for monetary quantities: ALL ZEC amounts MUST be parsed, validated, summed, and serialized via exact `BigInt` zatoshi integer math (`1 ZEC = 100_000_000n zatoshis`).
  - Zero external cryptographic dependencies for core protocol primitives (`BLAKE2b`, `F4Jumble`, `Bech32`/`Bech32m`, `Base58Check`, and Node built-in `node:crypto` for SHA-256 / Ed25519) to minimize supply-chain attack surface.
- **Rust / WASM (`rust-spec/` -> Milestone 1 `crates/zecguard-zip321`):**
  - Adhere strictly to `rustfmt`, `clippy --all-targets -- -D warnings`, `#![forbid(unsafe_code)]`, and `librustzcash` style guides.
  - Match official `zcash/zcash-test-vectors` bit-for-bit across both Rust/WASM and TypeScript implementations via differential fuzzing.

---

## 2. Branch History, Commits & Pull Request Workflow

Following `librustzcash` conventions:

1. **Branch Naming:** Use descriptive topic branches (`feat/<topic>`, `fix/<issue-or-bug>`, `fuzz/<corpus-class>`, `docs/<section>`).
2. **Atomic Commits:** Keep commits focused, self-contained, and cleanly structured. Commit messages follow the imperative mood:
   - `zip321: reject non-canonical trailing bits in unpadded base64url memos`
   - `zip316: verify 16-byte HRP zero-padding after F4Jumble inverse`
   - `fuzzer: add mixed-case Bech32m differential corpus vectors`
3. **Pull Request Review:**
   - Every PR affecting parsing, address decoding, or firewall policy MUST include unit tests AND at least one adversarial regression vector in the differential fuzzer.
   - Run the full verification gate locally before opening a PR:
     ```bash
     cd sdk
     npm run typecheck
     npm run build
     npm test
     npm run fuzz
     ```
4. **Merge Workflow:** Squash-and-merge or rebase cleanly onto `main` after passing all CI checks and maintainer review.

---

## 3. Security & Vulnerability Disclosure

If you discover a parser bypass, transparent-downgrade evasion, or URI malleability bug in `ZecGuard-402`:

- Do **not** open a public issue with exploit payloads targeting live wallets.
- Submit a private security advisory via GitHub Security Advisories or contact the maintainer (`WebinStudio` / Juhan Lee) directly with a minimal reproducible URI/test vector.
- Confirmed bypasses will be patched promptly and added permanently to the regression corpus.

---

## 4. Code of Conduct

All participants agree to uphold the [Zcash Community Grants Code of Conduct](https://forum.zcashcommunity.com/t/zcg-code-of-conduct/41787) and [Communication Guidelines](https://forum.zcashcommunity.com/t/zcg-communication-guidelines/44284).
