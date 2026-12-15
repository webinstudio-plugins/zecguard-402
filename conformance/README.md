# ZecGuard-402 Conformance Preview (`v0.1.0-preview` · 24 Dual-Expectation Vectors)

Early preview of the dual-expectation conformance fixture format requested during Zcash Community Grants review ([Forum Topic #60168](https://forum.zcashcommunity.com/t/grant-application-zecguard-402-35k-0-startup-strict-zip-321-zip-316-parser-transparent-downgrade-firewall-10k-differential-fuzzer-shielded-x402-agent-sdk/60168)).

## Why Dual Expectations?

Downstream parsers (such as `librustzcash/zip321` or standalone ZIP-302 memo tools) test **protocol validity**, while shielded wallets and autonomous agents additionally enforce **shielded-only & anti-injection policies**. Every vector therefore separates:

1. **`expected_zip321`** — Pure ZIP-321 / ZIP-316 parser validity (`valid: true | false`, granular `error_code`, decoded `memos_hex`, and `zip302_memo_classes`). Assert **only** against this object when differential-testing spec parsers so policy rejections never produce false differentials.
2. **`expected_policy`** — Layer 2 shielded-only & agent-firewall evaluation (`allowed`, `verdict`, `reason_codes[]`) under `reference_policy_profile`.

## Files

- [`schema.v0.1.json`](./schema.v0.1.json) — JSON Schema (Draft 2020-12) for the bundle.
- [`sample_24_vectors.json`](./sample_24_vectors.json) — 24 verified fixtures (`12` `expected_zip321.valid = true` [`5` allowed + `7` policy-rejected], `12` `expected_zip321.valid = false`).

## Fixture Summary (`24 / 24` Verified)

| ID | Group | `expected_zip321` | `expected_policy.verdict` | Notes |
| :--- | :--- | :--- | :--- | :--- |
| `ZC-001` | `valid_control` | `valid: true` (`utf8_text`) | `ALLOW_SHIELDED` | Official Orchard-only UA + UTF-8 memo |
| `ZC-002` | `valid_control` | `valid: true` (`none`) | `ALLOW_SHIELDED` | Official multi-receiver UA (Orchard priority) |
| `ZC-003` | `valid_control` | `valid: true` (`utf8_text`) | `ALLOW_SHIELDED` | Exact 512-byte max memo boundary |
| `ZC-004` | `valid_control` | `valid: true` (`empty_f6`) | `ALLOW_SHIELDED` | ZIP-302 `0xF6` empty-memo sentinel |
| `ZC-005` | `valid_control` | `valid: true` (`binary_ff`) | `ALLOW_SHIELDED` | ZIP-302 `0xFF` arbitrary binary memo |
| `ZC-006` | `zip321_spec_invalid` | `ZIP321_MEMO_TOO_LONG` | `BLOCK_ZIP321_INVALID` | 513 decoded bytes (> 512B cap) |
| `ZC-007` | `zip321_spec_invalid` | `ZIP321_INVALID_MEMO_BASE64URL` | `BLOCK_ZIP321_INVALID` | Forbidden `=` padding in base64url |
| `ZC-008` | `zip321_spec_invalid` | `ZIP321_INVALID_MEMO_BASE64URL` | `BLOCK_ZIP321_INVALID` | Non-base64url `+` / `/` chars |
| `ZC-009` | `zip321_spec_invalid` | `ZIP321_NON_CANONICAL_MEMO_BASE64URL` | `BLOCK_ZIP321_INVALID` | Non-zero trailing unused bits (`AB`) |
| `ZC-010` | `zip321_spec_invalid` | `ZIP321_MEMO_ON_TRANSPARENT_FORBIDDEN` | `BLOCK_ZIP321_INVALID` | Single `t1` with `memo=` (spec-invalid) |
| `ZC-011` | `zip321_spec_invalid` | `ZIP321_MEMO_ON_TRANSPARENT_FORBIDDEN` | `BLOCK_ZIP321_INVALID` | Multi-recipient `.1` `t1` with `memo.1=` |
| `ZC-012` | `zip321_spec_invalid` | `ZIP321_DUPLICATE_PARAMETER` | `BLOCK_ZIP321_INVALID` | Hier-part + `?address=` duplicate |
| `ZC-013` | `zip321_spec_invalid` | `ZIP321_UNKNOWN_REQUIRED_PARAM` | `BLOCK_ZIP321_INVALID` | Unknown `req-custom=1` |
| `ZC-014` | `zip321_spec_invalid` | `ZIP321_AMOUNT_EXCEEDS_MAX_MONEY` | `BLOCK_ZIP321_INVALID` | `21000000.00000001` ZEC |
| `ZC-015` | `zip321_spec_invalid` | `ZIP321_INVALID_AMOUNT_SYNTAX` | `BLOCK_ZIP321_INVALID` | 9 fractional digits |
| `ZC-016` | `zip321_spec_invalid` | `ZIP316_MUST_USE_BECH32M` | `BLOCK_ZIP321_INVALID` | Legacy Bech32 checksum on `u1` UA |
| `ZC-017` | `zip321_spec_invalid` | `ZIP321_AUTHORITY_FORBIDDEN` | `BLOCK_ZIP321_INVALID` | `zcash://` authority delimiter |
| `ZC-018` | `policy_downgrade_valid_zip321` | **`valid: true`** | `BLOCK_TRANSPARENT_DOWNGRADE` | Spec-valid `t1` (no memo), policy-blocked |
| `ZC-019` | `policy_downgrade_valid_zip321` | **`valid: true`** | `BLOCK_TRANSPARENT_DOWNGRADE` | Spec-valid `address=<u1>&address.1=<t1>` |
| `ZC-020` | `policy_spend_cap_valid_zip321` | **`valid: true`** | `BLOCK_SPEND_CAP` | Spec-valid `15.0` ZEC (> 10 ZEC agent cap) |
| `ZC-021` | `policy_spend_cap_valid_zip321` | **`valid: true`** | `BLOCK_SPEND_CAP` | Spec-valid `0.000001` ZEC (dust floor) |
| `ZC-022` | `policy_firewall_valid_zip321` | **`valid: true`** | `BLOCK_PROMPT_INJECTION` | Spec-valid UTF-8 memo prompt injection |
| `ZC-023` | `policy_firewall_valid_zip321` | **`valid: true`** | `BLOCK_PROMPT_INJECTION` | Spec-valid memo shadow `t1` substitution |
| `ZC-024` | `policy_firewall_valid_zip321` | **`valid: true`** | `BLOCK_PROMPT_INJECTION` | Spec-valid `%E2%80%AE` Bidi RLO label |

## Notes on ZIP-302 Classification

`zip302_memo_classes` tags the decoded raw memo bytes per ZIP-302 first-byte semantics (`0x00..0xF4` → `utf8_text`, `0xF6` → `empty_f6`, `0xFF` → `binary_ff`, `0xF5`/`0xF7..0xFE` → `reserved_future`) without altering pure ZIP-321 byte-level acceptance. Schema feedback is very welcome before we freeze `v1.0` for the full 10,000-vector Milestone 2 suite.
