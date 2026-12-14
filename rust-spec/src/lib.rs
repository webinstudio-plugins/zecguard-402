//! ZecGuard-402 Rust / WASM Reference Specification (`#![forbid(unsafe_code)]`)
//!
//! HONEST TOOLCHAIN DISCLOSURE:
//! `cargo` and `rustc` are not installed on the local proposal preparation machine
//! (2026-12-14). This file is an **uncompiled idiomatic Rust reference spec**
//! defining the exact Milestone 1 (`crates.io` + `wasm-pack`) crate architecture,
//! invariant types, and error taxonomy mirrored 1:1 by the locally compiled &
//! verified TypeScript implementation in `../sdk/`.

#![forbid(unsafe_code)]

/// Maximum Zcash monetary supply in zatoshis (`21_000_000 * 10^8`).
pub const MAX_ZEC_ZATOSHIS: u64 = 2_100_000_000_000_000;

/// Maximum decoded ZIP-321 shielded memo payload size in bytes.
pub const MAX_MEMO_BYTES: usize = 512;

/// ZIP-316 Unified Address receiver typecodes (ascending priority order).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u32)]
pub enum ReceiverTypecode {
    TransparentP2pkh = 0x00,
    TransparentP2sh = 0x01,
    Sapling = 0x02,
    Orchard = 0x03,
}

/// Shielded pool selected by ZIP-316 preference rules (`Orchard > Sapling`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShieldedPool {
    Orchard,
    Sapling,
}

/// Strictly bounded integer zatoshi amount (zero floating-point arithmetic).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Zatoshis(u64);

impl Zatoshis {
    pub fn from_u64(raw: u64) -> Result<Self, PolicyError> {
        if raw > MAX_ZEC_ZATOSHIS {
            return Err(PolicyError::AmountExceedsMaxMoney(raw));
        }
        Ok(Self(raw))
    }

    pub fn raw(self) -> u64 {
        self.0
    }

    pub fn checked_add(self, rhs: Self) -> Result<Self, PolicyError> {
        let sum = self
            .0
            .checked_add(rhs.0)
            .ok_or(PolicyError::AmountExceedsMaxMoney(u64::MAX))?;
        Self::from_u64(sum)
    }
}

/// Strict error taxonomy shared across Rust/WASM (Milestone 1) and TypeScript SDK.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    InvalidScheme,
    AuthorityForbidden,
    IllegalUriChar(usize),
    DuplicateParameter(&'static str),
    InvalidParamIndex,
    MissingAddressForIndex(u16),
    UnknownRequiredParam,
    AmountSyntaxInvalid,
    AmountExceedsMaxMoney(u64),
    MemoBase64UrlInvalid,
    MemoExceeds512Bytes(usize),
    MemoForbiddenOnTransparent,
    SproutDeprecatedZip211,
    Bech32mChecksumInvalid,
    F4JumblePaddingInvalid,
    TransparentDowngradeBlocked,
    OrchardReceiverRequired,
    SpendCapExceeded { requested: u64, cap: u64 },
    PromptInjectionDetected(&'static str),
}

/// Policy configuration enforced prior to autonomous agent signing or HTTP 402 retry.
#[derive(Debug, Clone)]
pub struct ShieldedPolicy {
    pub block_transparent_downgrade: bool,
    pub require_orchard_receiver: bool,
    pub forbid_transparent_fallback_in_ua: bool,
    pub max_single_payment: Zatoshis,
    pub max_total_spend: Zatoshis,
    pub min_non_dust_payment: Zatoshis,
}

impl Default for ShieldedPolicy {
    fn default() -> Self {
        Self {
            block_transparent_downgrade: true,
            require_orchard_receiver: false,
            forbid_transparent_fallback_in_ua: false,
            max_single_payment: Zatoshis(1_000_000_000), // 10 ZEC
            max_total_spend: Zatoshis(2_500_000_000),    // 25 ZEC
            min_non_dust_payment: Zatoshis(1_000),       // 0.00001 ZEC
        }
    }
}
