//! Abalone's identity JWT (identity-jwt.md): subject and `sid` derivation, signing keys
//! and their states, the JWKS document, and assertion issuance (track 4).
//!
//! Own narrow JWS layer on aws-lc-rs (ADR 0011): Ed25519 (`EdDSA`) and ML-DSA-65. Parsing
//! and verification are `abalone-verify`'s, shared with applications; this crate signs.

use abalone_core::config::SigningAlg;
use abalone_core::policy::{ProviderIdentity, SessionDigest, Subject};
use abalone_core::secret::{Key32, SecretFileError};
use aws_lc_rs::{digest, hmac};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

mod budget;
mod claims;
mod issue;
mod keys;
pub mod lookup;
mod provider;

pub use budget::{BudgetInputs, b64_len, check_budget, worst_case_header_bytes};
pub use claims::{Enforcement, MappedClaims, map_claims};
pub use issue::{
    Assertion, CACHE_SWEEP_INTERVAL_SECS, DEFAULT_CACHE_SESSIONS, HEADER_LINE_PREFIX, Issuer,
    TokenIssuer, build_assertion,
};
pub use keys::{
    JWKS_CACHE_CONTROL, JWKS_CONTENT_TYPE, Jwk, Jwks, KeySet, Kid, LoadedKey, jwks_served_on,
    signature_chars, verify_alg,
};
pub use provider::{
    PROVIDER_STRING_INVALID, UnsafeProviderString, check_provider_strings, is_refused_char,
};

/// The `typ` header value.
pub const TYP: &str = "abalone-assertion+jwt";
/// The request header carrying the assertion.
pub const HEADER_NAME: &str = "abalone-assertion";
/// Contract version (`ver`).
pub const VERSION: u64 = 1;

/// `sub = "u1." || b64url(SHA-256("abalone-sub-v1" || 0 || idp_iss || 0 || idp_sub))`
/// (identity-jwt.md §4). Uses no secret.
#[must_use]
pub fn derive_subject(idp: &ProviderIdentity) -> Subject {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(b"abalone-sub-v1\0");
    ctx.update(idp.iss.as_bytes());
    ctx.update(b"\0");
    ctx.update(idp.sub.as_bytes());
    Subject(format!("u1.{}", URL_SAFE_NO_PAD.encode(ctx.finish())))
}

/// `sid = "s1." || b64url(HMAC-SHA256(sid_key, "abalone-sid-v1" || 0 || central || 0 || aud))`
/// (identity-jwt.md §5).
#[must_use]
pub fn derive_sid(sid_key: &Key32, central: &SessionDigest, audience: &str) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, sid_key.expose());
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(b"abalone-sid-v1\0");
    ctx.update(&central.0);
    ctx.update(b"\0");
    ctx.update(audience.as_bytes());
    format!("s1.{}", URL_SAFE_NO_PAD.encode(ctx.sign()))
}

/// Errors of key loading, issuance and the size budget.
#[derive(Debug, thiserror::Error)]
pub enum JwtError {
    #[error("key file is malformed or not of the declared algorithm")]
    BadKey,
    /// The key file failed the secret-file checks (configuration.md §1): relative path,
    /// unreadable, not a regular file, world-readable, group- or world-writable, empty or
    /// too large. The message names the problem, never the content.
    #[error("key file refused: {0}")]
    KeyFile(#[source] SecretFileError),
    #[error("two keys with the same kid")]
    DuplicateKid,
    #[error("two active keys for {0}")]
    TwoActiveKeys(SigningAlg),
    #[error("no active key for {0}")]
    NoActiveKey(SigningAlg),
    /// The assertion header line would exceed `max_assertion_bytes` (`assertion.failed`
    /// reason `oversize`).
    #[error("assertion over the size budget")]
    Oversize,
    /// `config validate` rule 12.
    #[error(
        "worst-case assertion header line is {worst} bytes, over max_assertion_bytes ({limit})"
    )]
    OverBudget { worst: u64, limit: u64 },
    /// A claim with `on_oversize = "reject"` was over its limits.
    #[error("claim {0} over its limits")]
    ClaimRejected(String),
    /// A `required` claim had no value (403, `required_claim_missing`). The policy core
    /// makes this decision first with the same check, so the gate never sees it for a
    /// request the core forwarded.
    #[error("required claim {0} missing")]
    RequiredClaimMissing(String),
    /// A mapped provider value holds a character the provider-string rule refuses
    /// (identity-jwt.md §9; 403 `provider_string_invalid` from the policy core first).
    #[error("claim {0} holds a refused provider string")]
    ProviderStringInvalid(String),
    /// `assertion.failed` reason `signing_error`.
    #[error("signing failed")]
    Signing,
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod derive_tests {
    use super::*;

    #[test]
    fn subject_shape_and_separation() {
        let a = derive_subject(&ProviderIdentity {
            iss: "https://a".into(),
            sub: "1".into(),
        });
        let b = derive_subject(&ProviderIdentity {
            iss: "https://a1".into(),
            sub: "".into(),
        });
        assert_eq!(a.0.len(), 46);
        assert!(a.0.starts_with("u1."));
        assert_ne!(a, b, "the 0x00 separator keeps (iss, sub) pairs apart");
    }

    #[test]
    fn sid_shape_and_audience_binding() {
        let key = Key32::new([9; 32]);
        let central = SessionDigest([1; 32]);
        let s1 = derive_sid(&key, &central, "https://wiki.example.com");
        let s2 = derive_sid(&key, &central, "https://mcp.example.com");
        assert_eq!(s1.len(), 46);
        assert!(s1.starts_with("s1."));
        assert_ne!(s1, s2);
    }
}
