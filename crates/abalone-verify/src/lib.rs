//! Verifier for Abalone identity JWTs (identity-jwt.md §10), for upstream applications.
//!
//! Pin one issuer, one audience, one serialization and the exact required signature set.
//! The token cannot select the policy. Keys are pinned by default (§8.3); a JWKS can instead be
//! fetched over HTTPS from a configured URL, through a [`JwksFetcher`] the application
//! supplies (it owns its HTTP client and the CA it pins).
//!
//! ```no_run
//! use abalone_verify::{Algorithm, KeySource, PublicJwk, Verifier, VerifierConfig};
//!
//! let jwk = PublicJwk(std::fs::read_to_string("abalone-key.jwk").unwrap());
//! let verifier = Verifier::new(VerifierConfig::new(
//!     "https://auth.example.com",
//!     "https://wiki.example.com",
//!     Algorithm::EdDsa,
//!     KeySource::Pinned(vec![jwk]),
//! ))
//! .unwrap();
//! # let header_values: Vec<&[u8]> = Vec::new();
//! # let now = 0;
//! // Every `Abalone-Assertion` header value of the request, at the current Unix time.
//! let identity = verifier.verify(&header_values, now);
//! ```
//!
//! This crate depends on no other Abalone crate and keeps a minimum Rust version of 1.94.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::future::Future;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use aws_lc_rs::{digest, signature};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Map, Value};

mod jwk;
mod strict_json;

pub use jwk::{
    ED25519_PUBLIC_LEN, MAX_JWKS_BYTES, MAX_JWKS_KEYS, ML_DSA_65_PUBLIC_LEN, ec_coordinates,
    fuzz_parse_jwks, jwk_thumbprint,
};
use jwk::{JwksError, VerifyKey, parse_jwk_text, parse_jwks};

/// Maximum clock leeway (identity-jwt.md §6).
pub const MAX_LEEWAY: Duration = Duration::from_secs(30);
/// Default and ceiling of `exp - iat` (§10 item 14).
pub const MAX_TOKEN_LIFETIME: Duration = Duration::from_secs(300);
/// The request header name.
pub const HEADER_NAME: &str = "abalone-assertion";
/// The JOSE `typ` value.
pub const TYP: &str = "abalone-assertion+jwt";
/// The contract version this crate verifies (`ver`).
pub const VERSION: u64 = 1;
/// Longest token accepted before any decoding (identity-jwt.md §10). Abalone's
/// configuration caps `max_assertion_bytes`, the whole `Abalone-Assertion: <token>` line,
/// at 16 KiB, so every token it can issue is shorter than this; an ML-DSA-65 token within
/// the default budget is under 8 KiB.
pub const MAX_TOKEN_BYTES: usize = 16 * 1024;
/// Minimum interval between two JWKS fetches, including the refetch for an unknown `kid`
/// (§10 item 4).
pub const JWKS_REFETCH_INTERVAL: Duration = Duration::from_secs(30);
/// Longest a fetched JWKS is used (§10).
pub const MAX_JWKS_CACHE: Duration = Duration::from_secs(600);
/// JWKS lifetime when the response carries no `max-age`.
pub const DEFAULT_JWKS_CACHE: Duration = Duration::from_secs(300);
/// Default bound on cached successful verifications.
pub const DEFAULT_VERIFICATION_CACHE: usize = 10_000;

/// Claims with a fixed meaning; everything else is a mapped claim (§3).
const FIXED_CLAIMS: [&str; 13] = [
    "ver",
    "iss",
    "aud",
    "sub",
    "idp",
    "kind",
    "sid",
    "iat",
    "nbf",
    "exp",
    "jti",
    "auth_time",
    "chain",
];

/// Serialization pinned by the relying application.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssertionFormat {
    /// Compact JWT.
    Jwt,
    /// General JWS JSON with one to three required signatures.
    Jws,
}

impl AssertionFormat {
    /// Resolve omitted settings using the original per-algorithm defaults.
    pub fn resolve(value: Option<&str>, algorithm: Algorithm) -> Result<Self, ConfigError> {
        match value {
            Some("jwt") if algorithm.components().len() == 1 => Ok(Self::Jwt),
            Some("jws") => Ok(Self::Jws),
            None => Ok(algorithm.default_format()),
            _ => Err(ConfigError::Format),
        }
    }
}

/// A single key algorithm or a normalized set of required signatures.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Algorithm {
    /// Ed25519 (RFC 8037).
    EdDsa,
    /// ML-DSA-65 (RFC 9964).
    MlDsa65,
    /// ECDSA P-384 with SHA-384.
    Es384,
    /// General JSON JWS requiring both ES384 and ML-DSA-65.
    Dual,
    /// EdDSA and ES384.
    EdEs,
    /// EdDSA and ML-DSA-65.
    EdMl,
    /// All three supported algorithms.
    All,
}

/// Protected type reserved for both signatures of a dual assertion.
pub const DUAL_TYP: &str = "abalone-hybrid+jwt";
/// A separate protected type prevents rewrapping one signature as compact JWT.
pub const JWS_TYP: &str = "abalone-assertion+jws";

/// Authorization field for the identity lookup API. JSON cannot appear in a bearer
/// credential, so only this hop wraps a verified General JWS in base64url.
#[must_use]
pub fn lookup_authorization(token: &[u8]) -> Vec<u8> {
    let mut field = b"Bearer ".to_vec();
    if token.first() == Some(&b'{') {
        field.extend(URL_SAFE_NO_PAD.encode(token).bytes());
    } else {
        field.extend_from_slice(token);
    }
    field
}

impl Algorithm {
    /// A scalar names a single algorithm or the original dual profile. An array
    /// is a required set, even when it has only one member.
    pub fn configured(
        value: &serde_json::Value,
        format: Option<&str>,
    ) -> Result<(Self, AssertionFormat), ConfigError> {
        let algorithm = match value {
            Value::String(name) if name == "ES384+ML-DSA-65" => Self::Dual,
            Value::String(name) => {
                Self::from_names(&[name.as_str()]).ok_or(ConfigError::Algorithm)?
            }
            Value::Array(names) if format == Some("jws") => {
                let names = names
                    .iter()
                    .map(Value::as_str)
                    .collect::<Option<Vec<_>>>()
                    .ok_or(ConfigError::Algorithm)?;
                Self::from_names(&names).ok_or(ConfigError::Algorithm)?
            }
            Value::Array(_) => return Err(ConfigError::Format),
            _ => return Err(ConfigError::Algorithm),
        };
        Ok((algorithm, AssertionFormat::resolve(format, algorithm)?))
    }

    pub fn components(self) -> &'static [Self] {
        match self {
            Self::EdDsa => &[Self::EdDsa],
            Self::Es384 => &[Self::Es384],
            Self::MlDsa65 => &[Self::MlDsa65],
            Self::Dual => &[Self::Es384, Self::MlDsa65],
            Self::EdEs => &[Self::EdDsa, Self::Es384],
            Self::EdMl => &[Self::EdDsa, Self::MlDsa65],
            Self::All => &[Self::EdDsa, Self::Es384, Self::MlDsa65],
        }
    }
    pub fn from_names(names: &[&str]) -> Option<Self> {
        [
            Self::EdDsa,
            Self::Es384,
            Self::MlDsa65,
            Self::Dual,
            Self::EdEs,
            Self::EdMl,
            Self::All,
        ]
        .into_iter()
        .find(|p| {
            p.components().len() == names.len()
                && p.components()
                    .iter()
                    .all(|a| names.contains(&a.jose_name()))
        })
    }
    pub fn default_format(self) -> AssertionFormat {
        if self.components().len() > 1 {
            AssertionFormat::Jws
        } else {
            AssertionFormat::Jwt
        }
    }
    /// Sign the policy into each part so subsets cannot be re-used across profiles.
    pub const fn json_typ(self) -> &'static str {
        match self {
            Self::Dual => DUAL_TYP,
            Self::EdEs => "abalone-ed-es+jws",
            Self::EdMl => "abalone-ed-ml+jws",
            Self::All => "abalone-ed-es-ml+jws",
            _ => JWS_TYP,
        }
    }
    pub fn accepts(self, key: Self) -> bool {
        self.components().contains(&key)
    }
    /// The JOSE `alg` for a single key, or the display name of a set.
    #[must_use]
    pub const fn jose_name(self) -> &'static str {
        match self {
            Self::EdDsa => "EdDSA",
            Self::MlDsa65 => "ML-DSA-65",
            Self::Es384 => "ES384",
            Self::Dual => "ES384+ML-DSA-65",
            Self::EdEs => "EdDSA+ES384",
            Self::EdMl => "EdDSA+ML-DSA-65",
            Self::All => "EdDSA+ES384+ML-DSA-65",
        }
    }

    /// Signature length in bytes.
    #[must_use]
    pub const fn signature_len(self) -> usize {
        match self {
            Self::EdDsa => 64,
            Self::MlDsa65 => 3309,
            Self::Es384 => 96,
            Self::Dual => 3405,
            Self::EdEs => 160,
            Self::EdMl => 3373,
            Self::All => 3469,
        }
    }

    fn verification(self) -> Option<&'static dyn signature::VerificationAlgorithm> {
        Some(match self {
            Self::EdDsa => &signature::ED25519,
            Self::MlDsa65 => &signature::ML_DSA_65,
            Self::Es384 => &signature::ECDSA_P384_SHA384_FIXED,
            Self::Dual | Self::EdEs | Self::EdMl | Self::All => return None,
        })
    }
}

/// A public JWK as published in the JWKS (OKP, EC or AKP), as JSON text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicJwk(pub String);

/// Where keys come from.
#[derive(Clone, Debug)]
pub enum KeySource {
    /// Pinned keys from the application's configuration (default, recommended).
    Pinned(Vec<PublicJwk>),
    /// JWKS over HTTPS with a pinned CA; never plain HTTP, never a URL from a token.
    /// Fetching goes through a [`JwksFetcher`] supplied by the application.
    Jwks { url: String },
}

/// A fetched JWKS response. [`JwksDocument::from_response`] fills the cache fields from
/// the response headers.
#[derive(Clone, Debug)]
pub struct JwksDocument {
    pub body: Vec<u8>,
    /// The response's `Cache-Control` `max-age`, if any.
    pub max_age: Option<Duration>,
    /// How old the response already is: its `Age` header, or the time since its `Date`
    /// if that is larger (a cache between the application and Abalone). Subtracted from
    /// the cache lifetime (identity-jwt.md §10).
    pub age: Duration,
    /// `Cache-Control` has `no-store` or `no-cache`: the keys replace the cached ones
    /// (removals take effect) but verify nothing until a cacheable response is loaded.
    pub no_store: bool,
}

impl JwksDocument {
    /// A document with the cache fields read from the response's `Cache-Control` values
    /// (every header line) and `Age` value. A repeated or unparseable `max-age`, or an
    /// unparseable `Age`, is refused like a failed fetch. An application that sees the
    /// response's `Date` should raise [`JwksDocument::age`] to the time since it.
    pub fn from_response(
        body: Vec<u8>,
        cache_control: &[&str],
        age: Option<&str>,
    ) -> Result<Self, VerifyError> {
        let mut max_age = None;
        let mut no_store = false;
        for part in cache_control.iter().flat_map(|v| v.split(',')) {
            let lower = part.trim().to_ascii_lowercase();
            let (name, arg) = lower.split_once('=').unwrap_or((&lower, ""));
            match name.trim() {
                "max-age" if max_age.is_none() => {
                    let secs = arg
                        .trim()
                        .trim_matches('"')
                        .parse::<u64>()
                        .map_err(|_| VerifyError::Fetch)?;
                    max_age = Some(Duration::from_secs(secs));
                }
                "max-age" => return Err(VerifyError::Fetch),
                "no-store" | "no-cache" => no_store = true,
                _ => {}
            }
        }
        let age = match age {
            Some(a) => Duration::from_secs(a.trim().parse().map_err(|_| VerifyError::Fetch)?),
            None => Duration::ZERO,
        };
        Ok(Self {
            body,
            max_age,
            age,
            no_store,
        })
    }
}

/// Fetches a JWKS document over HTTPS. The application owns the HTTP client and must pin
/// the CA it trusts for the URL; it must not follow redirects to other hosts.
pub trait JwksFetcher: Send + Sync {
    fn fetch(&self, url: &str) -> impl Future<Output = Result<JwksDocument, VerifyError>> + Send;
}

/// Verifier settings.
#[derive(Clone, Debug)]
pub struct VerifierConfig {
    /// Expected `iss`, exact (the deployment's auth origin).
    pub issuer: String,
    /// Expected `aud`, exact.
    pub audience: String,
    pub algorithm: Algorithm,
    pub format: AssertionFormat,
    pub keys: KeySource,
    /// At most [`MAX_LEEWAY`].
    pub leeway: Duration,
    /// At most [`MAX_TOKEN_LIFETIME`].
    pub max_lifetime: Duration,
    /// Accepted `kind` values; `["user"]` unless the application opts into others.
    pub accepted_kinds: Vec<String>,
    /// Maximum `chain` length accepted; `None` refuses any `chain` (nested mode, ADR 0010).
    pub max_chain: Option<u32>,
    /// Successful verifications cached by token (0 disables the cache).
    pub verification_cache_entries: usize,
}

impl VerifierConfig {
    /// Settings with the defaults: 30 s leeway, 300 s maximum lifetime, `kind` `user`
    /// only, no nested issuers, verification cache on.
    #[must_use]
    pub fn new(
        issuer: impl Into<String>,
        audience: impl Into<String>,
        algorithm: Algorithm,
        keys: KeySource,
    ) -> Self {
        Self {
            issuer: issuer.into(),
            audience: audience.into(),
            algorithm,
            format: algorithm.default_format(),
            keys,
            leeway: MAX_LEEWAY,
            max_lifetime: MAX_TOKEN_LIFETIME,
            accepted_kinds: vec!["user".to_owned()],
            max_chain: None,
            verification_cache_entries: DEFAULT_VERIFICATION_CACHE,
        }
    }
}

/// Configuration refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    #[error("leeway above 30 s")]
    Leeway,
    #[error("max_lifetime above 300 s")]
    Lifetime,
    #[error("missing pinned key for a required algorithm")]
    MissingComponent,
    #[error("unknown, empty or duplicate assertion algorithm")]
    Algorithm,
    #[error("algorithm lists require explicit jws format and jwt requires one scalar algorithm")]
    Format,
    #[error("no keys and no JWKS URL")]
    NoKeys,
    #[error("JWKS URL must be https")]
    InsecureJwksUrl,
    #[error("empty issuer or audience")]
    Empty,
    /// Pinned key `n` (0-based) is not a valid public JWK of a supported type.
    #[error("pinned key {0} is not a valid public JWK")]
    BadKey(usize),
    /// Pinned key `n` is not of the configured algorithm.
    #[error("pinned key {0} is not of the configured algorithm")]
    KeyAlgorithm(usize),
    #[error("two pinned keys with the same kid")]
    DuplicateKid,
}

/// Why a token was refused. Variants follow identity-jwt.md §10 item by item.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VerifyError {
    #[error("not exactly one assertion header")] // 1
    HeaderCount,
    #[error("malformed token")] // 2
    Malformed,
    #[error("wrong typ")] // 3
    Typ,
    #[error("unknown kid")] // 4
    UnknownKid,
    #[error("algorithm mismatch")] // 5
    Algorithm,
    #[error("forbidden header parameter")] // 6
    ForbiddenHeader,
    #[error("bad signature")] // 7
    Signature,
    #[error("wrong issuer")] // 8
    Issuer,
    #[error("wrong audience")] // 9
    Audience,
    #[error("expired or not yet valid")] // 10
    Time,
    #[error("unsupported version")] // 11
    Version,
    #[error("principal kind not accepted")] // 12
    Kind,
    #[error("nested chain not accepted")] // 13
    Chain,
    #[error("lifetime or issue time out of bounds")] // 14
    Lifetime,
    /// No usable JWKS: never fetched, expired, or the fetch failed.
    #[error("JWKS fetch failed")]
    Fetch,
}

/// A verified identity. Application records should key on `sub` (§4).
#[derive(Clone, PartialEq)]
pub struct Identity {
    pub sub: String,
    pub idp_iss: String,
    pub idp_sub: String,
    pub kind: String,
    /// Per-application session reference: the lookup-API cache key.
    pub sid: String,
    pub iat: u64,
    pub exp: u64,
    pub auth_time: u64,
    pub jti: String,
    pub chain: Vec<String>,
    /// Mapped claims, by name.
    pub claims: BTreeMap<String, Value>,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Mapped claims may hold e-mail addresses; print names only.
        f.debug_struct("Identity")
            .field("sub", &self.sub)
            .field("kind", &self.kind)
            .field("exp", &self.exp)
            .field("claims", &self.claims.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Default)]
struct KeyCache {
    keys: HashMap<String, VerifyKey>,
    /// JWKS source: when the keys stop being usable (Unix seconds). `None`: never loaded.
    expires_at: Option<u64>,
    last_fetch_attempt: Option<u64>,
    /// Only this fetch may still install a response. The cooldown makes start times unique.
    pending_fetch: Option<u64>,
}

#[derive(Debug)]
struct CachedVerification {
    kids: Vec<String>,
    /// `nbf` of the token; `iat` and `exp` are in `identity`. Every hit re-applies the time
    /// checks of items 10 and 14 to them (wave C review CX-JWT-03).
    nbf: u64,
    identity: Identity,
}

/// Successful verifications by SHA-256 of the token, and when expired ones were last
/// removed.
#[derive(Debug, Default)]
struct VerificationCache {
    entries: HashMap<[u8; 32], CachedVerification>,
    last_sweep: u64,
}

/// Interval between two sweeps of expired verifications out of the cache, in seconds, so
/// that memory tracks the tokens in use rather than the cache bound.
pub const VERIFICATION_CACHE_SWEEP: Duration = Duration::from_secs(60);

/// A configured verifier. Cheap to share (`Arc<Verifier>`); every method takes `&self`.
#[derive(Debug)]
pub struct Verifier {
    config: VerifierConfig,
    keys: Mutex<KeyCache>,
    verified: Mutex<VerificationCache>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn secs(d: Duration) -> u64 {
    d.as_secs()
}

impl Verifier {
    /// Checks the configuration and loads pinned keys.
    pub fn new(config: VerifierConfig) -> Result<Self, ConfigError> {
        if config.leeway > MAX_LEEWAY {
            return Err(ConfigError::Leeway);
        }
        if config.max_lifetime > MAX_TOKEN_LIFETIME {
            return Err(ConfigError::Lifetime);
        }
        if config.issuer.is_empty() || config.audience.is_empty() {
            return Err(ConfigError::Empty);
        }
        if config.algorithm.components().len() > 1 && config.format == AssertionFormat::Jwt {
            return Err(ConfigError::Format);
        }
        let mut cache = KeyCache::default();
        match &config.keys {
            KeySource::Pinned(keys) if keys.is_empty() => return Err(ConfigError::NoKeys),
            KeySource::Pinned(keys) => {
                for (i, jwk) in keys.iter().enumerate() {
                    let key = parse_jwk_text(&jwk.0).map_err(|_| ConfigError::BadKey(i))?;
                    if !config.algorithm.accepts(key.alg) {
                        return Err(ConfigError::KeyAlgorithm(i));
                    }
                    if cache.keys.insert(key.kid.clone(), key).is_some() {
                        return Err(ConfigError::DuplicateKid);
                    }
                }
                if config
                    .algorithm
                    .components()
                    .iter()
                    .any(|a| !cache.keys.values().any(|k| k.alg == *a))
                {
                    return Err(ConfigError::MissingComponent);
                }
            }
            KeySource::Jwks { url } => {
                // Exact scheme, case-sensitive; a host is required.
                let rest = url
                    .strip_prefix("https://")
                    .ok_or(ConfigError::InsecureJwksUrl)?;
                if rest.is_empty() || rest.starts_with('/') {
                    return Err(ConfigError::InsecureJwksUrl);
                }
            }
        }
        Ok(Self {
            config,
            keys: Mutex::new(cache),
            verified: Mutex::new(VerificationCache::default()),
        })
    }

    /// The configuration.
    #[must_use]
    pub fn config(&self) -> &VerifierConfig {
        &self.config
    }

    fn uses_jwks(&self) -> bool {
        matches!(self.config.keys, KeySource::Jwks { .. })
    }

    /// The `kid`s of the keys currently usable.
    #[must_use]
    pub fn known_kids(&self) -> Vec<String> {
        let mut kids: Vec<String> = lock(&self.keys).keys.keys().cloned().collect();
        kids.sort();
        kids
    }

    /// Whether the JWKS should be fetched now: never loaded, or within 30 s of its expiry
    /// (refreshing early keeps the old keys usable while the fetch runs). Always `false`
    /// for pinned keys.
    #[must_use]
    pub fn jwks_refresh_due(&self, now: u64) -> bool {
        if !self.uses_jwks() {
            return false;
        }
        lock(&self.keys)
            .expires_at
            .is_none_or(|e| now >= e.saturating_sub(secs(JWKS_REFETCH_INTERVAL)))
    }

    /// Records a fetch attempt if one is allowed now (at most one per 30 s).
    fn claim_fetch(&self, now: u64) -> bool {
        let mut cache = lock(&self.keys);
        let allowed = cache
            .last_fetch_attempt
            .is_none_or(|t| now.saturating_sub(t) >= secs(JWKS_REFETCH_INTERVAL));
        if allowed {
            cache.last_fetch_attempt = Some(now);
            cache.pending_fetch = Some(now);
        }
        allowed
    }

    /// Replaces the keys with a fetched JWKS document. Cached verifications under a `kid`
    /// that is no longer published are dropped (§10). The JWKS is used for its `max-age`,
    /// between 30 s and 10 minutes, 5 minutes if none is given, less the response's `age`;
    /// a `no_store` document is not used at all.
    ///
    /// Every call installs `doc`, whenever its fetch started: an application that runs its
    /// own fetches must load them in the order they started, or a slow response can put back
    /// a key a newer one removed. `verify_with` orders its own fetches.
    pub fn load_jwks(&self, doc: &JwksDocument, now: u64) -> Result<(), VerifyError> {
        self.install_jwks(doc, now, None)
    }

    fn install_jwks(
        &self,
        doc: &JwksDocument,
        now: u64,
        fetch_started: Option<u64>,
    ) -> Result<(), VerifyError> {
        if !self.uses_jwks() {
            return Err(VerifyError::Fetch);
        }
        let keys = parse_jwks(&doc.body).map_err(|e| match e {
            JwksError::Malformed | JwksError::Private | JwksError::DuplicateKid => {
                VerifyError::Fetch
            }
        })?;
        let ttl = if doc.no_store {
            Duration::ZERO
        } else {
            doc.max_age
                .unwrap_or(DEFAULT_JWKS_CACHE)
                .clamp(JWKS_REFETCH_INTERVAL, MAX_JWKS_CACHE)
                .saturating_sub(doc.age)
        };
        // Match cached()'s lock order. Check and replace under the same lock so
        // neither a later fetch nor a direct load can be undone by a slow response.
        let mut verified = lock(&self.verified);
        let mut cache = lock(&self.keys);
        if fetch_started.is_some() && cache.pending_fetch != fetch_started {
            return Ok(());
        }
        cache.pending_fetch = None;
        verified
            .entries
            .retain(|_, c| c.kids.iter().all(|k| keys.contains_key(k)));
        cache.keys = keys;
        cache.expires_at = Some(now.saturating_add(secs(ttl)));
        Ok(())
    }

    async fn refresh<F: JwksFetcher>(&self, fetcher: &F, now: u64) -> Result<(), VerifyError> {
        let KeySource::Jwks { url } = &self.config.keys else {
            return Ok(());
        };
        let doc = fetcher.fetch(url).await?;
        self.install_jwks(&doc, now, Some(now))
    }

    /// Verifies the values of every `Abalone-Assertion` header of a request at `now` (Unix
    /// seconds), fetching the JWKS when it is due and once (at most every 30 s) when the
    /// token names an unknown `kid`. With pinned keys this is [`Verifier::verify`].
    pub async fn verify_with<F: JwksFetcher>(
        &self,
        fetcher: &F,
        header_values: &[&[u8]],
        now: u64,
    ) -> Result<Identity, VerifyError> {
        if self.jwks_refresh_due(now) && self.claim_fetch(now) {
            // A failure leaves the previous keys in place until they expire.
            let _ = self.refresh(fetcher, now).await;
        }
        match self.verify(header_values, now) {
            Err(VerifyError::UnknownKid) if self.uses_jwks() && self.claim_fetch(now) => {
                self.refresh(fetcher, now).await?;
                self.verify(header_values, now)
            }
            other => other,
        }
    }

    /// Verifies the values of every `Abalone-Assertion` header of a request at `now` (Unix
    /// seconds), with the keys currently held. Never fetches.
    pub fn verify(&self, header_values: &[&[u8]], now: u64) -> Result<Identity, VerifyError> {
        match header_values {
            [one] => self.verify_token(one, now),
            _ => Err(VerifyError::HeaderCount),
        }
    }

    /// Verifies one raw assertion (compact JWT or General JWS JSON) against the configured policy.
    pub fn verify_token(&self, token: &[u8], now: u64) -> Result<Identity, VerifyError> {
        if token.len() > MAX_TOKEN_BYTES {
            return Err(VerifyError::Malformed);
        }
        let cache_key: Option<[u8; 32]> = (self.config.verification_cache_entries > 0)
            .then(|| {
                digest::digest(&digest::SHA256, token)
                    .as_ref()
                    .try_into()
                    .ok()
            })
            .flatten();
        if let Some(k) = &cache_key
            && let Some(result) = self.cached(k, now)
        {
            return result;
        }
        let (kid, nbf, identity) = self.verify_uncached(token, now)?;
        if let Some(k) = cache_key {
            self.remember(k, kid, nbf, &identity, now);
        }
        Ok(identity)
    }

    /// The cached verification of a token: `None` on a miss, or when its key is no longer
    /// published or within the key cache (the uncached path then decides); otherwise the
    /// identity, or the error the uncached path returns at this clock. The time checks of
    /// items 10 and 14 are applied again on every hit, so a clock stepped back makes a
    /// cached token "not yet valid" exactly as it does a fresh one (CX-JWT-03).
    fn cached(&self, key: &[u8; 32], now: u64) -> Option<Result<Identity, VerifyError>> {
        let verified = lock(&self.verified);
        let hit = verified.entries.get(key)?;
        let keys = self.current_keys(now).ok()?;
        if !hit.kids.iter().all(|kid| keys.keys.contains_key(kid)) {
            return None;
        }
        let leeway = secs(self.config.leeway);
        let id = &hit.identity;
        Some(
            check_validity(id.exp, hit.nbf, now, leeway)
                .and_then(|()| check_issued_at(id.iat, now, leeway))
                .map(|()| id.clone()),
        )
    }

    fn remember(&self, key: [u8; 32], kids: Vec<String>, nbf: u64, identity: &Identity, now: u64) {
        let leeway = secs(self.config.leeway);
        let max = self.config.verification_cache_entries;
        let mut cache = lock(&self.verified);
        let live = |c: &CachedVerification| c.identity.exp.saturating_add(leeway) > now;
        // Expired entries leave at least once a minute, not only when the cache is full.
        if now.abs_diff(cache.last_sweep) >= secs(VERIFICATION_CACHE_SWEEP) {
            cache.entries.retain(|_, c| live(c));
            cache.last_sweep = now;
        }
        if cache.entries.len() >= max {
            cache.entries.retain(|_, c| live(c));
            if cache.entries.len() >= max {
                cache.entries.clear();
            }
        }
        cache.entries.insert(
            key,
            CachedVerification {
                kids,
                nbf,
                identity: identity.clone(),
            },
        );
    }

    fn current_keys(&self, now: u64) -> Result<std::sync::MutexGuard<'_, KeyCache>, VerifyError> {
        let cache = lock(&self.keys);
        if self.uses_jwks() && cache.expires_at.is_none_or(|e| now >= e) {
            return Err(VerifyError::Fetch);
        }
        Ok(cache)
    }

    /// Items 2–14 on a token not in the cache: the key's `kid`, the token's `nbf` and the
    /// identity.
    fn verify_uncached(
        &self,
        token: &[u8],
        now: u64,
    ) -> Result<(Vec<String>, u64, Identity), VerifyError> {
        let text = std::str::from_utf8(token).map_err(|_| VerifyError::Malformed)?;
        let (p64, kids) = match self.config.format {
            AssertionFormat::Jws => self.verify_json(token, now)?,
            AssertionFormat::Jwt => {
                let mut parts = text.split('.');
                let (Some(h), Some(p), Some(s), None) =
                    (parts.next(), parts.next(), parts.next(), parts.next())
                else {
                    return Err(VerifyError::Malformed);
                };
                let (_, kid) = self.verify_part(h, p, s, now)?;
                (p.to_owned(), vec![kid])
            }
        };
        let payload_bytes = URL_SAFE_NO_PAD
            .decode(p64)
            .map_err(|_| VerifyError::Malformed)?;
        let claims = strict_json::parse_object(&payload_bytes).ok_or(VerifyError::Malformed)?;
        let (nbf, identity) = self.check_claims(claims, now)?;
        Ok((kids, nbf, identity))
    }

    fn verify_json(&self, token: &[u8], now: u64) -> Result<(String, Vec<String>), VerifyError> {
        if token.first() != Some(&b'{')
            || token.iter().any(|c| c.is_ascii_whitespace() || *c == b'\\')
        {
            return Err(VerifyError::Malformed);
        }
        let mut obj = strict_json::parse_object(token).ok_or(VerifyError::Malformed)?;
        if obj.len() != 2 {
            return Err(VerifyError::Malformed);
        }
        let Some(Value::String(payload)) = obj.remove("payload") else {
            return Err(VerifyError::Malformed);
        };
        let Some(Value::Array(parts)) = obj.remove("signatures") else {
            return Err(VerifyError::Malformed);
        };
        let required = self.config.algorithm.components().len();
        if parts.len() != required {
            return Err(VerifyError::Algorithm);
        }
        let mut kids = Vec::with_capacity(required);
        let mut seen = Vec::with_capacity(required);
        for part in parts {
            let sig = part
                .as_object()
                .filter(|m| m.len() == 2)
                .ok_or(VerifyError::Malformed)?;
            let field = |k: &str| {
                sig.get(k)
                    .and_then(Value::as_str)
                    .ok_or(VerifyError::Malformed)
            };
            let (alg, kid) =
                self.verify_part(field("protected")?, &payload, field("signature")?, now)?;
            if seen.contains(&alg) {
                return Err(VerifyError::Algorithm);
            }
            seen.push(alg);
            kids.push(kid);
        }
        // Require both keys in one snapshot even across a concurrent refresh.
        let keys = self.current_keys(now)?;
        if !kids.iter().all(|k| keys.keys.contains_key(k)) {
            return Err(VerifyError::UnknownKid);
        }
        Ok((payload, kids))
    }

    fn verify_part(
        &self,
        h64: &str,
        p64: &str,
        s64: &str,
        now: u64,
    ) -> Result<(Algorithm, String), VerifyError> {
        let bytes = URL_SAFE_NO_PAD
            .decode(h64)
            .map_err(|_| VerifyError::Malformed)?;
        let header = strict_json::parse_object(&bytes).ok_or(VerifyError::Malformed)?;
        if header
            .keys()
            .any(|name| !matches!(name.as_str(), "typ" | "alg" | "kid"))
        {
            return Err(VerifyError::ForbiddenHeader);
        }
        let typ = match (self.config.format, self.config.algorithm) {
            (AssertionFormat::Jwt, _) => TYP,
            (AssertionFormat::Jws, alg) => alg.json_typ(),
        };
        if header.get("typ").and_then(Value::as_str) != Some(typ) {
            return Err(VerifyError::Typ);
        }
        let kid = header
            .get("kid")
            .and_then(Value::as_str)
            .ok_or(VerifyError::UnknownKid)?;
        let key = self
            .current_keys(now)?
            .keys
            .get(kid)
            .cloned()
            .ok_or(VerifyError::UnknownKid)?;
        let alg = key.alg;
        if !self.config.algorithm.accepts(alg)
            || header.get("alg").and_then(Value::as_str) != Some(alg.jose_name())
        {
            return Err(VerifyError::Algorithm);
        }
        let sig = URL_SAFE_NO_PAD
            .decode(s64)
            .map_err(|_| VerifyError::Malformed)?;
        if sig.len() != alg.signature_len() {
            return Err(VerifyError::Signature);
        }
        signature::UnparsedPublicKey::new(
            alg.verification().ok_or(VerifyError::Algorithm)?,
            &key.public,
        )
        .verify(format!("{h64}.{p64}").as_bytes(), &sig)
        .map_err(|_| VerifyError::Signature)?;
        Ok((alg, key.kid))
    }

    /// Items 8–14; returns the token's `nbf` with the identity.
    fn check_claims(
        &self,
        mut claims: Map<String, Value>,
        now: u64,
    ) -> Result<(u64, Identity), VerifyError> {
        let c = &self.config;
        let leeway = secs(c.leeway);
        // Item 8.
        if claims.get("iss").and_then(Value::as_str) != Some(c.issuer.as_str()) {
            return Err(VerifyError::Issuer);
        }
        // Item 9: a string, never an array.
        if claims.get("aud").and_then(Value::as_str) != Some(c.audience.as_str()) {
            return Err(VerifyError::Audience);
        }
        let iat = num(&claims, "iat")?;
        let nbf = num(&claims, "nbf")?;
        let exp = num(&claims, "exp")?;
        // Item 10.
        check_validity(exp, nbf, now, leeway)?;
        // Item 11.
        if claims.get("ver").and_then(Value::as_u64) != Some(VERSION) {
            return Err(VerifyError::Version);
        }
        // Item 12.
        let kind = text(&claims, "kind")?;
        if !c.accepted_kinds.contains(&kind) {
            return Err(VerifyError::Kind);
        }
        // Item 13.
        let chain = match claims.get("chain") {
            None => Vec::new(),
            Some(Value::Array(items)) => {
                let max = c.max_chain.ok_or(VerifyError::Chain)?;
                if items.is_empty() || u32::try_from(items.len()).unwrap_or(u32::MAX) > max {
                    return Err(VerifyError::Chain);
                }
                items
                    .iter()
                    .map(|i| i.as_str().map(str::to_owned).ok_or(VerifyError::Malformed))
                    .collect::<Result<Vec<_>, _>>()?
            }
            Some(_) => return Err(VerifyError::Malformed),
        };
        // Item 14.
        let lifetime = exp.checked_sub(iat).ok_or(VerifyError::Lifetime)?;
        check_issued_at(iat, now, leeway)?;
        if nbf > exp || lifetime > secs(c.max_lifetime) {
            return Err(VerifyError::Lifetime);
        }
        let (idp_iss, idp_sub) = match claims.get("idp") {
            Some(Value::Object(idp)) if idp.len() == 2 => (text(idp, "iss")?, text(idp, "sub")?),
            _ => return Err(VerifyError::Malformed),
        };
        let identity = Identity {
            sub: text(&claims, "sub")?,
            idp_iss,
            idp_sub,
            kind,
            sid: text(&claims, "sid")?,
            iat,
            exp,
            auth_time: num(&claims, "auth_time")?,
            jti: text(&claims, "jti")?,
            chain,
            claims: BTreeMap::new(),
        };
        for name in FIXED_CLAIMS {
            claims.remove(name);
        }
        Ok((
            nbf,
            Identity {
                claims: claims.into_iter().collect(),
                ..identity
            },
        ))
    }
}

/// Item 10: `exp` > now − leeway and `nbf` ≤ now + leeway.
fn check_validity(exp: u64, nbf: u64, now: u64, leeway: u64) -> Result<(), VerifyError> {
    if exp.saturating_add(leeway) <= now || nbf > now.saturating_add(leeway) {
        return Err(VerifyError::Time);
    }
    Ok(())
}

/// The clock-dependent part of item 14: `iat` ≤ now + leeway. (`nbf` ≤ `exp` and the
/// lifetime cap do not depend on the clock.)
fn check_issued_at(iat: u64, now: u64, leeway: u64) -> Result<(), VerifyError> {
    if iat > now.saturating_add(leeway) {
        return Err(VerifyError::Lifetime);
    }
    Ok(())
}

fn num(claims: &Map<String, Value>, name: &str) -> Result<u64, VerifyError> {
    claims
        .get(name)
        .and_then(Value::as_u64)
        .ok_or(VerifyError::Malformed)
}

fn text(claims: &Map<String, Value>, name: &str) -> Result<String, VerifyError> {
    claims
        .get(name)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or(VerifyError::Malformed)
}

/// Parses and checks the JOSE header of a compact token the way [`Verifier`] does (items
/// 2, 3 and 6), for fuzzing. Returns the `kid` and `alg`.
#[doc(hidden)]
#[must_use]
pub fn fuzz_parse_header(token: &[u8]) -> Option<(String, String)> {
    let text = std::str::from_utf8(token).ok()?;
    let h64 = text.split('.').next()?;
    let header = strict_json::parse_object(&URL_SAFE_NO_PAD.decode(h64).ok()?)?;
    if header
        .keys()
        .any(|k| !matches!(k.as_str(), "typ" | "alg" | "kid"))
    {
        return None;
    }
    Some((
        header.get("kid")?.as_str()?.to_owned(),
        header.get("alg")?.as_str()?.to_owned(),
    ))
}

#[cfg(test)]
mod tests;
