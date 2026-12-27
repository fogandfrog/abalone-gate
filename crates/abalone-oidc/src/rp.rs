//! The relying party for one provider (endpoints.md §3.2–§3.4, ADR 0011).
//!
//! Owned flow code: discovery from the fixed issuer, the authorization request with PKCE
//! S256, `state` and `nonce`, the RFC 9207 `iss` check, the code exchange, the JWKS cache,
//! userinfo and logout. Every signature and claim check of a provider token goes through
//! `jsonwebtoken` with the aws-lc-rs backend; this module only selects the key, builds the
//! `Validation` (resolution F5) and applies the policy checks on the decoded claims.

use std::future::Future;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use abalone_core::config::{ClaimValue, IdTokenAlg, Provider, ProviderClaim, ProviderKind};
use abalone_core::policy::{ClaimData, EmailDomain, ProviderIdentity, UnixTime};
use abalone_core::secret::SecretBytes;
use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use bytes::Bytes;
use jsonwebtoken::jwk::{
    AlgorithmParameters, EllipticCurve, Jwk, JwkSet, KeyAlgorithm, KeyOperations, PublicKeyUse,
};
use jsonwebtoken::{Algorithm, DecodingKey, Header, Validation};
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value};
use std::sync::Arc;
use tokio::runtime::Handle;
use tokio::sync::watch;

use crate::{
    AuthorizationStart, CallbackParams, FlowContext, FlowSecrets, HttpClient, LogoutRequest,
    OidcError, VerifiedLogin,
};

/// Response body caps (endpoints.md §3.3).
pub const MAX_BODY: usize = 256 * 1024;
pub const MAX_TOKEN_BODY: usize = 64 * 1024;
/// Discovery is cached this long.
pub const DISCOVERY_TTL: Duration = Duration::from_secs(24 * 3600);
/// Past its TTL, a cached discovery document is still served while one request at a time
/// refreshes it, and a failed refresh is retried at most this often.
pub const DISCOVERY_RETRY_INTERVAL: Duration = Duration::from_secs(60);
/// JWKS cache bounds and the unknown-`kid` refetch interval.
pub const JWKS_MIN_TTL: Duration = Duration::from_secs(300);
pub const JWKS_MAX_TTL: Duration = Duration::from_secs(24 * 3600);
pub const JWKS_REFETCH_INTERVAL: Duration = Duration::from_secs(60);
/// Retry bounds of a discovery or JWKS load that failed with nothing usable cached (no
/// document yet, or a JWKS past its max-age), per budget (CX-FN-03): after a failure the
/// budget waits this long before its next attempt, twice as long after each further
/// failure in a row, at most [`FETCH_RETRY_MAX`]; a success resets both budgets.
pub const FETCH_RETRY_MIN: Duration = Duration::from_secs(1);
pub const FETCH_RETRY_MAX: Duration = Duration::from_secs(60);
/// Clock leeway and the `iat` window.
pub const LEEWAY_SECS: u64 = 30;
pub const IAT_WINDOW_SECS: u64 = 300;
/// Back-channel logout event.
pub const BACKCHANNEL_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";

/// Authorization parameters the operator cannot override (configuration.md §2.7).
const RESERVED_PARAMS: &[&str] = &[
    "response_type",
    "client_id",
    "redirect_uri",
    "scope",
    "state",
    "nonce",
    "code_challenge",
    "code_challenge_method",
    "prompt",
    "max_age",
    "response_mode",
    "request",
    "request_uri",
];

/// The validated discovery document.
#[derive(Clone, Debug)]
pub struct Discovery {
    pub authorization_endpoint: url::Url,
    pub token_endpoint: url::Url,
    pub jwks_uri: url::Url,
    pub userinfo_endpoint: Option<url::Url>,
    pub end_session_endpoint: Option<url::Url>,
    /// RFC 9207 support: `iss` is then required in authorization responses.
    pub iss_parameter_supported: bool,
    /// `claims_supported` when it is an array of strings, `None` otherwise (absent or of
    /// another type). The gateway does not use it, so it never refuses a document;
    /// `config validate --online` checks it (configuration.md §4 rules 16 and 25).
    pub claims_supported: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct DiscoveryDoc {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    #[serde(default)]
    userinfo_endpoint: Option<String>,
    #[serde(default)]
    end_session_endpoint: Option<String>,
    #[serde(default)]
    authorization_response_iss_parameter_supported: Option<bool>,
    #[serde(default)]
    code_challenge_methods_supported: Option<Vec<String>>,
    /// Kept as any JSON value: a malformed member must not refuse the document.
    #[serde(default)]
    claims_supported: Option<Value>,
}

/// Why a provider URL is refused before any request is made (endpoints.md §3.3).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum UrlProblem {
    #[error("not a URL")]
    NotUrl,
    #[error("not HTTPS")]
    NotHttps,
    #[error("carries credentials")]
    Credentials,
    #[error("carries a fragment")]
    Fragment,
    /// The host (as the URL writes it) is not in `endpoint_hosts`.
    #[error("host {0} is not in endpoint_hosts")]
    Host(String),
    /// The port is neither the issuer's nor in `endpoint_ports`.
    #[error("port {0} is neither the issuer's nor in endpoint_ports")]
    Port(u16),
}

/// An endpoint of a discovery document that the gateway refuses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointRefusal {
    /// The member, e.g. `token_endpoint`.
    pub name: &'static str,
    /// Its sanitized diagnostic value, without credentials, query or fragment.
    pub value: String,
    pub problem: UrlProblem,
}

impl std::fmt::Display for EndpointRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} \"{}\": {}", self.name, self.value, self.problem)
    }
}

/// Why the gateway would not use a provider's discovery document. At runtime each of these
/// is [`OidcError::ProviderUnavailable`]; [`RelyingParty::check_discovery`] reports which
/// (`config validate --online`, configuration.md §4). Values from the document are escaped
/// and shortened ([`printable`]), so printing one cannot drive the terminal.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DiscoveryError {
    /// The discovery URL itself is refused (for example, the issuer's host is not in
    /// `endpoint_hosts`): no request was made.
    #[error("the discovery URL is refused: {0}")]
    Url(UrlProblem),
    /// No response: name resolution, an address that is not public without
    /// `allow_private_addresses`, connection, TLS, the 10 s timeout or a body over 256 KiB.
    #[error(
        "no response (name resolution, an address that is not public without allow_private_addresses, connection, TLS 1.3 with Mozilla's roots, the 10 s timeout, or a body over 256 KiB)"
    )]
    Unreachable,
    /// A status other than 200; redirects are not followed.
    #[error("status {0}, not 200 (redirects are not followed)")]
    Status(u16),
    /// Not JSON, or a required member missing or of the wrong type.
    #[error("not a discovery document: {0}")]
    Malformed(String),
    /// `issuer` is not exactly the configured issuer (OIDC Discovery §4.3).
    #[error("issuer \"{0}\" is not exactly the configured issuer")]
    IssuerMismatch(String),
    /// `code_challenge_methods_supported` is present without `S256`.
    #[error("code_challenge_methods_supported does not list S256 (PKCE S256 is required)")]
    NoPkceS256,
    /// Every refused endpoint (at least one).
    #[error("{}", .0.iter().map(ToString::to_string).collect::<Vec<_>>().join("; "))]
    Endpoints(Vec<EndpointRefusal>),
}

/// A provider-supplied string for a message: control, format and other non-printable
/// characters and quotes escaped as Rust's `escape_debug` writes them, at most 200
/// characters, then `…`.
#[must_use]
pub fn printable(s: &str) -> String {
    const MAX: usize = 200;
    let mut chars = s.chars();
    let head: String = chars.by_ref().take(MAX).collect();
    let mut out = head.escape_debug().to_string();
    if chars.next().is_some() {
        out.push('…');
    }
    out
}

/// Sanitize before constructing the error so Debug is safe too. Only show a
/// full URL when it is a plain HTTP(S) address without sensitive components.
fn diagnostic_url(raw: &str) -> String {
    let Ok(url) = url::Url::parse(raw) else {
        return "[redacted]".into();
    };
    if !matches!(url.scheme(), "http" | "https") {
        return "[redacted]".into();
    }
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return printable(&url.origin().ascii_serialization());
    }
    printable(raw)
}

#[derive(Debug)]
struct Cached<T> {
    value: Arc<T>,
    fetched: Instant,
    ttl: Duration,
}

impl<T> Cached<T> {
    fn fresh(&self) -> bool {
        self.fetched.elapsed() < self.ttl
    }
}

/// Whose budget a discovery or JWKS fetch is charged to (RT-OIDC-2, CX-FN-03): logins (ID
/// tokens, which arrive over the authenticated token-endpoint response, the authorization
/// request and the logout redirect) or back-channel logout tokens, which anyone who can
/// reach endpoints.md §3.4 can post. Anonymous posts cannot spend the fetches a login
/// needs; a fetch by either refreshes the shared cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Budget {
    Login,
    Backchannel,
}

/// Failed loads of one budget in a row, and when the last one ended.
#[derive(Clone, Copy, Debug, Default)]
struct Backoff {
    failures: u32,
    last: Option<Instant>,
}

impl Backoff {
    /// [`FETCH_RETRY_MIN`], doubled for each further failure, at most [`FETCH_RETRY_MAX`].
    fn wait(self) -> Duration {
        let doublings = self.failures.saturating_sub(1);
        let factor = 1u32.checked_shl(doublings).unwrap_or(u32::MAX);
        FETCH_RETRY_MIN.saturating_mul(factor).min(FETCH_RETRY_MAX)
    }

    fn blocked(self, now: Instant) -> bool {
        self.failures > 0
            && self
                .last
                .is_some_and(|t| now.saturating_duration_since(t) < self.wait())
    }

    fn failed(&mut self, at: Instant) {
        self.failures = self.failures.saturating_add(1);
        self.last = Some(at);
    }
}

/// One [`Backoff`] per [`Budget`].
#[derive(Clone, Copy, Debug, Default)]
struct Backoffs {
    login: Backoff,
    backchannel: Backoff,
}

impl Backoffs {
    fn of(&mut self, budget: Budget) -> &mut Backoff {
        match budget {
            Budget::Login => &mut self.login,
            Budget::Backchannel => &mut self.backchannel,
        }
    }
}

#[derive(Debug, Default)]
struct Caches {
    discovery: Option<Cached<Discovery>>,
    /// When the last refresh of a stale document started.
    discovery_attempt: Option<Instant>,
    /// Failed loads of a missing discovery document.
    discovery_failures: Backoffs,
    /// The discovery fetch in flight, if any.
    discovery_flight: Option<Flight<Discovery>>,
    jwks: Option<Cached<Vec<ProviderKey>>>,
    /// Failed loads of a missing or expired JWKS.
    jwks_failures: Backoffs,
    /// The JWKS fetch in flight, if any.
    jwks_flight: Option<Flight<Vec<ProviderKey>>>,
    /// Unknown-`kid` refetches, one budget per token class (RT-OIDC-2): ID tokens arrive
    /// over the authenticated token-endpoint response, logout tokens from anyone who can
    /// reach the back-channel endpoint, so the latter cannot spend the logins' refetch.
    forced_jwks_login: Option<Instant>,
    forced_jwks_backchannel: Option<Instant>,
}

/// What a discovery or JWKS fetch ended with; `None` until it ends.
type Outcome<T> = Option<Result<Arc<T>, OidcError>>;

/// A discovery or JWKS fetch in flight (CX-FN-03, CX-F3-03). The fetch runs in a task of
/// its own, not in the request that started it: requests that need the document wait on
/// this channel for its one result, and a request that goes away (cancelled, its
/// connection reset) neither cancels the fetch nor lets another start in its place.
type Flight<T> = watch::Receiver<Outcome<T>>;

/// A document fetched in [`Flight`]s: its slot and failure budgets in [`Caches`].
trait Fetched: Sized + Send + Sync + 'static {
    fn flight(caches: &mut Caches) -> &mut Option<Flight<Self>>;
    fn failures(caches: &mut Caches) -> &mut Backoffs;
}

impl Fetched for Discovery {
    fn flight(caches: &mut Caches) -> &mut Option<Flight<Self>> {
        &mut caches.discovery_flight
    }

    fn failures(caches: &mut Caches) -> &mut Backoffs {
        &mut caches.discovery_failures
    }
}

impl Fetched for Vec<ProviderKey> {
    fn flight(caches: &mut Caches) -> &mut Option<Flight<Self>> {
        &mut caches.jwks_flight
    }

    fn failures(caches: &mut Caches) -> &mut Backoffs {
        &mut caches.jwks_failures
    }
}

/// Opens a flight in `caches` (the caller found none) and returns its sender, for
/// [`Remote::launch`] once the caches are unlocked, and the receiver the caller waits on.
fn open<T: Fetched>(caches: &mut Caches) -> (watch::Sender<Outcome<T>>, Flight<T>) {
    let (tx, rx) = watch::channel(None);
    *T::flight(caches) = Some(rx.clone());
    (tx, rx)
}

/// The result of the fetch `flight` waits on. A fetch task that ended without one (it
/// panicked, the runtime is shutting down, or there is no runtime) counts as a failure.
async fn landed<T>(mut flight: Flight<T>) -> Result<Arc<T>, OidcError> {
    let outcome = flight
        .wait_for(Option::is_some)
        .await
        .map(|outcome| (*outcome).clone());
    outcome
        .ok()
        .flatten()
        .unwrap_or(Err(OidcError::ProviderUnavailable))
}

/// Ends a fetch task: under one lock of the caches, closes the flight and, if the fetch
/// failed, charges the failure to `charge` (when a budget gates this fetch), then
/// publishes the result to the waiting requests. Dropped before [`Self::land`] (the
/// task panicked or was dropped unstarted), it closes the flight and charges a failure
/// all the same, and the waiting requests fail as the provider being unavailable: the
/// flight never stays open with no fetch behind it.
struct Landing<C: HttpClient, T: Fetched> {
    remote: Arc<Remote<C>>,
    tx: Option<watch::Sender<Outcome<T>>>,
    charge: Option<Budget>,
}

impl<C: HttpClient, T: Fetched> Landing<C, T> {
    fn land(mut self, result: Result<Arc<T>, OidcError>) {
        let Some(tx) = self.tx.take() else {
            return;
        };
        self.close(result.is_err());
        tx.send_replace(Some(result));
    }

    fn close(&self, failed: bool) {
        // A poisoned lock fails every request of this provider already.
        let Ok(mut caches) = self.remote.caches.lock() else {
            return;
        };
        *T::flight(&mut caches) = None;
        if let Some(budget) = self.charge.filter(|_| failed) {
            T::failures(&mut caches).of(budget).failed(Instant::now());
        }
    }
}

impl<C: HttpClient, T: Fetched> Drop for Landing<C, T> {
    fn drop(&mut self) {
        if self.tx.is_some() {
            self.close(true);
        }
    }
}

/// The `jsonwebtoken` validations of one provider's tokens (resolution F5), built once in
/// [`RelyingParty::new`]. Both have exactly the configured `id_token_algorithms`, `iss` =
/// the issuer, `aud` = `client_id`, a 30 s leeway, and check `exp` and `nbf` when present.
/// ID tokens require `exp`, `iat`, `iss`, `aud` and `sub`; logout tokens `exp`, `iat`,
/// `iss` and `aud` (Back-Channel Logout 1.0 incorporating errata set 1, §2.4: `exp` is
/// required, `sub` is optional when `sid` is given). `jsonwebtoken` ignores `iat` in
/// `required_spec_claims`: the typed claims ([`IdTokenClaims`], [`LogoutTokenClaims`])
/// require it and [`RelyingParty::check_times`] bounds it.
#[derive(Debug)]
struct Validations {
    id_token: Validation,
    logout_token: Validation,
}

impl Validations {
    fn new(provider: &Provider) -> Self {
        Self {
            id_token: validation(provider, TokenKind::IdToken),
            logout_token: validation(provider, TokenKind::LogoutToken),
        }
    }

    fn get(&self, kind: TokenKind) -> &Validation {
        match kind {
            TokenKind::IdToken => &self.id_token,
            TokenKind::LogoutToken => &self.logout_token,
        }
    }
}

/// One `Validation` for a provider and token class. `jsonwebtoken` refuses a `Validation`
/// whose algorithms span key types (RSA, EC, OKP), so configuration validation keeps a
/// provider's algorithms to one (configuration.md §4 rule 15); an empty list refuses
/// every token (`MissingAlgorithm`).
fn validation(provider: &Provider, kind: TokenKind) -> Validation {
    let mut algorithms: Vec<Algorithm> = Vec::new();
    for alg in provider.id_token_algorithms.iter().map(|a| jwt_alg(*a)) {
        if !algorithms.contains(&alg) {
            algorithms.push(alg);
        }
    }
    let mut v = Validation::new(Algorithm::RS256);
    v.algorithms = algorithms;
    v.leeway = LEEWAY_SECS;
    v.validate_exp = true;
    v.validate_nbf = true;
    v.validate_aud = true;
    v.set_issuer(&[provider.issuer.as_str()]);
    v.set_audience(&[provider.client_id.as_str()]);
    match kind {
        TokenKind::IdToken => v.set_required_spec_claims(&["exp", "iat", "iss", "aud", "sub"]),
        TokenKind::LogoutToken => v.set_required_spec_claims(&["exp", "iat", "iss", "aud"]),
    }
    v
}

/// `aud`: one string or an array of strings (RFC 7519 §4.1.3).
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

/// An optional claim that, when present, must have its type: `null` is refused rather
/// than read as absent.
fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// Whether a member is present, whatever its value (`"nonce": null` included).
fn member<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    serde::de::IgnoredAny::deserialize(deserializer).map(|_| true)
}

/// The ID-token claims Abalone checks itself, typed (OIDC Core §2, §3.1.3.7). Unknown
/// claims are allowed (no `deny_unknown_fields`) and stay in the claim map; a checked
/// claim of the wrong JSON type, `null` included, refuses the token (`id_token_invalid`).
#[derive(Debug, Deserialize)]
struct IdTokenClaims {
    iss: String,
    sub: String,
    aud: Audience,
    exp: u64,
    iat: u64,
    #[serde(default, deserialize_with = "present")]
    nbf: Option<u64>,
    #[serde(default, deserialize_with = "present")]
    nonce: Option<String>,
    #[serde(default, deserialize_with = "present")]
    azp: Option<String>,
    #[serde(default, deserialize_with = "present")]
    auth_time: Option<u64>,
    #[serde(default, deserialize_with = "present")]
    sid: Option<String>,
}

/// The logout-token claims (Back-Channel Logout 1.0 incorporating errata set 1, §2.4),
/// typed like [`IdTokenClaims`].
#[derive(Debug, Deserialize)]
struct LogoutTokenClaims {
    iss: String,
    aud: Audience,
    iat: u64,
    exp: u64,
    #[serde(default, deserialize_with = "present")]
    nbf: Option<u64>,
    #[serde(default, deserialize_with = "present")]
    azp: Option<String>,
    jti: String,
    events: Map<String, Value>,
    #[serde(default, deserialize_with = "present")]
    sub: Option<String>,
    #[serde(default, deserialize_with = "present")]
    sid: Option<String>,
    /// §2.4: a logout token never carries `nonce`, not even `null`.
    #[serde(default, deserialize_with = "member")]
    nonce: bool,
}

/// One relying party per configured provider.
#[derive(Debug)]
pub struct RelyingParty<C: HttpClient> {
    validations: Validations,
    /// `<auth.origin>/.abalone/oidc/callback/<id>`.
    redirect_uri: String,
    remote: Arc<Remote<C>>,
}

/// The provider as this relying party reaches it: its configuration, the HTTP client and
/// the document caches, shared with the fetch tasks, which outlive the requests that
/// start them (CX-F3-03).
#[derive(Debug)]
struct Remote<C: HttpClient> {
    provider: Provider,
    /// Ports discovered endpoints may use: the issuer's (443 for `https://host`) and the
    /// provider's `endpoint_ports`.
    allowed_ports: Vec<u16>,
    client: C,
    /// Single flight (CX-FN-03): at most one discovery fetch and one JWKS fetch at a time
    /// for this provider, each in its [`Flight`]. A request that needs a document being
    /// fetched waits for that fetch's result instead of starting another (except a stale
    /// discovery document, which is served at once while it is refreshed).
    caches: Mutex<Caches>,
}

fn random_b64() -> Result<String, OidcError> {
    let mut b = [0u8; 32];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| OidcError::ProviderUnavailable)?;
    Ok(URL_SAFE_NO_PAD.encode(b))
}

/// PKCE S256 challenge of a verifier (RFC 7636 §4.2).
#[must_use]
pub fn pkce_challenge(verifier: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(digest::digest(&digest::SHA256, verifier))
}

fn jwt_alg(a: IdTokenAlg) -> Algorithm {
    match a {
        IdTokenAlg::RS256 => Algorithm::RS256,
        IdTokenAlg::RS384 => Algorithm::RS384,
        IdTokenAlg::RS512 => Algorithm::RS512,
        IdTokenAlg::PS256 => Algorithm::PS256,
        IdTokenAlg::PS384 => Algorithm::PS384,
        IdTokenAlg::PS512 => Algorithm::PS512,
        IdTokenAlg::ES256 => Algorithm::ES256,
        IdTokenAlg::ES384 => Algorithm::ES384,
        IdTokenAlg::EdDSA => Algorithm::EdDSA,
    }
}

/// Whether a JWK can verify `alg`: key type and curve; its own `alg`, if present, equal to
/// `alg`; its `use`, if present, `sig`; its `key_ops`, if present, including `verify`.
fn jwk_fits(jwk: &Jwk, alg: Algorithm) -> bool {
    let family_ok = match (&jwk.algorithm, alg) {
        (
            AlgorithmParameters::RSA(_),
            Algorithm::RS256
            | Algorithm::RS384
            | Algorithm::RS512
            | Algorithm::PS256
            | Algorithm::PS384
            | Algorithm::PS512,
        ) => true,
        (AlgorithmParameters::EllipticCurve(p), Algorithm::ES256) => p.curve == EllipticCurve::P256,
        (AlgorithmParameters::EllipticCurve(p), Algorithm::ES384) => p.curve == EllipticCurve::P384,
        (AlgorithmParameters::OctetKeyPair(p), Algorithm::EdDSA) => {
            p.curve == EllipticCurve::Ed25519
        }
        _ => false,
    };
    let alg_ok = jwk
        .common
        .key_algorithm
        .is_none_or(|k| k == KeyAlgorithm::from(alg));
    let use_ok = jwk
        .common
        .public_key_use
        .as_ref()
        .is_none_or(|u| *u == PublicKeyUse::Signature);
    let ops_ok = jwk
        .common
        .key_operations
        .as_ref()
        .is_none_or(|ops| ops.contains(&KeyOperations::Verify));
    family_ok && alg_ok && use_ok && ops_ok
}

/// One entry of a provider JWKS: the key as `jsonwebtoken` reads it, and whether its
/// `alg`, `use` or `key_ops` member is JSON `null`, which `jsonwebtoken` reads as absent.
#[derive(Clone, Debug)]
struct ProviderKey {
    jwk: Jwk,
    null_member: bool,
}

impl ProviderKey {
    /// [`jwk_fits`], and none of `alg`, `use` and `key_ops` is `null`. RFC 7517 §4.2–§4.4
    /// give these members no `null` value: a key carrying one does not say what it may be
    /// used for, so it is never used, like a key whose members exclude the algorithm.
    fn fits(&self, alg: Algorithm) -> bool {
        !self.null_member && jwk_fits(&self.jwk, alg)
    }
}

/// Whether a member is JSON `null` (absent: `false`).
fn null_value<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    Option::<serde::de::IgnoredAny>::deserialize(deserializer).map(|v| v.is_none())
}

/// The members of one JWK that `jsonwebtoken` would read as absent when `null`. Like
/// `jsonwebtoken`'s own reading, a duplicated member refuses the whole document.
#[derive(Deserialize)]
struct JwkNullMembers {
    #[serde(default, deserialize_with = "null_value")]
    alg: bool,
    #[serde(default, rename = "use", deserialize_with = "null_value")]
    key_use: bool,
    #[serde(default, deserialize_with = "null_value")]
    key_ops: bool,
}

/// Parses a JWKS response body. The keys are read by `jsonwebtoken` as before (a key it
/// cannot read refuses the whole document); a second reading of the same body marks the
/// keys with a `null` `alg`, `use` or `key_ops` ([`ProviderKey::fits`]: never used, the
/// other keys stay usable).
fn parse_jwks(body: &[u8]) -> Result<Vec<ProviderKey>, OidcError> {
    #[derive(Deserialize)]
    struct NullMembersSet {
        keys: Vec<JwkNullMembers>,
    }
    let set: JwkSet = serde_json::from_slice(body).map_err(|_| OidcError::ProviderUnavailable)?;
    let nulls: NullMembersSet =
        serde_json::from_slice(body).map_err(|_| OidcError::ProviderUnavailable)?;
    if nulls.keys.len() != set.keys.len() {
        return Err(OidcError::ProviderUnavailable);
    }
    Ok(set
        .keys
        .into_iter()
        .zip(nulls.keys)
        .map(|(jwk, n)| ProviderKey {
            jwk,
            null_member: n.alg || n.key_use || n.key_ops,
        })
        .collect())
}

fn claim_value_json(v: &ClaimValue) -> Value {
    match v {
        ClaimValue::Bool(b) => Value::Bool(*b),
        ClaimValue::Integer(i) => Value::from(*i),
        ClaimValue::String(s) => Value::String(s.clone()),
        ClaimValue::StringArray(a) => Value::Array(a.iter().cloned().map(Value::String).collect()),
    }
}

/// Max-age of a `Cache-Control` header value, if any.
fn max_age(headers: &http::HeaderMap) -> Option<Duration> {
    let v = headers.get(http::header::CACHE_CONTROL)?.to_str().ok()?;
    v.split(',').find_map(|d| {
        let d = d.trim();
        let rest = d
            .strip_prefix("max-age=")
            .or_else(|| d.strip_prefix("Max-Age="))?;
        rest.trim_matches('"')
            .parse::<u64>()
            .ok()
            .map(Duration::from_secs)
    })
}

/// Strings that may be used as store identifiers: printable, no NUL or control characters.
fn plain_identifier(s: &str, max: u32) -> bool {
    !s.is_empty()
        && u32::try_from(s.len()).is_ok_and(|l| l <= max)
        && !s.chars().any(char::is_control)
}

/// An `error` code from the provider, reduced to RFC 6749's character set.
fn sanitise_error(code: &str) -> String {
    let ok = !code.is_empty()
        && code.len() <= 64
        && code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-');
    if ok {
        code.to_owned()
    } else {
        "invalid".to_owned()
    }
}

/// `email` if `email_verified` is the boolean `true` and the address has exactly one `@`
/// with non-empty parts (security-requirements.md, policy on email or domain). The policy
/// core compares domains after IDNA normalisation.
#[must_use]
pub fn verified_email(claims: &Map<String, Value>) -> Option<&str> {
    if claims.get("email_verified") != Some(&Value::Bool(true)) {
        return None;
    }
    let email = claims.get("email")?.as_str()?;
    let mut parts = email.split('@');
    let (local, domain) = (parts.next()?, parts.next()?);
    (parts.next().is_none() && !local.is_empty() && !domain.is_empty()).then_some(email)
}

/// Which claims a decoded token must carry.
#[derive(Clone, Copy, PartialEq, Eq)]
enum TokenKind {
    IdToken,
    LogoutToken,
}

impl TokenKind {
    /// The fetch budget its key selection is charged to.
    const fn budget(self) -> Budget {
        match self {
            Self::IdToken => Budget::Login,
            Self::LogoutToken => Budget::Backchannel,
        }
    }
}

impl<C: HttpClient> RelyingParty<C> {
    /// Builds the relying party. Reads no secret file (the caller passes it at exchange).
    pub fn new(provider: Provider, auth_origin: &str, client: C) -> Self {
        let redirect_uri = format!("{auth_origin}/.abalone/oidc/callback/{}", provider.id);
        let mut allowed_ports: Vec<u16> = url::Url::parse(&provider.issuer)
            .ok()
            .and_then(|u| u.port_or_known_default())
            .into_iter()
            .collect();
        allowed_ports.extend(provider.endpoint_ports.iter().copied());
        Self {
            validations: Validations::new(&provider),
            redirect_uri,
            remote: Arc::new(Remote {
                provider,
                allowed_ports,
                client,
                caches: Mutex::new(Caches::default()),
            }),
        }
    }

    #[must_use]
    pub fn provider(&self) -> &Provider {
        &self.remote.provider
    }

    #[must_use]
    pub fn redirect_uri(&self) -> &str {
        &self.redirect_uri
    }

    /// The HTTP client (tests).
    pub fn client(&self) -> &C {
        &self.remote.client
    }
}

impl<C: HttpClient> Remote<C> {
    // ---- outbound HTTP -------------------------------------------------------------------

    /// HTTPS only, to a host in `endpoint_hosts`, on the issuer's port or one listed in
    /// `endpoint_ports`; the client implementation adds the address and redirect rules
    /// (endpoints.md §3.3).
    fn check_url(&self, url: &url::Url) -> Result<(), OidcError> {
        match self.url_problem(url) {
            None => Ok(()),
            Some(_) => Err(OidcError::ProviderUnavailable),
        }
    }

    /// What [`Self::check_url`] refuses `url` for, if anything; the first problem in the
    /// order scheme, credentials, fragment, host, port.
    fn url_problem(&self, url: &url::Url) -> Option<UrlProblem> {
        if url.scheme() != "https" {
            return Some(UrlProblem::NotHttps);
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Some(UrlProblem::Credentials);
        }
        if url.fragment().is_some() {
            return Some(UrlProblem::Fragment);
        }
        let host = url.host_str().unwrap_or_default();
        let host_ok = url.host_str().is_some_and(|h| {
            self.provider
                .endpoint_hosts
                .iter()
                .any(|a| a.eq_ignore_ascii_case(h))
        });
        if !host_ok {
            return Some(UrlProblem::Host(host.to_owned()));
        }
        let port = url.port_or_known_default();
        if !port.is_some_and(|p| self.allowed_ports.contains(&p)) {
            return Some(UrlProblem::Port(port.unwrap_or_default()));
        }
        None
    }

    async fn send(
        &self,
        request: http::Request<Bytes>,
        cap: usize,
    ) -> Result<http::Response<Bytes>, OidcError> {
        let response = self
            .client
            .send(&self.provider, request)
            .await
            .map_err(|_| OidcError::ProviderUnavailable)?;
        if response.body().len() > cap {
            return Err(OidcError::ProviderUnavailable);
        }
        Ok(response)
    }

    /// GET of a JSON document: the body and headers of a 200 response.
    async fn get(&self, url: &url::Url) -> Result<(Bytes, http::HeaderMap), OidcError> {
        self.get_explained(url)
            .await
            .map_err(|_| OidcError::ProviderUnavailable)
    }

    /// [`Self::get`], saying why it failed (only [`DiscoveryError::Url`],
    /// [`DiscoveryError::Unreachable`] and [`DiscoveryError::Status`]).
    async fn get_explained(
        &self,
        url: &url::Url,
    ) -> Result<(Bytes, http::HeaderMap), DiscoveryError> {
        if let Some(problem) = self.url_problem(url) {
            return Err(DiscoveryError::Url(problem));
        }
        let request = http::Request::get(url.as_str())
            .header(http::header::ACCEPT, "application/json")
            .body(Bytes::new())
            .map_err(|_| DiscoveryError::Unreachable)?;
        let response = self
            .send(request, MAX_BODY)
            .await
            .map_err(|_| DiscoveryError::Unreachable)?;
        if response.status() != http::StatusCode::OK {
            return Err(DiscoveryError::Status(response.status().as_u16()));
        }
        let (parts, body) = response.into_parts();
        Ok((body, parts.headers))
    }

    // ---- discovery and JWKS --------------------------------------------------------------

    /// `<issuer>/.well-known/openid-configuration`, the only place discovery is fetched
    /// from.
    fn discovery_url(&self) -> String {
        format!(
            "{}/.well-known/openid-configuration",
            self.provider.issuer.trim_end_matches('/')
        )
    }

    /// One endpoint of a discovery document, or why it is refused.
    fn parse_endpoint(&self, name: &'static str, s: &str) -> Result<url::Url, EndpointRefusal> {
        let problem = match url::Url::parse(s) {
            Ok(url) => match self.url_problem(&url) {
                None => return Ok(url),
                Some(problem) => problem,
            },
            Err(_) => UrlProblem::NotUrl,
        };
        Err(EndpointRefusal {
            name,
            value: diagnostic_url(s),
            problem,
        })
    }

    /// Checks a discovery document against the provider. Every endpoint is checked, so a
    /// refusal lists all those refused.
    fn discovery_from_doc(&self, doc: DiscoveryDoc) -> Result<Discovery, DiscoveryError> {
        // OIDC Discovery §4.3: the issuer must be exactly the configured one.
        if doc.issuer != self.provider.issuer {
            return Err(DiscoveryError::IssuerMismatch(diagnostic_url(&doc.issuer)));
        }
        if doc
            .code_challenge_methods_supported
            .as_ref()
            .is_some_and(|m| !m.iter().any(|x| x == "S256"))
        {
            return Err(DiscoveryError::NoPkceS256);
        }
        let mut refused = Vec::new();
        let mut endpoint = |name: &'static str, s: &str| match self.parse_endpoint(name, s) {
            Ok(url) => Some(url),
            Err(r) => {
                refused.push(r);
                None
            }
        };
        let authorization_endpoint =
            endpoint("authorization_endpoint", &doc.authorization_endpoint);
        let token_endpoint = endpoint("token_endpoint", &doc.token_endpoint);
        let jwks_uri = endpoint("jwks_uri", &doc.jwks_uri);
        let userinfo_endpoint = doc
            .userinfo_endpoint
            .as_deref()
            .map(|u| endpoint("userinfo_endpoint", u));
        let end_session_endpoint = doc
            .end_session_endpoint
            .as_deref()
            .map(|u| endpoint("end_session_endpoint", u));
        let (Some(authorization_endpoint), Some(token_endpoint), Some(jwks_uri), true) = (
            authorization_endpoint,
            token_endpoint,
            jwks_uri,
            refused.is_empty(),
        ) else {
            return Err(DiscoveryError::Endpoints(refused));
        };
        let claims_supported = match doc.claims_supported {
            Some(Value::Array(items)) => items
                .into_iter()
                .map(|v| match v {
                    Value::String(s) => Some(s),
                    _ => None,
                })
                .collect(),
            _ => None,
        };
        Ok(Discovery {
            authorization_endpoint,
            token_endpoint,
            jwks_uri,
            userinfo_endpoint: userinfo_endpoint.flatten(),
            end_session_endpoint: end_session_endpoint.flatten(),
            iss_parameter_supported: doc
                .authorization_response_iss_parameter_supported
                .unwrap_or(false),
            claims_supported,
        })
    }

    /// One discovery request and its checks, as the gateway makes them: the same URL,
    /// client, size cap and checks; nothing cached.
    async fn load_discovery(&self) -> Result<Discovery, DiscoveryError> {
        let url = url::Url::parse(&self.discovery_url())
            .map_err(|_| DiscoveryError::Url(UrlProblem::NotUrl))?;
        let (body, _) = self.get_explained(&url).await?;
        let doc: DiscoveryDoc = serde_json::from_slice(&body).map_err(|e| {
            // Type errors can quote the entire rejected value.
            DiscoveryError::Malformed(format!("line {}, column {}", e.line(), e.column()))
        })?;
        self.discovery_from_doc(doc)
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Caches>, OidcError> {
        self.caches
            .lock()
            .map_err(|_| OidcError::ProviderUnavailable)
    }

    /// One discovery request; a valid document replaces the cached one. Runs in the task
    /// of a discovery [`Flight`] ([`Self::launch`]).
    async fn fetch_discovery(&self) -> Result<Arc<Discovery>, OidcError> {
        let d = Arc::new(
            self.load_discovery()
                .await
                .map_err(|_| OidcError::ProviderUnavailable)?,
        );
        let mut caches = self.lock()?;
        caches.discovery = Some(Cached {
            value: d.clone(),
            fetched: Instant::now(),
            ttl: DISCOVERY_TTL,
        });
        caches.discovery_attempt = None;
        caches.discovery_failures = Backoffs::default();
        Ok(d)
    }

    /// One JWKS request; a valid set replaces the cached one. Runs in the task of a JWKS
    /// [`Flight`] ([`Self::launch`]).
    async fn fetch_jwks(&self, jwks_uri: &url::Url) -> Result<Arc<Vec<ProviderKey>>, OidcError> {
        let (body, headers) = self.get(jwks_uri).await?;
        let set = parse_jwks(&body)?;
        let ttl = max_age(&headers)
            .unwrap_or(JWKS_MIN_TTL)
            .clamp(JWKS_MIN_TTL, JWKS_MAX_TTL);
        let set = Arc::new(set);
        let mut caches = self.lock()?;
        caches.jwks = Some(Cached {
            value: set.clone(),
            fetched: Instant::now(),
            ttl,
        });
        caches.jwks_failures = Backoffs::default();
        Ok(set)
    }

    /// Runs `fetch` for the flight whose sender is `tx` ([`open`]) in a task of its own,
    /// which lands it ([`Landing`]) with `charge` as the budget a failure counts against
    /// (CX-F3-03). The task, not the request that called this, owns the fetch: it runs to
    /// its end, bounded by the client's total timeout (endpoints.md §3.3), whether or not
    /// any request still waits for it. Called with the caches unlocked: without a Tokio
    /// runtime the task is dropped unstarted and lands as a failure at once.
    fn launch<T: Fetched>(
        self: &Arc<Self>,
        tx: watch::Sender<Outcome<T>>,
        charge: Option<Budget>,
        fetch: impl Future<Output = Result<Arc<T>, OidcError>> + Send + 'static,
    ) {
        let landing = Landing {
            remote: Arc::clone(self),
            tx: Some(tx),
            charge,
        };
        let task = async move { landing.land(fetch.await) };
        if let Ok(runtime) = Handle::try_current() {
            runtime.spawn(task);
        }
    }
}

impl<C: HttpClient> RelyingParty<C> {
    /// Validates a discovery document against the configured provider.
    pub fn validate_discovery(&self, body: &[u8]) -> Result<Discovery, OidcError> {
        let doc: DiscoveryDoc =
            serde_json::from_slice(body).map_err(|_| OidcError::ProviderUnavailable)?;
        self.remote
            .discovery_from_doc(doc)
            .map_err(|_| OidcError::ProviderUnavailable)
    }

    /// `<issuer>/.well-known/openid-configuration`.
    #[must_use]
    pub fn discovery_url(&self) -> String {
        self.remote.discovery_url()
    }

    /// Fetches and checks the discovery document once, exactly as [`Self::discovery`] does
    /// (same URL, client, size cap and checks), and says why the gateway would refuse it.
    /// Bypasses the cache and the retry budgets and caches nothing: for
    /// `config validate --online` (configuration.md §4).
    pub async fn check_discovery(&self) -> Result<Discovery, DiscoveryError> {
        self.remote.load_discovery().await
    }

    /// The discovery document, fetched from `<issuer>/.well-known/openid-configuration`
    /// only, cached 24 h, charged to the login budget. See [`Self::discovery_for`].
    pub async fn discovery(&self) -> Result<Arc<Discovery>, OidcError> {
        self.discovery_for(Budget::Login).await
    }

    /// The discovery document, cached 24 h. Past that, the stale document keeps being
    /// served: one request at a time refreshes it (the others do not wait), a failed
    /// refresh is retried at most every 60 s, so a provider outage costs one slow request
    /// a minute, not every login. With no document yet, one fetch at a time (the others
    /// wait for its result), and after a failure `budget` waits before its next attempt
    /// ([`FETCH_RETRY_MIN`] to [`FETCH_RETRY_MAX`], CX-FN-03). The fetch runs in a
    /// [`Flight`] (CX-F3-03): a request waits for at most one fetch, the one in flight when
    /// it came or the one it started, and gets that fetch's result, whichever budget
    /// started it; a failure counts against the budget that started the fetch.
    async fn discovery_for(&self, budget: Budget) -> Result<Arc<Discovery>, OidcError> {
        let (flight, launch, stale) = {
            let mut caches = self.remote.lock()?;
            let stale = match &caches.discovery {
                Some(c) if c.fresh() => return Ok(c.value.clone()),
                Some(c) => Some(c.value.clone()),
                None => None,
            };
            match (stale, caches.discovery_flight.clone()) {
                // Stale: served at once while a refresh runs, and refreshed at most once
                // per `DISCOVERY_RETRY_INTERVAL` by the request that starts it.
                (Some(stale), Some(_)) => return Ok(stale),
                (Some(stale), None) => {
                    if caches
                        .discovery_attempt
                        .is_some_and(|t| t.elapsed() < DISCOVERY_RETRY_INTERVAL)
                    {
                        return Ok(stale);
                    }
                    caches.discovery_attempt = Some(Instant::now());
                    let (tx, rx) = open(&mut caches);
                    (rx, Some((tx, None)), Some(stale))
                }
                // No document yet: the fetch in flight, or a new one unless this budget
                // waits after a failure.
                (None, Some(flight)) => (flight, None, None),
                (None, None) => {
                    if caches.discovery_failures.of(budget).blocked(Instant::now()) {
                        return Err(OidcError::ProviderUnavailable);
                    }
                    let (tx, rx) = open(&mut caches);
                    (rx, Some((tx, Some(budget))), None)
                }
            }
        };
        if let Some((tx, charge)) = launch {
            let remote = Arc::clone(&self.remote);
            self.remote
                .launch(tx, charge, async move { remote.fetch_discovery().await });
        }
        match (landed(flight).await, stale) {
            (Err(_), Some(stale)) => Ok(stale),
            (fetched, _) => fetched,
        }
    }

    /// The JWKS within its max-age, and whether it was fetched after this call started
    /// (by the fetch this call waited for). Missing or expired: one fetch at a time, in a
    /// [`Flight`] whose result every request waiting on it gets (CX-F3-03), and after a
    /// failure `budget` waits before its next attempt (CX-FN-03). Keys past their max-age
    /// are never used.
    async fn jwks(
        &self,
        discovery: &Discovery,
        budget: Budget,
    ) -> Result<(Arc<Vec<ProviderKey>>, bool), OidcError> {
        let (flight, launch) = {
            let mut caches = self.remote.lock()?;
            if let Some(c) = caches.jwks.as_ref().filter(|c| c.fresh()) {
                return Ok((c.value.clone(), false));
            }
            match caches.jwks_flight.clone() {
                Some(flight) => (flight, None),
                None if caches.jwks_failures.of(budget).blocked(Instant::now()) => {
                    return Err(OidcError::ProviderUnavailable);
                }
                None => {
                    let (tx, rx) = open(&mut caches);
                    (rx, Some(tx))
                }
            }
        };
        if let Some(tx) = launch {
            self.launch_jwks(tx, Some(budget), discovery);
        }
        Ok((landed(flight).await?, true))
    }

    /// Starts the JWKS fetch of the flight `tx` belongs to ([`Remote::launch`]).
    fn launch_jwks(
        &self,
        tx: watch::Sender<Outcome<Vec<ProviderKey>>>,
        charge: Option<Budget>,
        discovery: &Discovery,
    ) {
        let remote = Arc::clone(&self.remote);
        let jwks_uri = discovery.jwks_uri.clone();
        self.remote.launch(
            tx,
            charge,
            async move { remote.fetch_jwks(&jwks_uri).await },
        );
    }

    /// Selects the verification key for a token header ([`pick`]): the provider JWKS entry
    /// whose `kid` matches, or the JWKS's only key when the token has no `kid`. An unknown
    /// `kid` triggers at most one refetch per 60 s per token class: back-channel logout
    /// tokens (unauthenticated input) and ID tokens have separate budgets, so anonymous
    /// posts cannot starve the refetch a login needs after a key rotation (RT-OIDC-2). A
    /// refetch by either class refreshes the shared cache. No refetch when the set was
    /// fetched after this call started, which already covers the token, nor while a JWKS
    /// fetch is in flight, whose result this call waits for instead (CX-FN-03, CX-F3-03).
    /// A key that is found but does not fit the header's algorithm refuses the token
    /// without a refetch.
    async fn select_key(&self, header: &Header, kind: TokenKind) -> Result<Jwk, OidcError> {
        let budget = kind.budget();
        let discovery = self.discovery_for(budget).await?;
        let (set, new) = self.jwks(&discovery, budget).await?;
        if let Some(k) = pick(&set, header)? {
            return Ok(k);
        }
        if new {
            return Err(OidcError::IdTokenInvalid);
        }
        let (flight, launch) = {
            let mut caches = self.remote.lock()?;
            match caches.jwks_flight.clone() {
                Some(flight) => (flight, None),
                None => {
                    // Refetched since this call read the set: at least as recent as the
                    // token.
                    if let Some(c) = caches
                        .jwks
                        .as_ref()
                        .filter(|c| c.fresh() && !Arc::ptr_eq(&c.value, &set))
                    {
                        return pick(&c.value, header)?.ok_or(OidcError::IdTokenInvalid);
                    }
                    let last = match budget {
                        Budget::Login => &mut caches.forced_jwks_login,
                        Budget::Backchannel => &mut caches.forced_jwks_backchannel,
                    };
                    if last.is_some_and(|t| t.elapsed() < JWKS_REFETCH_INTERVAL) {
                        return Err(OidcError::IdTokenInvalid);
                    }
                    *last = Some(Instant::now());
                    let (tx, rx) = open(&mut caches);
                    (rx, Some(tx))
                }
            }
        };
        if let Some(tx) = launch {
            // The per-class interval above limits this refetch: no retry budget is charged.
            self.launch_jwks(tx, None, &discovery);
        }
        let set = landed(flight).await?;
        pick(&set, header)?.ok_or(OidcError::IdTokenInvalid)
    }

    /// Signature, algorithm allowlist, `iss`, `aud`, `exp`, `nbf` and the required claims
    /// through `jsonwebtoken`, with the provider's [`Validations`]; returns the header and
    /// the claims as a JSON object.
    async fn verify(&self, token: &str, kind: TokenKind) -> Result<(Header, Value), OidcError> {
        let header = jsonwebtoken::decode_header(token).map_err(|_| OidcError::IdTokenInvalid)?;
        let validation = self.validations.get(kind);
        // The algorithm comes from the allowlist and the key, never from the token alone:
        // checked here before any key is fetched, and again by `jsonwebtoken`.
        if !validation.algorithms.contains(&header.alg) {
            return Err(OidcError::IdTokenInvalid);
        }
        let jwk = self.select_key(&header, kind).await?;
        let key = DecodingKey::from_jwk(&jwk).map_err(|_| OidcError::IdTokenInvalid)?;
        let data = jsonwebtoken::decode::<Value>(token, &key, validation)
            .map_err(|_| OidcError::IdTokenInvalid)?;
        if !data.claims.is_object() {
            return Err(OidcError::IdTokenInvalid);
        }
        Ok((data.header, data.claims))
    }

    /// `aud` is exactly `client_id` (a string, or an array of that one string: no other
    /// audience, decision), and `azp`, if present, is `client_id`.
    fn check_audience(&self, aud: &Audience, azp: Option<&str>) -> Result<(), OidcError> {
        let client_id = self.remote.provider.client_id.as_str();
        let aud_ok = match aud {
            Audience::One(a) => a == client_id,
            Audience::Many(a) => a.len() == 1 && a.first().map(String::as_str) == Some(client_id),
        };
        if !aud_ok || azp.is_some_and(|azp| azp != client_id) {
            return Err(OidcError::IdTokenInvalid);
        }
        Ok(())
    }

    /// The time checks at `now` (the caller's clock): `iat` within the last 5 minutes and
    /// not in the future, `exp` not passed, `nbf` (when present) reached, each with the
    /// 30 s leeway. At the bounds, `iat` = now − 330 s, `iat` = now + 30 s and `nbf` =
    /// now + 30 s are accepted, `exp` + 30 s = now is refused (RFC 7519 §4.1.4: now must
    /// lie before `exp`). `jsonwebtoken` checks `exp` and `nbf` against the system clock
    /// too, never more strictly at the same instant (it accepts `exp` + 30 s = now);
    /// `iat` only here.
    fn check_times(
        &self,
        iat: u64,
        exp: u64,
        nbf: Option<u64>,
        now: UnixTime,
    ) -> Result<(), OidcError> {
        let lower = now
            .0
            .saturating_sub(IAT_WINDOW_SECS.saturating_add(LEEWAY_SECS));
        let upper = now.0.saturating_add(LEEWAY_SECS);
        let iat_ok = iat >= lower && iat <= upper;
        let exp_ok = exp.saturating_add(LEEWAY_SECS) > now.0;
        let nbf_ok = nbf.is_none_or(|nbf| nbf <= upper);
        if iat_ok && exp_ok && nbf_ok {
            Ok(())
        } else {
            Err(OidcError::IdTokenInvalid)
        }
    }

    // ---- authorization request -----------------------------------------------------------

    /// Builds the authorization redirect (endpoints.md §3.2).
    pub async fn start(&self, reauth: bool) -> Result<AuthorizationStart, OidcError> {
        let discovery = self.discovery().await?;
        let state = random_b64()?;
        let nonce = random_b64()?;
        let verifier = random_b64()?;
        let mut url = discovery.authorization_endpoint.clone();
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("response_type", "code")
                .append_pair("client_id", &self.remote.provider.client_id)
                .append_pair("redirect_uri", &self.redirect_uri)
                .append_pair("scope", &self.remote.provider.scopes.join(" "))
                .append_pair("state", &state)
                .append_pair("nonce", &nonce)
                .append_pair("code_challenge", &pkce_challenge(verifier.as_bytes()))
                .append_pair("code_challenge_method", "S256");
            for (k, v) in &self.remote.provider.extra_authorize_params {
                if !RESERVED_PARAMS.contains(&k.as_str()) {
                    q.append_pair(k, v);
                }
            }
            if reauth {
                q.append_pair("prompt", "login").append_pair("max_age", "0");
            }
        }
        Ok(AuthorizationStart {
            location: url.into(),
            secrets: FlowSecrets {
                state: SecretBytes::new(state.into_bytes()),
                nonce: SecretBytes::new(nonce.into_bytes()),
                pkce_verifier: SecretBytes::new(verifier.into_bytes()),
            },
        })
    }

    // ---- callback ------------------------------------------------------------------------

    /// Handles the callback after the caller matched the flow cookie and took the flow
    /// record: `iss` checks, token exchange, ID-token validation, userinfo.
    pub async fn callback(
        &self,
        params: &CallbackParams,
        flow: FlowContext<'_>,
        client_secret: &SecretBytes,
        now: UnixTime,
    ) -> Result<VerifiedLogin, OidcError> {
        if params.implicit_parameters {
            return Err(OidcError::ImplicitResponse);
        }
        let discovery = self.discovery().await?;
        match &params.iss {
            Some(iss) if *iss != self.remote.provider.issuer => return Err(OidcError::IssMismatch),
            None if discovery.iss_parameter_supported => return Err(OidcError::IssMissing),
            _ => {}
        }
        if let Some(e) = &params.error {
            return Err(OidcError::ProviderError(sanitise_error(e)));
        }
        let code = params
            .code
            .as_deref()
            .filter(|c| !c.is_empty() && c.len() <= 2048)
            .ok_or(OidcError::CodeExchangeFailed)?;

        let tokens = self
            .exchange(&discovery, code, flow.pkce_verifier, client_secret)
            .await?;
        let (_, value) = self.verify(&tokens.id_token, TokenKind::IdToken).await?;
        let typed = IdTokenClaims::deserialize(&value).map_err(|_| OidcError::IdTokenInvalid)?;
        let (iss, sub) = (typed.iss, typed.sub);
        self.check_audience(&typed.aud, typed.azp.as_deref())?;
        self.check_times(typed.iat, typed.exp, typed.nbf, now)?;

        let nonce_ok = typed
            .nonce
            .as_deref()
            .is_some_and(|n| verify_slices_are_equal(n.as_bytes(), flow.nonce.expose()).is_ok());
        if !nonce_ok {
            return Err(OidcError::NonceMismatch);
        }
        // `jsonwebtoken` accepts an `iss` array containing the issuer; the typed claim is a
        // string, and here it must be the issuer exactly.
        if iss != self.remote.provider.issuer {
            return Err(OidcError::IdTokenInvalid);
        }
        let refused = |c: char| c.is_control() || c == '\u{2028}' || c == '\u{2029}';
        if iss.chars().any(refused) || sub.chars().any(refused) {
            return Err(OidcError::ProviderStringInvalid);
        }
        if !plain_identifier(&iss, self.remote.provider.max_issuer_length)
            || !plain_identifier(&sub, self.remote.provider.max_subject_length)
        {
            return Err(OidcError::IdentifierTooLong);
        }
        // `auth_time` cannot lie after the token was issued, nor after now, beyond the
        // clock leeway (RT-OIDC-6); within it, it is clamped to now, so a future value can
        // never satisfy a later `max_auth_age` check.
        let latest = typed.iat.min(now.0).saturating_add(LEEWAY_SECS);
        if typed.auth_time.is_some_and(|t| t > latest) {
            return Err(OidcError::IdTokenInvalid);
        }
        let auth_time = typed.auth_time.map(|t| t.min(now.0));
        if flow.reauth {
            let floor = flow.requested_at.0.saturating_sub(LEEWAY_SECS);
            if auth_time.is_none_or(|t| t < floor) {
                return Err(OidcError::StaleAuthentication);
            }
        }
        let provider_sid = match typed.sid {
            None => None,
            Some(s) if plain_identifier(&s, 255) => Some(s),
            Some(_) => return Err(OidcError::IdTokenInvalid),
        };
        let Value::Object(claims) = value else {
            return Err(OidcError::IdTokenInvalid);
        };
        self.check_required_claims(&claims)?;
        // configuration.md §2.11.1: a verified email whose domain fails UTS #46 conversion
        // is a provider string Abalone cannot compare; the login is refused rather than
        // carried with an email no domain rule can ever match.
        if abalone_core::policy::email_domain(&claims) == EmailDomain::Invalid {
            return Err(OidcError::ProviderStringInvalid);
        }

        let userinfo = if self.remote.provider.fetch_userinfo {
            Some(
                self.userinfo(&discovery, &tokens.access_token, &sub)
                    .await?,
            )
        } else {
            None
        };
        let groups = self.groups(&claims, userinfo.as_ref());
        let amr = claims.get("amr").and_then(Value::as_array).map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        });
        Ok(VerifiedLogin {
            identity: ProviderIdentity { iss, sub },
            provider_sid,
            auth_time: UnixTime(auth_time.unwrap_or(now.0)),
            auth_time_asserted: auth_time.is_some(),
            amr,
            groups,
            claims: ClaimData {
                id_token: claims,
                userinfo,
            },
            id_token: SecretBytes::new(tokens.id_token.into_bytes()),
            issued_at: UnixTime(typed.iat),
        })
    }

    /// `required_claims` by JSON type and value, and Google's `hd` (configuration.md §2.7:
    /// the `hd` authorization parameter is only a hint; the claim decides).
    fn check_required_claims(&self, claims: &Map<String, Value>) -> Result<(), OidcError> {
        for (name, want) in &self.remote.provider.required_claims {
            if claims.get(name) != Some(&claim_value_json(want)) {
                return Err(OidcError::RequiredClaimMismatch);
            }
        }
        if self.remote.provider.kind == ProviderKind::Google
            && let Some(hd) = self.remote.provider.extra_authorize_params.get("hd")
            && hd != "*"
            && claims.get("hd").and_then(Value::as_str) != Some(hd.as_str())
        {
            return Err(OidcError::RequiredClaimMismatch);
        }
        Ok(())
    }

    fn groups(
        &self,
        claims: &Map<String, Value>,
        userinfo: Option<&Map<String, Value>>,
    ) -> Vec<String> {
        let source = match &self.remote.provider.groups_claim {
            Some(ProviderClaim::IdToken(name)) => claims.get(name),
            Some(ProviderClaim::Userinfo(name)) => userinfo.and_then(|u| u.get(name)),
            None => None,
        };
        source
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    }

    async fn exchange(
        &self,
        discovery: &Discovery,
        code: &str,
        verifier: &SecretBytes,
        client_secret: &SecretBytes,
    ) -> Result<TokenResponse, OidcError> {
        self.remote.check_url(&discovery.token_endpoint)?;
        // client_secret_basic: form-urlencoded id and secret (RFC 6749 §2.3.1).
        let enc = |b: &[u8]| url::form_urlencoded::byte_serialize(b).collect::<String>();
        let credentials = zeroize::Zeroizing::new(format!(
            "{}:{}",
            enc(self.remote.provider.client_id.as_bytes()),
            enc(client_secret.expose())
        ));
        let auth =
            zeroize::Zeroizing::new(format!("Basic {}", STANDARD.encode(credentials.as_bytes())));
        let verifier =
            std::str::from_utf8(verifier.expose()).map_err(|_| OidcError::CodeExchangeFailed)?;
        let body: String = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "authorization_code")
            .append_pair("code", code)
            .append_pair("redirect_uri", &self.redirect_uri)
            .append_pair("code_verifier", verifier)
            .finish();
        let mut auth_value =
            http::HeaderValue::from_str(&auth).map_err(|_| OidcError::CodeExchangeFailed)?;
        auth_value.set_sensitive(true);
        let request = http::Request::post(discovery.token_endpoint.as_str())
            .header(http::header::AUTHORIZATION, auth_value)
            .header(
                http::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .header(http::header::ACCEPT, "application/json")
            .body(Bytes::from(body))
            .map_err(|_| OidcError::CodeExchangeFailed)?;
        let response = self.remote.send(request, MAX_TOKEN_BODY).await?;
        if response.status() != http::StatusCode::OK {
            return Err(OidcError::CodeExchangeFailed);
        }
        parse_token_response(response.body())
    }

    async fn userinfo(
        &self,
        discovery: &Discovery,
        access_token: &str,
        sub: &str,
    ) -> Result<Map<String, Value>, OidcError> {
        let url = discovery
            .userinfo_endpoint
            .as_ref()
            .ok_or(OidcError::ProviderUnavailable)?;
        self.remote.check_url(url)?;
        let mut bearer = http::HeaderValue::from_str(&format!("Bearer {access_token}"))
            .map_err(|_| OidcError::CodeExchangeFailed)?;
        bearer.set_sensitive(true);
        let request = http::Request::get(url.as_str())
            .header(http::header::AUTHORIZATION, bearer)
            .header(http::header::ACCEPT, "application/json")
            .body(Bytes::new())
            .map_err(|_| OidcError::ProviderUnavailable)?;
        let response = self.remote.send(request, MAX_BODY).await?;
        if response.status() != http::StatusCode::OK {
            return Err(OidcError::ProviderUnavailable);
        }
        // Signed or encrypted userinfo is not supported: JSON only.
        let info: Map<String, Value> =
            serde_json::from_slice(response.body()).map_err(|_| OidcError::ProviderUnavailable)?;
        if info.get("sub").and_then(Value::as_str) != Some(sub) {
            return Err(OidcError::UserinfoSubjectMismatch);
        }
        Ok(info)
    }

    // ---- logout --------------------------------------------------------------------------

    /// The validated endpoint, without a session hint, also used by the form CSP.
    pub(crate) async fn logout_endpoint(&self) -> Result<Option<url::Url>, OidcError> {
        if !self.remote.provider.end_session || self.remote.provider.kind == ProviderKind::Google {
            return Ok(None);
        }
        Ok(self.discovery().await?.end_session_endpoint.clone())
    }

    /// The end-session redirect, if the provider advertises one and `end_session` is on.
    pub async fn end_session_url(
        &self,
        id_token: &SecretBytes,
        post_logout_redirect_uri: &str,
    ) -> Result<Option<String>, OidcError> {
        let Some(mut url) = self.logout_endpoint().await? else {
            return Ok(None);
        };
        let hint = std::str::from_utf8(id_token.expose()).map_err(|_| OidcError::IdTokenInvalid)?;
        url.query_pairs_mut()
            .append_pair("id_token_hint", hint)
            .append_pair("client_id", &self.remote.provider.client_id)
            .append_pair("post_logout_redirect_uri", post_logout_redirect_uri);
        Ok(Some(url.into()))
    }

    /// Validates a back-channel logout token (endpoints.md §3.4), at `now`.
    pub async fn backchannel_logout(
        &self,
        logout_token: &[u8],
        now: UnixTime,
    ) -> Result<LogoutRequest, OidcError> {
        if !self.remote.provider.backchannel_logout {
            return Err(OidcError::ProviderMismatch);
        }
        let token = std::str::from_utf8(logout_token).map_err(|_| OidcError::IdTokenInvalid)?;
        let (header, value) = self.verify(token, TokenKind::LogoutToken).await?;
        // RFC 7515 §4.1.9: the `application/` prefix may be omitted; compared without case.
        if let Some(typ) = &header.typ {
            let t = typ.to_ascii_lowercase();
            if t != "logout+jwt" && t != "application/logout+jwt" {
                return Err(OidcError::IdTokenInvalid);
            }
        }
        let claims =
            LogoutTokenClaims::deserialize(&value).map_err(|_| OidcError::IdTokenInvalid)?;
        if claims.iss != self.remote.provider.issuer {
            return Err(OidcError::IdTokenInvalid);
        }
        self.check_audience(&claims.aud, claims.azp.as_deref())?;
        self.check_times(claims.iat, claims.exp, claims.nbf, now)?;
        let event_ok = claims
            .events
            .get(BACKCHANNEL_EVENT)
            .is_some_and(Value::is_object);
        if !event_ok || claims.nonce {
            return Err(OidcError::IdTokenInvalid);
        }
        let checked = |v: Option<String>, max: u32| match v {
            Some(s) if !plain_identifier(&s, max) => Err(OidcError::IdTokenInvalid),
            v => Ok(v),
        };
        let sub = checked(claims.sub, self.remote.provider.max_subject_length)?;
        let sid = checked(claims.sid, 255)?;
        let jti = checked(Some(claims.jti), 255)?.ok_or(OidcError::IdTokenInvalid)?;
        if sub.is_none() && sid.is_none() {
            return Err(OidcError::IdTokenInvalid);
        }
        Ok(LogoutRequest {
            issuer: self.remote.provider.issuer.clone(),
            sub,
            provider_sid: sid,
            jti,
            issued_at: UnixTime(claims.iat),
        })
    }
}

/// Selects the key for a token header (endpoints.md §3.3): the JWKS entries whose `kid`
/// equals the header's, or, for a header without `kid`, the JWKS's only key (OIDC Core
/// §10.1: with several keys, `kid` is required). Exactly one of them must fit the
/// header's algorithm ([`ProviderKey::fits`]). `Ok(None)`: no entry has that `kid` (the
/// caller may refetch the JWKS); `Err`: entries exist but none fits, several fit, or `kid`
/// is missing while the JWKS has several keys.
fn pick(keys: &[ProviderKey], header: &Header) -> Result<Option<Jwk>, OidcError> {
    let candidates: Vec<&ProviderKey> = match &header.kid {
        Some(kid) => keys
            .iter()
            .filter(|k| k.jwk.common.key_id.as_deref() == Some(kid.as_str()))
            .collect(),
        None if keys.len() <= 1 => keys.iter().collect(),
        None => return Err(OidcError::IdTokenInvalid),
    };
    if candidates.is_empty() {
        return Ok(None);
    }
    let mut fitting = candidates.into_iter().filter(|k| k.fits(header.alg));
    match (fitting.next(), fitting.next()) {
        (Some(k), None) => Ok(Some(k.jwk.clone())),
        _ => Err(OidcError::IdTokenInvalid),
    }
}

/// The token endpoint response (OIDC Core §3.1.3.3).
pub struct TokenResponse {
    pub id_token: String,
    pub access_token: String,
}

impl std::fmt::Debug for TokenResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(abalone_core::secret::REDACTED)
    }
}

/// Parses a token endpoint response body. Public for the fuzz target.
pub fn parse_token_response(body: &[u8]) -> Result<TokenResponse, OidcError> {
    #[derive(Deserialize)]
    struct Raw {
        id_token: Option<String>,
        access_token: Option<String>,
        token_type: Option<String>,
    }
    let raw: Raw = serde_json::from_slice(body).map_err(|_| OidcError::CodeExchangeFailed)?;
    if !raw
        .token_type
        .as_deref()
        .is_some_and(|t| t.eq_ignore_ascii_case("bearer"))
    {
        return Err(OidcError::CodeExchangeFailed);
    }
    match (raw.id_token, raw.access_token) {
        (Some(id_token), Some(access_token)) if !id_token.is_empty() => Ok(TokenResponse {
            id_token,
            access_token,
        }),
        _ => Err(OidcError::CodeExchangeFailed),
    }
}

/// Parses the query of `/.abalone/oidc/callback/<provider>`. Public for the fuzz target.
/// A parameter given twice makes the whole response invalid (RFC 6749 §3.1).
pub fn parse_callback_query(query: &str) -> Result<CallbackParams, OidcError> {
    let mut p = CallbackParams {
        code: None,
        state: None,
        iss: None,
        error: None,
        implicit_parameters: false,
    };
    for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
        let slot = match k.as_ref() {
            "code" => &mut p.code,
            "state" => &mut p.state,
            "iss" => &mut p.iss,
            "error" => &mut p.error,
            "id_token" | "access_token" | "token_type" => {
                p.implicit_parameters = true;
                continue;
            }
            _ => continue,
        };
        if slot.is_some() {
            return Err(OidcError::StateMismatch);
        }
        *slot = Some(v.into_owned());
    }
    Ok(p)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::arithmetic_side_effects)]
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};

    use super::*;

    /// Serves a discovery document and an empty JWKS, or fails, and counts calls (all, and
    /// JWKS ones). Answers after `delay_ms` (a slow provider); `panic` makes it panic;
    /// a nonzero `status` is answered instead, with an empty body.
    #[derive(Clone, Default)]
    struct Fake {
        fail: Arc<AtomicBool>,
        panic: Arc<AtomicBool>,
        delay_ms: Arc<AtomicU64>,
        status: Arc<AtomicU16>,
        calls: Arc<AtomicU32>,
        jwks_calls: Arc<AtomicU32>,
    }

    impl HttpClient for Fake {
        async fn send(
            &self,
            _provider: &Provider,
            request: http::Request<Bytes>,
        ) -> Result<http::Response<Bytes>, OidcError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let jwks = request.uri().path() == "/jwks";
            if jwks {
                self.jwks_calls.fetch_add(1, Ordering::SeqCst);
            }
            let delay = self.delay_ms.load(Ordering::SeqCst);
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            assert!(
                !self.panic.load(Ordering::SeqCst),
                "provider client panicked"
            );
            if self.fail.load(Ordering::SeqCst) {
                return Err(OidcError::ProviderUnavailable);
            }
            let status = self.status.load(Ordering::SeqCst);
            if status != 0 {
                return Ok(http::Response::builder()
                    .status(status)
                    .body(Bytes::new())
                    .unwrap());
            }
            let doc = if jwks {
                serde_json::json!({"keys": []})
            } else {
                serde_json::json!({
                    "issuer": "https://idp.test",
                    "authorization_endpoint": "https://idp.test/authorize",
                    "token_endpoint": "https://idp.test/token",
                    "jwks_uri": "https://idp.test/jwks",
                })
            };
            Ok(http::Response::new(Bytes::from(doc.to_string())))
        }
    }

    fn rp(extra: &str) -> (RelyingParty<Fake>, Fake) {
        let provider: Provider = toml::from_str(&format!(
            r#"
id = "idp"
issuer = "https://idp.test"
endpoint_hosts = ["idp.test"]
client_id = "c"
client_secret_file = "/dev/null"
id_token_algorithms = ["ES384"]
{extra}
"#
        ))
        .unwrap();
        let fake = Fake::default();
        (
            RelyingParty::new(provider, "https://auth.test", fake.clone()),
            fake,
        )
    }

    fn age(rp: &RelyingParty<Fake>, by: Duration) {
        let mut c = rp.remote.caches.lock().unwrap();
        let d = c.discovery.as_mut().unwrap();
        d.fetched = Instant::now().checked_sub(by).unwrap();
    }

    #[tokio::test]
    async fn stale_discovery_is_served_and_refreshed_at_most_once_a_minute() {
        let (rp, fake) = rp("");
        rp.discovery().await.unwrap();
        assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
        // Stale, provider down: the stale copy is served after one attempt...
        age(&rp, DISCOVERY_TTL + Duration::from_secs(1));
        fake.fail.store(true, Ordering::SeqCst);
        rp.discovery().await.unwrap();
        assert_eq!(fake.calls.load(Ordering::SeqCst), 2);
        // ...and further requests within 60 s do not call the provider again.
        for _ in 0..5 {
            rp.discovery().await.unwrap();
        }
        assert_eq!(fake.calls.load(Ordering::SeqCst), 2);
        // While a refresh is running, other requests get the stale copy at once.
        rp.remote.caches.lock().unwrap().discovery_attempt = None;
        {
            let (_running, flight) = watch::channel(None);
            rp.remote.lock().unwrap().discovery_flight = Some(flight);
            rp.discovery().await.unwrap();
            rp.remote.lock().unwrap().discovery_flight = None;
        }
        assert_eq!(fake.calls.load(Ordering::SeqCst), 2);
        // A minute later, with the provider back, the document is refreshed.
        rp.remote.caches.lock().unwrap().discovery_attempt =
            Instant::now().checked_sub(DISCOVERY_RETRY_INTERVAL);
        fake.fail.store(false, Ordering::SeqCst);
        rp.discovery().await.unwrap();
        assert_eq!(fake.calls.load(Ordering::SeqCst), 3);
        assert!(
            rp.remote
                .caches
                .lock()
                .unwrap()
                .discovery
                .as_ref()
                .unwrap()
                .fresh()
        );
        assert!(rp.remote.lock().unwrap().discovery_flight.is_none());
    }

    #[tokio::test]
    async fn no_discovery_and_provider_down_fails() {
        let (rp, fake) = rp("");
        fake.fail.store(true, Ordering::SeqCst);
        assert_eq!(
            rp.discovery().await.unwrap_err(),
            OidcError::ProviderUnavailable
        );
    }

    /// CX-FN-03: with no document cached and the provider failing, each budget tries once,
    /// then waits (1 s, doubling, at most 60 s) before trying again; a success resets it.
    /// Concurrent requests for a missing document share one fetch.
    #[tokio::test]
    async fn missing_discovery_is_fetched_once_and_backs_off_per_budget() {
        let (rp, fake) = rp("");
        let calls = || fake.calls.load(Ordering::SeqCst);
        fake.fail.store(true, Ordering::SeqCst);
        for _ in 0..20 {
            assert!(rp.discovery_for(Budget::Backchannel).await.is_err());
        }
        assert_eq!(calls(), 1);
        // The login budget is separate: one attempt of its own.
        for _ in 0..20 {
            assert!(rp.discovery().await.is_err());
        }
        assert_eq!(calls(), 2);
        let wait = |rp: &RelyingParty<Fake>, b: Budget| {
            rp.remote.lock().unwrap().discovery_failures.of(b).wait()
        };
        assert_eq!(wait(&rp, Budget::Login), FETCH_RETRY_MIN);
        // Past the wait, one more attempt, then twice the wait.
        let past = |rp: &RelyingParty<Fake>, b: Budget| {
            let mut c = rp.remote.lock().unwrap();
            let f = c.discovery_failures.of(b);
            f.last = f.last.and_then(|t| t.checked_sub(FETCH_RETRY_MAX));
        };
        past(&rp, Budget::Login);
        assert!(rp.discovery().await.is_err());
        assert!(rp.discovery().await.is_err());
        assert_eq!(calls(), 3);
        assert_eq!(wait(&rp, Budget::Login), FETCH_RETRY_MIN * 2);
        let mut b = Backoff::default();
        for _ in 0..40 {
            b.failed(Instant::now());
        }
        assert_eq!(b.wait(), FETCH_RETRY_MAX);
        // Concurrent requests once the provider is back: one fetch serves them all.
        fake.fail.store(false, Ordering::SeqCst);
        past(&rp, Budget::Login);
        let rp = Arc::new(rp);
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..16 {
            let rp = Arc::clone(&rp);
            tasks.spawn(async move { rp.discovery().await.map(|_| ()) });
        }
        while let Some(r) = tasks.join_next().await {
            r.unwrap().unwrap();
        }
        assert_eq!(calls(), 4);
        let c = rp.remote.lock().unwrap();
        assert_eq!(c.discovery_failures.login.failures, 0);
        assert_eq!(c.discovery_failures.backchannel.failures, 0);
    }

    /// CX-FN-03: a JWKS past its max-age is reloaded by one request at a time; with the
    /// provider failing, the back-channel budget backs off (the expired keys are never
    /// used), and a login still gets its own attempt. Once loaded, unknown `kid`s cost at
    /// most one refetch a minute per class, and none right after a load.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn expired_jwks_is_reloaded_once_and_backs_off_per_budget() {
        let (rp, fake) = rp("");
        rp.discovery().await.unwrap();
        rp.remote.lock().unwrap().jwks = Some(Cached {
            value: Arc::new(Vec::new()),
            fetched: Instant::now(),
            ttl: Duration::ZERO,
        });
        fake.fail.store(true, Ordering::SeqCst);
        let jwks_calls = || fake.jwks_calls.load(Ordering::SeqCst);
        let rp = Arc::new(rp);
        let storm = |kind: TokenKind| {
            let mut tasks = tokio::task::JoinSet::new();
            for i in 0..32 {
                let rp = Arc::clone(&rp);
                tasks.spawn(async move {
                    let mut header = Header::new(Algorithm::ES384);
                    header.kid = Some(format!("k-{i}"));
                    rp.select_key(&header, kind).await.map(|_| ())
                });
            }
            tasks
        };
        let mut tasks = storm(TokenKind::LogoutToken);
        while let Some(r) = tasks.join_next().await {
            assert_eq!(r.unwrap(), Err(OidcError::ProviderUnavailable));
        }
        assert_eq!(jwks_calls(), 1);
        // The login budget is separate.
        let mut header = Header::new(Algorithm::ES384);
        header.kid = Some("k".into());
        assert_eq!(
            rp.select_key(&header, TokenKind::IdToken).await,
            Err(OidcError::ProviderUnavailable)
        );
        assert_eq!(jwks_calls(), 2);
        // Provider back, the budgets' waits over: one load serves the storm, its unknown
        // `kid`s are refused without a refetch...
        fake.fail.store(false, Ordering::SeqCst);
        {
            let mut c = rp.remote.lock().unwrap();
            c.jwks_failures = Backoffs::default();
        }
        let mut tasks = storm(TokenKind::LogoutToken);
        while let Some(r) = tasks.join_next().await {
            assert_eq!(r.unwrap(), Err(OidcError::IdTokenInvalid));
        }
        let loaded = jwks_calls();
        assert!((3..=4).contains(&loaded), "{loaded}");
        // ...and later storms add at most the class's one refetch a minute.
        for _ in 0..3 {
            let mut tasks = storm(TokenKind::LogoutToken);
            while let Some(r) = tasks.join_next().await {
                assert_eq!(r.unwrap(), Err(OidcError::IdTokenInvalid));
            }
        }
        assert!(jwks_calls() <= 4, "{}", jwks_calls());
        assert!(rp.remote.lock().unwrap().forced_jwks_backchannel.is_some());
    }

    /// CX-F3-03: an expired JWKS, a slow and failing provider, and back-channel requests
    /// dropped one after another (a connection reset) while the fetch they wait on is in
    /// flight. The fetch is not the dropped request's: it runs to its end, fails once and
    /// the back-channel budget then waits, instead of the next request starting another
    /// fetch at once without the failure counted. A login made during the storm waits for
    /// that one fetch at most.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn dropped_requests_neither_cancel_nor_restart_a_jwks_fetch() {
        const N: u32 = 64;
        const SLOW: Duration = Duration::from_millis(400);
        const STEP: Duration = Duration::from_millis(25);
        let (rp, fake) = rp("");
        rp.discovery().await.unwrap();
        rp.remote.lock().unwrap().jwks = Some(Cached {
            value: Arc::new(Vec::new()),
            fetched: Instant::now(),
            ttl: Duration::ZERO,
        });
        fake.fail.store(true, Ordering::SeqCst);
        fake.delay_ms
            .store(u64::try_from(SLOW.as_millis()).unwrap(), Ordering::SeqCst);
        let jwks_calls = || fake.jwks_calls.load(Ordering::SeqCst);
        let rp = Arc::new(rp);
        let mut tasks = tokio::task::JoinSet::new();
        for i in 0..N {
            let rp = Arc::clone(&rp);
            tasks.spawn(async move {
                let mut header = Header::new(Algorithm::ES384);
                header.kid = Some(format!("zz-{i}"));
                let select = rp.select_key(&header, TokenKind::LogoutToken);
                if let Ok(r) = tokio::time::timeout(STEP * (i + 1), select).await {
                    assert_eq!(r, Err(OidcError::ProviderUnavailable));
                }
            });
        }
        tokio::time::sleep(STEP * 4).await;
        let (before, at) = (jwks_calls(), Instant::now());
        let mut header = Header::new(Algorithm::ES384);
        header.kid = Some("k".into());
        assert_eq!(
            rp.select_key(&header, TokenKind::IdToken).await,
            Err(OidcError::ProviderUnavailable)
        );
        let (waited, during) = (at.elapsed(), jwks_calls() - before);
        assert!(during <= 1, "the login waited through {during} fetches");
        assert!(
            waited <= SLOW + Duration::from_secs(1),
            "the login waited {waited:?}"
        );
        while let Some(t) = tasks.join_next().await {
            t.unwrap();
        }
        // One back-channel attempt, its failure counted; at most one of the login's own.
        assert!(jwks_calls() <= 2, "{} JWKS fetches", jwks_calls());
        let c = rp.remote.lock().unwrap();
        assert_eq!(c.jwks_failures.backchannel.failures, 1);
        assert!(c.jwks_flight.is_none());
    }

    /// CX-F3-03: a fetch task that ends without a result (here its client panics) closes
    /// its flight and counts as a failure: the request waiting on it fails at once, and the
    /// next attempt follows the budget's wait instead of joining a flight that never lands.
    #[tokio::test]
    async fn a_fetch_task_that_ends_without_a_result_counts_as_a_failure() {
        let (rp, fake) = rp("");
        fake.panic.store(true, Ordering::SeqCst);
        assert_eq!(
            rp.discovery().await.unwrap_err(),
            OidcError::ProviderUnavailable
        );
        {
            let mut c = rp.remote.lock().unwrap();
            assert!(c.discovery_flight.is_none());
            assert_eq!(c.discovery_failures.login.failures, 1);
            assert!(c.discovery_failures.login.blocked(Instant::now()));
            let f = &mut c.discovery_failures.login;
            f.last = f.last.and_then(|t| t.checked_sub(FETCH_RETRY_MAX));
        }
        fake.panic.store(false, Ordering::SeqCst);
        rp.discovery().await.unwrap();
        assert_eq!(fake.calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn endpoint_ports() {
        let (default, _) = rp("");
        let ok = |u: &str| {
            default
                .remote
                .check_url(&url::Url::parse(u).unwrap())
                .is_ok()
        };
        assert!(ok("https://idp.test/token"));
        assert!(ok("https://idp.test:443/token"));
        assert!(!ok("https://idp.test:8443/token"));
        assert!(!ok("https://idp.test:6379/token"));
        assert!(!ok("http://idp.test/token"));
        assert!(!ok("https://other.test/token"));
        let (listed, _) = rp("endpoint_ports = [8443]");
        assert!(
            listed
                .remote
                .check_url(&url::Url::parse("https://idp.test:8443/t").unwrap())
                .is_ok()
        );
        assert!(
            listed
                .remote
                .check_url(&url::Url::parse("https://idp.test/t").unwrap())
                .is_ok()
        );
        // An issuer on its own port allows that port.
        let p: Provider = toml::from_str(
            r#"
id = "idp"
issuer = "https://idp.test:9443/tenant"
endpoint_hosts = ["idp.test"]
client_id = "c"
client_secret_file = "/dev/null"
id_token_algorithms = ["ES384"]
"#,
        )
        .unwrap();
        let own = RelyingParty::new(p, "https://auth.test", Fake::default());
        assert!(
            own.remote
                .check_url(&url::Url::parse("https://idp.test:9443/t").unwrap())
                .is_ok()
        );
        assert!(
            own.remote
                .check_url(&url::Url::parse("https://idp.test/t").unwrap())
                .is_err()
        );
    }

    fn doc(extra: &serde_json::Value) -> serde_json::Value {
        let mut d = serde_json::json!({
            "issuer": "https://idp.test",
            "authorization_endpoint": "https://idp.test/authorize",
            "token_endpoint": "https://idp.test/token",
            "jwks_uri": "https://idp.test/jwks",
        });
        for (k, v) in extra.as_object().unwrap() {
            d[k] = v.clone();
        }
        d
    }

    /// The checks the gateway applies to a discovery document, with the reason
    /// `check_discovery` gives for each refusal; the gateway itself only sees the provider
    /// as unavailable.
    #[test]
    fn discovery_refusals_say_why() {
        let (rp, _) = rp("endpoint_ports = [8443]");
        let check = |extra: serde_json::Value| {
            let d = doc(&extra);
            let runtime = rp.validate_discovery(d.to_string().as_bytes());
            let explained = rp
                .remote
                .discovery_from_doc(serde_json::from_value(d).unwrap());
            assert_eq!(runtime.is_ok(), explained.is_ok(), "{extra}");
            if let Err(e) = &runtime {
                assert_eq!(*e, OidcError::ProviderUnavailable);
            }
            explained
        };
        let d =
            check(serde_json::json!({"userinfo_endpoint": "https://idp.test:8443/me"})).unwrap();
        assert_eq!(d.userinfo_endpoint.unwrap().port(), Some(8443));
        assert_eq!(d.claims_supported, None);

        // The issuer is compared exactly; a provider string is escaped for printing.
        let e = check(serde_json::json!({"issuer": "https://idp.test/"})).unwrap_err();
        assert_eq!(
            e,
            DiscoveryError::IssuerMismatch("https://idp.test/".into())
        );
        for extra in [
            serde_json::json!({"issuer": "https://secret@test.example/"}),
            serde_json::json!({"issuer": "https://idp.test?secret"}),
            serde_json::json!({"issuer": "https://idp.test#secret"}),
            serde_json::json!({"issuer": "invalid\u{1b}[2J\nsecret"}),
            serde_json::json!({"token_endpoint": "https://user:secret@idp.test/token"}),
            serde_json::json!({"token_endpoint": "https://other.test/token?secret"}),
            serde_json::json!({"token_endpoint": "https://idp.test/token#secret"}),
            serde_json::json!({"token_endpoint": "https://secret@["}),
        ] {
            let err = check(extra).unwrap_err();
            let shown = format!("{err} {err:?}");
            assert!(!shown.contains("secret"));
            assert!(!shown.contains('\u{1b}'));
        }
        let long = format!("https://{}", "a".repeat(500));
        let DiscoveryError::IssuerMismatch(shown) =
            check(serde_json::json!({ "issuer": long })).unwrap_err()
        else {
            panic!("not an issuer mismatch");
        };
        assert_eq!(shown.chars().count(), 201);
        assert!(shown.ends_with('…'));

        assert_eq!(
            check(serde_json::json!({"code_challenge_methods_supported": ["plain"]})).unwrap_err(),
            DiscoveryError::NoPkceS256
        );

        // Every refused endpoint is listed, not only the first.
        let e = check(serde_json::json!({
            "authorization_endpoint": "http://idp.test/authorize",
            "token_endpoint": "https://tokens.idp.test/token",
            "jwks_uri": "https://idp.test:6379/jwks",
            "userinfo_endpoint": "not a url",
            "end_session_endpoint": "https://u:p@idp.test/end",
        }))
        .unwrap_err();
        let DiscoveryError::Endpoints(list) = &e else {
            panic!("{e:?}");
        };
        let found: Vec<(&str, &UrlProblem)> = list.iter().map(|x| (x.name, &x.problem)).collect();
        assert_eq!(
            found,
            [
                ("authorization_endpoint", &UrlProblem::NotHttps),
                (
                    "token_endpoint",
                    &UrlProblem::Host("tokens.idp.test".into())
                ),
                ("jwks_uri", &UrlProblem::Port(6379)),
                ("userinfo_endpoint", &UrlProblem::NotUrl),
                ("end_session_endpoint", &UrlProblem::Credentials),
            ]
        );
        assert!(
            e.to_string().contains(
                "token_endpoint \"https://tokens.idp.test/token\": host tokens.idp.test is not in endpoint_hosts"
            ),
            "{e}"
        );
        assert_eq!(
            check(serde_json::json!({"jwks_uri": "https://idp.test/jwks#k"})).unwrap_err(),
            DiscoveryError::Endpoints(vec![EndpointRefusal {
                name: "jwks_uri",
                value: "https://idp.test".into(),
                problem: UrlProblem::Fragment,
            }])
        );

        // `claims_supported` is kept when it is an array of strings, and never refuses the
        // document otherwise.
        let claims = |v: serde_json::Value| {
            check(serde_json::json!({ "claims_supported": v }))
                .unwrap()
                .claims_supported
        };
        assert_eq!(
            claims(serde_json::json!(["sub", "auth_time"])),
            Some(vec!["sub".to_owned(), "auth_time".to_owned()])
        );
        assert_eq!(claims(serde_json::json!(["sub", 1])), None);
        assert_eq!(claims(serde_json::json!("auth_time")), None);
        assert_eq!(claims(serde_json::Value::Null), None);
    }

    /// `check_discovery` fetches as `discovery` does, says why a fetch failed, and caches
    /// nothing.
    #[tokio::test]
    async fn check_discovery_reports_fetch_failures() {
        let (rp, fake) = rp("");
        let d = rp.check_discovery().await.unwrap();
        assert_eq!(d.token_endpoint.as_str(), "https://idp.test/token");
        assert!(rp.remote.lock().unwrap().discovery.is_none());
        assert_eq!(
            rp.discovery_url(),
            "https://idp.test/.well-known/openid-configuration"
        );

        fake.status.store(302, Ordering::SeqCst);
        assert_eq!(
            rp.check_discovery().await.unwrap_err(),
            DiscoveryError::Status(302)
        );
        fake.status.store(0, Ordering::SeqCst);
        fake.fail.store(true, Ordering::SeqCst);
        assert_eq!(
            rp.check_discovery().await.unwrap_err(),
            DiscoveryError::Unreachable
        );
        // No budget is charged: the gateway's own fetch is not held back.
        fake.fail.store(false, Ordering::SeqCst);
        rp.discovery().await.unwrap();

        // The issuer's host must be in `endpoint_hosts`: nothing is sent otherwise.
        let p: Provider = toml::from_str(
            r#"
id = "idp"
issuer = "https://idp.test"
endpoint_hosts = ["login.idp.test"]
client_id = "c"
client_secret_file = "/dev/null"
id_token_algorithms = ["ES384"]
"#,
        )
        .unwrap();
        let fake = Fake::default();
        let rp = RelyingParty::new(p, "https://auth.test", fake.clone());
        assert_eq!(
            rp.check_discovery().await.unwrap_err(),
            DiscoveryError::Url(UrlProblem::Host("idp.test".into()))
        );
        assert_eq!(fake.calls.load(Ordering::SeqCst), 0);
    }

    /// Resolution F5: one `Validation` per provider and token class, with exactly the
    /// configured algorithms, the issuer, the client id, a 30 s leeway and the required
    /// claims.
    #[test]
    fn validations_follow_the_provider() {
        let (rp, _) = rp("");
        let p: Provider = toml::from_str(
            r#"
id = "idp"
issuer = "https://idp.test"
endpoint_hosts = ["idp.test"]
client_id = "c"
client_secret_file = "/dev/null"
id_token_algorithms = ["RS256", "PS256", "RS256"]
"#,
        )
        .unwrap();
        let rsa = RelyingParty::new(p, "https://auth.test", Fake::default());
        let set = |s: &[&str]| -> std::collections::HashSet<String> {
            s.iter().map(|x| (*x).to_owned()).collect()
        };
        for (party, algorithms) in [
            (&rp, vec![Algorithm::ES384]),
            (&rsa, vec![Algorithm::RS256, Algorithm::PS256]),
        ] {
            for (kind, required) in [
                (
                    TokenKind::IdToken,
                    set(&["exp", "iat", "iss", "aud", "sub"]),
                ),
                (TokenKind::LogoutToken, set(&["exp", "iat", "iss", "aud"])),
            ] {
                let v = party.validations.get(kind);
                assert_eq!(v.algorithms, algorithms);
                assert_eq!(v.leeway, 30);
                assert_eq!(v.reject_tokens_expiring_in_less_than, 0);
                assert!(v.validate_exp && v.validate_nbf && v.validate_aud);
                assert_eq!(v.iss, Some(set(&["https://idp.test"])));
                assert_eq!(v.aud, Some(set(&["c"])));
                assert_eq!(v.sub, None);
                assert_eq!(v.required_spec_claims, required);
            }
        }
    }

    fn jwk(v: serde_json::Value) -> Jwk {
        serde_json::from_value(v).unwrap()
    }

    fn p384(kid: &str, extra: &serde_json::Value) -> Jwk {
        let mut v = serde_json::json!({"kty": "EC", "crv": "P-384", "x": "AAAA", "y": "AAAA",
            "kid": kid});
        for (k, x) in extra.as_object().unwrap() {
            v[k] = x.clone();
        }
        jwk(v)
    }

    fn header(alg: Algorithm, kid: Option<&str>) -> Header {
        let mut h = Header::new(alg);
        h.kid = kid.map(str::to_owned);
        h
    }

    /// endpoints.md §3.3: the key's type and curve fit the header's algorithm, and its own
    /// `alg`, `use` and `key_ops`, when present, allow verifying with it.
    #[test]
    fn jwk_fit() {
        let none = serde_json::json!({});
        assert!(jwk_fits(&p384("k", &none), Algorithm::ES384));
        assert!(!jwk_fits(&p384("k", &none), Algorithm::ES256));
        assert!(!jwk_fits(&p384("k", &none), Algorithm::RS256));
        let fits = |extra: serde_json::Value| jwk_fits(&p384("k", &extra), Algorithm::ES384);
        assert!(fits(serde_json::json!({"alg": "ES384"})));
        assert!(!fits(serde_json::json!({"alg": "ES256"})));
        assert!(!fits(serde_json::json!({"alg": "RS256"})));
        assert!(!fits(serde_json::json!({"alg": "ES384K"})));
        assert!(fits(serde_json::json!({"use": "sig"})));
        assert!(!fits(serde_json::json!({"use": "enc"})));
        assert!(!fits(serde_json::json!({"use": "other"})));
        assert!(fits(serde_json::json!({"key_ops": ["verify"]})));
        assert!(fits(serde_json::json!({"key_ops": ["sign", "verify"]})));
        assert!(!fits(serde_json::json!({"key_ops": ["encrypt"]})));
        assert!(!fits(serde_json::json!({"key_ops": []})));
        let rsa = jwk(serde_json::json!({"kty": "RSA", "n": "AQAB", "e": "AQAB", "alg": "PS256"}));
        assert!(jwk_fits(&rsa, Algorithm::PS256));
        assert!(!jwk_fits(&rsa, Algorithm::RS256));
    }

    /// endpoints.md §3.3: the key is the JWKS entry whose `kid` matches the header's, or the
    /// JWKS's only key for a header without `kid`; it must fit, and only one may.
    #[test]
    fn key_selection() {
        let none = serde_json::json!({});
        let set = |keys: Vec<Jwk>| -> Vec<ProviderKey> {
            keys.into_iter()
                .map(|jwk| ProviderKey {
                    jwk,
                    null_member: false,
                })
                .collect()
        };
        let one = set(vec![p384("a", &none)]);
        let two = set(vec![p384("a", &none), p384("b", &none)]);
        let kid =
            |jwk: Result<Option<Jwk>, OidcError>| jwk.map(|k| k.and_then(|k| k.common.key_id));
        let es384 = |k: Option<&str>| header(Algorithm::ES384, k);
        assert_eq!(kid(pick(&two, &es384(Some("b")))), Ok(Some("b".to_owned())));
        // Unknown `kid`: not found, the caller may refetch.
        assert_eq!(kid(pick(&two, &es384(Some("c")))), Ok(None));
        assert_eq!(kid(pick(&set(vec![]), &es384(Some("a")))), Ok(None));
        // Found but unfit: refused, no refetch.
        assert_eq!(
            kid(pick(&two, &header(Algorithm::ES256, Some("a")))),
            Err(OidcError::IdTokenInvalid)
        );
        let alg_mismatch = set(vec![p384("a", &serde_json::json!({"alg": "ES256"}))]);
        assert_eq!(
            kid(pick(&alg_mismatch, &es384(Some("a")))),
            Err(OidcError::IdTokenInvalid)
        );
        // No `kid`: only a one-key JWKS, never a choice among several keys.
        assert_eq!(kid(pick(&one, &es384(None))), Ok(Some("a".to_owned())));
        assert_eq!(
            kid(pick(&two, &es384(None))),
            Err(OidcError::IdTokenInvalid)
        );
        assert_eq!(
            kid(pick(&one, &header(Algorithm::ES256, None))),
            Err(OidcError::IdTokenInvalid)
        );
        assert_eq!(kid(pick(&set(vec![]), &es384(None))), Ok(None));
        // A duplicated `kid`: one fitting entry is used; two are ambiguous.
        let enc_and_sig = set(vec![
            p384("a", &serde_json::json!({"use": "enc"})),
            p384("a", &serde_json::json!({"use": "sig"})),
        ]);
        let mut chosen = pick(&enc_and_sig, &es384(Some("a"))).unwrap().unwrap();
        assert_eq!(
            chosen.common.public_key_use.take(),
            Some(PublicKeyUse::Signature)
        );
        let twice = set(vec![p384("a", &none), p384("a", &none)]);
        assert_eq!(
            kid(pick(&twice, &es384(Some("a")))),
            Err(OidcError::IdTokenInvalid)
        );
    }

    /// Typed claims: a checked claim of the wrong type, `null` included, refuses the token;
    /// unknown claims are allowed.
    #[test]
    fn typed_claims() {
        let base = serde_json::json!({"iss": "i", "sub": "s", "aud": "c", "exp": 2, "iat": 1,
            "unknown": {"any": ["thing"]}});
        assert!(IdTokenClaims::deserialize(&base).is_ok());
        let with = |k: &str, v: serde_json::Value| {
            let mut c = base.clone();
            c[k] = v;
            IdTokenClaims::deserialize(&c).is_ok()
        };
        let without = |k: &str| {
            let mut c = base.clone();
            c.as_object_mut().unwrap().remove(k);
            IdTokenClaims::deserialize(&c).is_ok()
        };
        for k in ["iss", "sub", "aud", "exp", "iat"] {
            assert!(!without(k), "{k}");
            assert!(!with(k, serde_json::Value::Null), "{k}");
        }
        assert!(with("aud", serde_json::json!(["c"])));
        assert!(!with("aud", serde_json::json!(7)));
        assert!(!with("aud", serde_json::json!(["c", 7])));
        assert!(!with("iss", serde_json::json!(["i"])));
        assert!(!with("exp", serde_json::json!(2.5)));
        assert!(!with("exp", serde_json::json!(-1)));
        assert!(!with("iat", serde_json::json!("1")));
        for (k, good, bad) in [
            ("nonce", serde_json::json!("n"), serde_json::json!(1)),
            ("azp", serde_json::json!("c"), serde_json::json!(["c"])),
            ("auth_time", serde_json::json!(1), serde_json::json!("1")),
            ("sid", serde_json::json!("s"), serde_json::json!(1)),
            ("nbf", serde_json::json!(1), serde_json::json!(true)),
        ] {
            assert!(with(k, good), "{k}");
            assert!(!with(k, bad), "{k}");
            assert!(!with(k, serde_json::Value::Null), "{k}");
        }
        let logout = serde_json::json!({"iss": "i", "aud": "c", "iat": 1, "exp": 2, "jti": "j",
            "events": {BACKCHANNEL_EVENT: {}}, "sid": "s"});
        let parsed = |c: &serde_json::Value| LogoutTokenClaims::deserialize(c).ok();
        assert!(!parsed(&logout).unwrap().nonce);
        let with = |k: &str, v: serde_json::Value| {
            let mut c = logout.clone();
            c[k] = v;
            parsed(&c)
        };
        assert!(with("nonce", serde_json::Value::Null).unwrap().nonce);
        assert!(with("nonce", serde_json::json!("n")).unwrap().nonce);
        assert!(with("events", serde_json::json!([])).is_none());
        assert!(with("jti", serde_json::json!(1)).is_none());
        assert!(with("sub", serde_json::Value::Null).is_none());
        assert!(with("exp", serde_json::json!("2")).is_none());
        assert!(with("exp", serde_json::Value::Null).is_none());
        assert!(with("exp", serde_json::json!(3)).is_some());
        // Back-Channel Logout 1.0 incorporating errata set 1, §2.4: `exp` and `jti` are
        // required.
        for k in ["exp", "jti"] {
            let mut without = logout.clone();
            without.as_object_mut().unwrap().remove(k);
            assert!(parsed(&without).is_none(), "{k}");
        }
    }

    /// CX-VAL-01: `jsonwebtoken` reads a `null` `alg`, `use` or `key_ops` as absent; such a
    /// key is never used (endpoints.md §3.3), as if its members excluded the algorithm: a
    /// known `kid` whose only key has one fails at once, another entry with the same `kid`
    /// is still used, and the JWKS's other keys stay usable.
    fn null_member_makes_the_key_unusable(member: &str, usable: &serde_json::Value) {
        let key = |kid: &str, value: Option<&serde_json::Value>| {
            let mut k = serde_json::json!({"kty": "EC", "crv": "P-384", "x": "AAAA",
                "y": "AAAA", "kid": kid});
            if let Some(v) = value {
                k[member] = v.clone();
            }
            k
        };
        let parse = |keys: Vec<serde_json::Value>| {
            parse_jwks(serde_json::json!({ "keys": keys }).to_string().as_bytes()).unwrap()
        };
        let kid = |keys: &[ProviderKey], k: Option<&str>| {
            pick(keys, &header(Algorithm::ES384, k)).map(|j| j.and_then(|j| j.common.key_id))
        };
        let null = serde_json::Value::Null;
        // Control: the member absent or with a usable value, the key is used.
        for value in [None, Some(usable)] {
            let keys = parse(vec![key("a", value)]);
            assert!(!keys[0].null_member, "{member}: {value:?}");
            assert_eq!(kid(&keys, Some("a")), Ok(Some("a".to_owned())), "{member}");
        }
        // `jsonwebtoken` alone would take the `null` member as absent.
        let jwk: Jwk = serde_json::from_value(key("a", Some(&null))).unwrap();
        assert!(jwk_fits(&jwk, Algorithm::ES384), "{member}");
        // Here the key is unusable: by `kid`, and as the only key of a JWKS.
        let keys = parse(vec![key("a", Some(&null)), key("b", None)]);
        assert!(keys[0].null_member && !keys[1].null_member, "{member}");
        assert!(!keys[0].fits(Algorithm::ES384), "{member}");
        assert_eq!(
            kid(&keys, Some("a")),
            Err(OidcError::IdTokenInvalid),
            "{member}"
        );
        assert_eq!(kid(&keys, Some("b")), Ok(Some("b".to_owned())), "{member}");
        let only = parse(vec![key("a", Some(&null))]);
        assert_eq!(kid(&only, None), Err(OidcError::IdTokenInvalid), "{member}");
        // A duplicated `kid`: the entry without a `null` member is the one that fits.
        let twice = parse(vec![key("a", Some(&null)), key("a", Some(usable))]);
        assert_eq!(kid(&twice, Some("a")), Ok(Some("a".to_owned())), "{member}");
        // A duplicated member refuses the whole JWKS, as `jsonwebtoken` does on its own.
        let body = format!(
            r#"{{"keys": [{{"kty": "EC", "crv": "P-384", "x": "AAAA", "y": "AAAA",
                "{member}": {usable}, "{member}": null}}]}}"#
        );
        assert!(serde_json::from_str::<JwkSet>(&body).is_err(), "{member}");
        assert_eq!(
            parse_jwks(body.as_bytes()).unwrap_err(),
            OidcError::ProviderUnavailable,
            "{member}"
        );
    }

    /// A well-formed key of a type `jsonwebtoken` cannot use (an ML-DSA `AKP` key a
    /// provider may publish next to its signing keys) does not refuse the set: it parses as
    /// an unusable key and the set's other keys are used (RFC 7517 §5).
    #[test]
    fn unknown_key_type_does_not_refuse_the_set() {
        let ec = serde_json::json!({"kty": "EC", "crv": "P-384", "x": "AAAA", "y": "AAAA",
            "kid": "ec"});
        let akp = serde_json::json!({"kty": "AKP", "alg": "ML-DSA-65", "pub": "AAAA",
            "kid": "pq", "use": "sig"});
        let body = serde_json::json!({ "keys": [akp, ec] }).to_string();
        let keys = parse_jwks(body.as_bytes()).unwrap();
        assert_eq!(keys.len(), 2);
        assert!(!keys[0].fits(Algorithm::ES384));
        assert_eq!(
            pick(&keys, &header(Algorithm::ES384, Some("ec")))
                .map(|j| j.and_then(|j| j.common.key_id)),
            Ok(Some("ec".to_owned()))
        );
        assert_eq!(
            pick(&keys, &header(Algorithm::ES384, Some("pq"))).map(|_| ()),
            Err(OidcError::IdTokenInvalid)
        );
    }

    #[test]
    fn jwk_with_null_alg_is_unusable() {
        null_member_makes_the_key_unusable("alg", &serde_json::json!("ES384"));
    }

    #[test]
    fn jwk_with_null_use_is_unusable() {
        null_member_makes_the_key_unusable("use", &serde_json::json!("sig"));
    }

    #[test]
    fn jwk_with_null_key_ops_is_unusable() {
        null_member_makes_the_key_unusable("key_ops", &serde_json::json!(["verify"]));
    }

    /// CX-VAL-03: each time bound of [`RelyingParty::check_times`] one second below, at and
    /// one second above, at an injected `now` (30 s leeway, 300 s `iat` window).
    #[test]
    fn time_checks_at_their_exact_bounds() {
        let (rp, _) = rp("");
        let now = UnixTime(1_000_000);
        let n = now.0;
        let ok = |iat: u64, exp: u64, nbf: Option<u64>| rp.check_times(iat, exp, nbf, now).is_ok();
        let (iat, exp) = (n, n + 300);
        assert!(ok(iat, exp, None));
        // `exp` + 30 = now: refused at the bound and below it (RFC 7519 §4.1.4).
        assert!(!ok(iat, n - 31, None), "exp + 30 = now - 1");
        assert!(!ok(iat, n - 30, None), "exp + 30 = now");
        assert!(ok(iat, n - 29, None), "exp + 30 = now + 1");
        // `iat` = now + 30: accepted at the bound.
        assert!(ok(n + 29, exp, None), "iat = now + 29");
        assert!(ok(n + 30, exp, None), "iat = now + 30");
        assert!(!ok(n + 31, exp, None), "iat = now + 31");
        // `iat` = now - 330 (300 s window and the leeway): accepted at the bound.
        assert!(!ok(n - 331, exp, None), "iat = now - 331");
        assert!(ok(n - 330, exp, None), "iat = now - 330");
        assert!(ok(n - 329, exp, None), "iat = now - 329");
        // `nbf` = now + 30: accepted at the bound (RFC 7519 §4.1.5).
        assert!(ok(iat, exp, Some(n + 29)), "nbf = now + 29");
        assert!(ok(iat, exp, Some(n + 30)), "nbf = now + 30");
        assert!(!ok(iat, exp, Some(n + 31)), "nbf = now + 31");
    }
}
