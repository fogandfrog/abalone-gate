//! OIDC relying party (endpoints.md §3, dependencies.md "own flow code"): discovery,
//! authorization request, callback, token exchange, ID-token validation through
//! `jsonwebtoken` (aws-lc-rs backend), userinfo, end-session and back-channel logout.
//!
//! Modules: [`rp`] (the relying party per provider), [`cookies`] (reading Abalone's
//! cookies), [`pages`] (the static pages of ADR 0012) and [`endpoints`] (the
//! `/.abalone/…` endpoints of endpoints.md §2–§3 built on the session store).

pub mod cookies;
pub mod endpoints;
pub mod limits;
pub mod pages;
pub mod rp;

use std::future::Future;

use abalone_core::config::Provider;
use abalone_core::policy::{ClaimData, ProviderIdentity, UnixTime};
use abalone_core::secret::{REDACTED, SecretBytes};
use bytes::Bytes;

/// Outbound HTTP for provider calls. The implementation (hyper + rustls, in the binary)
/// enforces endpoints.md §3.3: HTTPS only, hosts in `endpoint_hosts`, no redirects,
/// private addresses refused unless allowed, 5 s connect / 10 s total, 256 KiB body cap.
/// [`RelyingParty`] checks scheme, host and port of every URL before calling it (defence
/// in depth, not a substitute). Tests substitute a fake.
pub trait HttpClient: Send + Sync + 'static {
    fn send(
        &self,
        provider: &Provider,
        request: http::Request<Bytes>,
    ) -> impl Future<Output = Result<http::Response<Bytes>, OidcError>> + Send;
}

/// Login failures. [`OidcError::reason`] gives the `auth.login.failed` reason code.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OidcError {
    #[error("state mismatch")]
    StateMismatch,
    #[error("flow expired")]
    FlowExpired,
    #[error("flow replayed")]
    FlowReplayed,
    #[error("provider mismatch")]
    ProviderMismatch,
    #[error("iss parameter missing")]
    IssMissing,
    #[error("iss parameter mismatch")]
    IssMismatch,
    #[error("implicit response refused")]
    ImplicitResponse,
    /// The provider returned `error`; the code is kept, `error_description` is not.
    #[error("provider error")]
    ProviderError(String),
    #[error("code exchange failed")]
    CodeExchangeFailed,
    #[error("ID token invalid")]
    IdTokenInvalid,
    #[error("nonce mismatch")]
    NonceMismatch,
    #[error("stale authentication")]
    StaleAuthentication,
    #[error("userinfo subject mismatch")]
    UserinfoSubjectMismatch,
    #[error("required claim mismatch")]
    RequiredClaimMismatch,
    #[error("identifier too long")]
    IdentifierTooLong,
    /// `iss` or `sub` with a control character, U+2028 or U+2029 (identity-jwt.md §9):
    /// same reason code as the login-time provider-string check. Also a verified `email`
    /// whose domain fails UTS #46 conversion (configuration.md §2.11.1).
    #[error("provider string invalid")]
    ProviderStringInvalid,
    /// 502 page `provider_unavailable`.
    #[error("provider unavailable")]
    ProviderUnavailable,
    /// The provider logged this identity out by back-channel after issuing the ID token
    /// of this login; the new session was revoked again (endpoints.md §3.3).
    #[error("logged out during login")]
    LoggedOutDuringLogin,
}

impl OidcError {
    /// `auth.login.failed` reason code (audit-events.md §3).
    #[must_use]
    pub const fn reason(&self) -> &'static str {
        match self {
            Self::StateMismatch => "state_mismatch",
            Self::FlowExpired => "flow_expired",
            Self::FlowReplayed => "flow_replayed",
            Self::ProviderMismatch => "provider_mismatch",
            Self::IssMissing => "iss_missing",
            Self::IssMismatch => "iss_mismatch",
            Self::ImplicitResponse => "implicit_response",
            Self::ProviderError(_) => "provider_error",
            Self::CodeExchangeFailed => "code_exchange_failed",
            Self::IdTokenInvalid => "id_token_invalid",
            Self::NonceMismatch => "nonce_mismatch",
            Self::StaleAuthentication => "stale_authentication",
            Self::UserinfoSubjectMismatch => "userinfo_subject_mismatch",
            Self::RequiredClaimMismatch => "required_claim_mismatch",
            Self::IdentifierTooLong => "identifier_too_long",
            Self::ProviderStringInvalid => "provider_string_invalid",
            Self::ProviderUnavailable => "provider_unavailable",
            Self::LoggedOutDuringLogin => "logged_out_during_login",
        }
    }
}

/// Secrets generated for one authorization request; stored in the flow record.
#[derive(Debug)]
pub struct FlowSecrets {
    /// Goes in the `__Host-abalone-flow` cookie and the `state` parameter.
    pub state: SecretBytes,
    pub nonce: SecretBytes,
    pub pkce_verifier: SecretBytes,
}

/// An authorization redirect.
#[derive(Debug)]
pub struct AuthorizationStart {
    /// The provider `authorization_endpoint` URL with every parameter (endpoints.md §3.2).
    pub location: String,
    pub secrets: FlowSecrets,
}

/// The query of `/.abalone/oidc/callback/<provider>`, parsed.
#[derive(Clone)]
pub struct CallbackParams {
    pub code: Option<String>,
    pub state: Option<String>,
    pub iss: Option<String>,
    pub error: Option<String>,
    /// Presence of `id_token`, `access_token` or `token_type` (refused).
    pub implicit_parameters: bool,
}

impl std::fmt::Debug for CallbackParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(REDACTED)
    }
}

/// What the flow record contributes to the callback checks.
#[derive(Debug)]
pub struct FlowContext<'a> {
    pub nonce: &'a SecretBytes,
    pub pkce_verifier: &'a SecretBytes,
    pub reauth: bool,
    pub requested_at: UnixTime,
}

/// A successful, fully validated login.
#[derive(Debug)]
pub struct VerifiedLogin {
    pub identity: ProviderIdentity,
    pub provider_sid: Option<String>,
    pub auth_time: UnixTime,
    pub auth_time_asserted: bool,
    pub amr: Option<Vec<String>>,
    pub groups: Vec<String>,
    pub claims: ClaimData,
    /// For `id_token_hint` at logout.
    pub id_token: SecretBytes,
    /// The ID token's `iat` (provider clock), compared with back-channel logouts.
    pub issued_at: UnixTime,
}

/// A validated back-channel logout token (endpoints.md §3.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogoutRequest {
    pub issuer: String,
    pub sub: Option<String>,
    pub provider_sid: Option<String>,
    /// The caller checks replay through the session store.
    pub jti: String,
    /// The logout token's `iat` (provider clock).
    pub issued_at: UnixTime,
}

pub use rp::RelyingParty;
