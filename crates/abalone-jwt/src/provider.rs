//! The login-time check on provider strings (identity-jwt.md §9).
//!
//! Every string a provider supplies that Abalone may later emit (in an assertion or a
//! lookup answer) is refused at login if it contains a control character: U+0000–U+001F,
//! U+007F, U+2028 or U+2029. They are refused, never stripped: a stripped value would be a
//! different identity or attribute than the provider asserted. Without them, JSON escapes
//! only `"` and `\`, two bytes each, which is what lets the size budget count provider
//! strings at twice their length instead of six times.
//!
//! The same rule runs again at emission (`abalone_core::claims::check_claim`), for claims
//! mapped after a session's login (wave C review JT-03): the policy core refuses such a
//! request with 403 `provider_string_invalid` and the lookup API leaves the value out.

use abalone_core::claims::{is_clean_str, is_clean_value};
use abalone_core::config::{Application, ClaimSource, ProviderClaim};
use abalone_core::policy::{ClaimData, ProviderIdentity};

pub use abalone_core::claims::is_refused_char;

/// `auth.login.failed` reason code (audit-events.md §3).
pub const PROVIDER_STRING_INVALID: &str = "provider_string_invalid";

/// A provider string contains a refused character. `field` names where (`idp.sub`,
/// `id_token:email`, `userinfo:name`), never the value.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("provider value {field} contains a control character")]
pub struct UnsafeProviderString {
    pub field: String,
}

impl UnsafeProviderString {
    /// The audit reason code.
    #[must_use]
    pub const fn reason(&self) -> &'static str {
        PROVIDER_STRING_INVALID
    }
}

/// The login-time check. Track 3 calls it in the callback, after the ID token (and
/// userinfo) are validated and before the central session is created; on `Err`, the login
/// fails with `auth.login.failed` reason [`PROVIDER_STRING_INVALID`].
///
/// Checked: the provider issuer and subject, and every `id_token:` and `userinfo:` claim
/// that any application maps, in its assertion claims or its lookup claims. Claims no
/// application maps are never emitted and are not checked (an OIDC `address.formatted`
/// legitimately holds newlines).
pub fn check_provider_strings(
    applications: &[Application],
    idp: &ProviderIdentity,
    claims: &ClaimData,
) -> Result<(), UnsafeProviderString> {
    let refuse = |field: &str| UnsafeProviderString {
        field: field.to_owned(),
    };
    if !is_clean_str(&idp.iss) {
        return Err(refuse("idp.iss"));
    }
    if !is_clean_str(&idp.sub) {
        return Err(refuse("idp.sub"));
    }
    let mappings = applications
        .iter()
        .flat_map(|a| a.claims.iter().chain(a.lookup.claims.iter()));
    for m in mappings {
        let ClaimSource::Provider(source) = &m.from else {
            continue;
        };
        let (value, field) = match source {
            ProviderClaim::IdToken(name) => (claims.id_token.get(name), format!("id_token:{name}")),
            ProviderClaim::Userinfo(name) => (
                claims.userinfo.as_ref().and_then(|u| u.get(name)),
                format!("userinfo:{name}"),
            ),
        };
        if value.is_some_and(|v| !is_clean_value(v)) {
            return Err(refuse(&field));
        }
    }
    Ok(())
}
