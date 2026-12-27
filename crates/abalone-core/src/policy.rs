//! The transport-independent policy core: route selection, request classification and
//! the per-request [`Decision`] (routing.md §3–§5).

use std::fmt;
use std::net::IpAddr;

use http::Method;

use crate::canon::{CanonicalTarget, upstream_normal_form};
use crate::claims::{ClaimCheck, check_claim};
use crate::config::{Application, ClaimMapping, ExternalScheme, Mode, OnOversize, Policy, Route};
use crate::route::{RouteIndex, RouteTable};
use crate::units::Id;
use crate::validate::{ValidatedConfig, route_provider};

/// Seconds since the Unix epoch, UTC. No date library (dependencies.md).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnixTime(pub u64);

impl UnixTime {
    /// The current time; a clock before 1970 reads as 0.
    #[must_use]
    pub fn now() -> Self {
        Self(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
        )
    }
}

/// The verified provider identity: `iss` and `sub` of the validated ID token, verbatim.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ProviderIdentity {
    pub iss: String,
    pub sub: String,
}

/// Abalone subject, `u1.` + 43 characters (identity-jwt.md §4). Derived in `abalone-jwt`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Subject(pub String);

/// Principal kind (identity-jwt.md §3.1). `delegated` and `workload` are reserved (ADR 0015).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrincipalKind {
    User,
}

/// Who a request is from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Principal {
    pub sub: Subject,
    pub idp: ProviderIdentity,
    pub kind: PrincipalKind,
}

/// SHA-256 of a session identifier: the store key (ADR 0005). Never logged unkeyed
/// (audit-events.md §4), so `Debug` is redacted.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionDigest(pub [u8; 32]);

impl fmt::Debug for SessionDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(crate::secret::REDACTED)
    }
}

/// Provider claims captured at login, the source of mapped claims (identity-jwt.md §7).
#[derive(Clone, Default, PartialEq)]
pub struct ClaimData {
    /// Claims of the validated ID token.
    pub id_token: serde_json::Map<String, serde_json::Value>,
    /// Userinfo claims, if `fetch_userinfo`.
    pub userinfo: Option<serde_json::Map<String, serde_json::Value>>,
}

impl fmt::Debug for ClaimData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Claim values include email addresses and names (audit-events.md §4).
        f.debug_struct("ClaimData")
            .field("id_token_claims", &self.id_token.len())
            .field(
                "userinfo",
                &self.userinfo.as_ref().map(serde_json::Map::len),
            )
            .finish()
    }
}

/// What the policy core needs from a valid session: the central session joined with the
/// origin session (endpoints.md §7.3). Produced by `abalone-session`.
#[derive(Clone, Debug, PartialEq)]
pub struct SessionView {
    /// Central session digest (keys the `sid`, the lookup records and the log hash).
    pub central: SessionDigest,
    /// Provider that created the central session.
    pub provider: Id,
    pub principal: Principal,
    /// The ID token's `auth_time`, or the callback time if absent.
    pub auth_time: UnixTime,
    /// Whether `auth_time` was asserted by the provider; if not, `max_auth_age` never passes.
    pub auth_time_asserted: bool,
    /// Groups from the provider's `groups_claim`, empty if none.
    pub groups: Vec<String>,
    pub claims: ClaimData,
    pub absolute_expiry: UnixTime,
}

/// The session as seen for one request on a `browser` route.
#[derive(Clone, Debug, PartialEq)]
pub enum SessionState {
    /// No cookie, duplicate cookies, unknown, expired, undecryptable, or the central
    /// session is gone.
    Absent,
    /// Valid; [`SessionView::provider`] is checked against the route by [`Core::decide`].
    Valid(Box<SessionView>),
    /// The store did not answer (503).
    StoreUnavailable,
}

/// Fetch Metadata and `Accept`, for classification (routing.md §5.1).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FetchMetadata {
    pub mode: Option<String>,
    pub dest: Option<String>,
    pub site: Option<String>,
    /// `Accept` contains the media type `text/html`.
    pub accepts_html: bool,
    /// Explicit preference for HTML or JSON errors, independent of login navigation.
    pub html_errors: Option<bool>,
}

/// `q` value in thousandths; `None` if malformed.
#[must_use]
pub fn parse_q(s: &str) -> Option<u16> {
    let s = s.trim();
    let (int, frac) = s.split_once('.').unwrap_or((s, ""));
    if frac.len() > 3 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let int: u16 = match int {
        "0" => 0,
        "1" => 1,
        _ => return None,
    };
    let mut f: u16 = 0;
    for (i, b) in frac
        .bytes()
        .chain(std::iter::repeat(b'0'))
        .take(3)
        .enumerate()
    {
        let digit = u16::from(b.checked_sub(b'0')?);
        let scale: u16 = match i {
            0 => 100,
            1 => 10,
            _ => 1,
        };
        f = f.checked_add(digit.checked_mul(scale)?)?;
    }
    let v = int.checked_mul(1000)?.checked_add(f)?;
    (v <= 1000).then_some(v)
}

/// The `Origin` header (routing.md §5.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OriginHeader {
    Absent,
    Null,
    Value(String),
}

/// A canonicalised request, as the policy core sees it. Built by `abalone-proxy` after
/// framing, canonicalisation and client-address resolution (routing.md steps 1–3).
#[derive(Clone, Debug)]
pub struct RequestMeta {
    pub method: Method,
    /// Canonical host (routing.md §1.2).
    pub host: String,
    pub target: CanonicalTarget,
    /// Client address (routing.md §7). Never an authorization input (P13).
    pub client_ip: IpAddr,
    pub fetch: FetchMetadata,
    pub origin: OriginHeader,
    /// A WebSocket upgrade that passed the checks of routing.md §6.4 other than origin.
    pub websocket_upgrade: bool,
    /// `OPTIONS` with `Access-Control-Request-Method`.
    pub cors_preflight: bool,
    /// `Service-Worker: script`.
    pub service_worker_script: bool,
}

impl RequestMeta {
    /// Presentation only. This must never authorize a login redirect.
    #[must_use]
    pub fn wants_html_error(&self) -> bool {
        self.fetch
            .html_errors
            .unwrap_or_else(|| self.is_navigation())
    }

    /// Navigation or API request (routing.md §5.1).
    #[must_use]
    pub fn is_navigation(&self) -> bool {
        if self.method != Method::GET && self.method != Method::HEAD {
            return false;
        }
        match self.fetch.mode.as_deref() {
            Some(mode) => {
                mode == "navigate" && self.fetch.dest.as_deref().is_none_or(|d| d == "document")
            }
            None => self.fetch.accepts_html,
        }
    }
}

/// Route selection outcome (routing.md §3, §4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteSelection {
    /// `/.abalone` or under: Abalone's own endpoints (endpoints.md).
    Reserved,
    Route(RouteIndex),
    /// 404.
    NoRoute,
    /// 400: route stability (§3.1) or `;` without `allow_semicolon` (§1.3 step 6). Carries
    /// the route the request's matching form selected, for `abalone_route_unstable_total`.
    Unstable(RouteIndex),
}

/// Why a `browser` request is refused with 403. Policy reasons are audit reason codes
/// of `access.denied` (audit-events.md §3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// routing.md §5.4; `{"error":"origin_refused"}`, not audited.
    OriginRefused,
    /// routing.md §5.1.
    ServiceWorker,
    /// Policy denial, audited.
    Policy(DenyReason),
}

/// `access.denied` reason codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DenyReason {
    NoAllowRule,
    DenyRule,
    RequiredClaimMissing,
    AuthTooOld,
    /// A claim the application maps holds a provider string the login-time rule refuses
    /// (identity-jwt.md §9): mapped after the session's login, so never checked then.
    ProviderStringInvalid,
}

impl DenyReason {
    /// The audit reason code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::NoAllowRule => "no_allow_rule",
            Self::DenyRule => "deny_rule",
            Self::RequiredClaimMissing => "required_claim_missing",
            Self::AuthTooOld => "auth_too_old",
            Self::ProviderStringInvalid => "provider_string_invalid",
        }
    }
}

/// The decision for one routed request (routing.md §5.2). Signing the assertion and its
/// failures (500, `assertion.*` events) happen after this, in the issuer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Forward. `assert_for` names the application to issue an assertion for (`browser`
    /// routes only); `None` forwards without one (`public`, `upstream-auth`, preflight).
    Forward {
        route: RouteIndex,
        assert_for: Option<Id>,
    },
    /// Navigation without a usable session: 302 to the sign-in hop (endpoints.md §2.1).
    SignIn { route: RouteIndex, reauth: bool },
    /// API request without a usable session: 401.
    Unauthenticated,
    /// 403.
    Forbidden(Refusal),
    /// Store unavailable: 503.
    Unavailable,
    /// Internal error (fail closed): 500.
    Internal,
}

/// The policy core: a validated configuration and its route table.
#[derive(Clone, Debug)]
pub struct Core {
    config: ValidatedConfig,
    table: RouteTable,
}

/// `/.abalone` and every path under it (routing.md §4).
#[must_use]
pub(crate) fn is_reserved_path(path: &str) -> bool {
    path == "/.abalone" || path.starts_with("/.abalone/")
}

impl Core {
    /// Builds the core from a validated configuration.
    #[must_use]
    pub fn new(config: ValidatedConfig) -> Self {
        let table = RouteTable::build(&config);
        Self { config, table }
    }

    #[must_use]
    pub fn config(&self) -> &ValidatedConfig {
        &self.config
    }

    #[must_use]
    pub fn table(&self) -> &RouteTable {
        &self.table
    }

    /// The configuration of a selected route.
    #[must_use]
    pub fn route(&self, index: RouteIndex) -> Option<&Route> {
        self.config.config().routes.get(index.0)
    }

    /// Selects the route for a canonical request, including the reserved-path check and
    /// route stability (routing.md §3.1, §4).
    #[must_use]
    pub fn select_route(&self, host: &str, target: &CanonicalTarget) -> RouteSelection {
        let p = target.matching_path.as_str();
        if is_reserved_path(p) {
            return RouteSelection::Reserved;
        }
        let normal = upstream_normal_form(p);
        // A variant of the reserved prefix (`/.ABALONE/…`) is neither Abalone's nor an
        // application's: 404, as an unknown path under `/.abalone/` (§4).
        if is_reserved_path(&normal) {
            return RouteSelection::NoRoute;
        }
        let Some(selected) = self.table.select(host, p) else {
            return RouteSelection::NoRoute;
        };
        let Some(entry) = self.table.get(selected) else {
            return RouteSelection::NoRoute;
        };
        if target.has_semicolon && !entry.allow_semicolon {
            return RouteSelection::Unstable(selected);
        }
        // The second lookup happens only where normalisation can change the route (F7).
        if self.table.unstable(host, selected, p, &normal) {
            return RouteSelection::Unstable(selected);
        }
        RouteSelection::Route(selected)
    }

    /// The decision for a routed request (routing.md §5.2, §5.4, configuration.md
    /// §2.11.1). Pure: the session is read by the caller, the assertion issued after.
    ///
    /// Order: service worker scripts (§5.1), CORS preflight, session and provider binding,
    /// origin (§5.4), deny rules, allow rules, `max_auth_age`, required claims.
    #[must_use]
    pub fn decide(
        &self,
        route: RouteIndex,
        meta: &RequestMeta,
        session: &SessionState,
        now: UnixTime,
    ) -> Decision {
        let c = self.config.config();
        let Some(r) = self.route(route) else {
            return Decision::Internal;
        };
        // The proxy and the table must agree on the host; anything else is a wiring bug.
        if r.host != meta.host {
            return Decision::Internal;
        }
        // §5.1: on a host with `browser` routes, whatever the matched route's mode.
        if meta.service_worker_script
            && self.table.app_origin_provider(&meta.host).is_some()
            && !r.allow_service_worker
        {
            return Decision::Forbidden(Refusal::ServiceWorker);
        }
        if r.mode != Mode::Browser {
            return Decision::Forward {
                route,
                assert_for: None,
            };
        }
        // Everything below is a `browser` route: validation guarantees these exist.
        let (Some(app), Some(policy), Some(provider)) = (
            r.application
                .as_ref()
                .and_then(|id| c.applications.iter().find(|a| &a.id == id)),
            r.policy.as_ref(),
            route_provider(c, r),
        ) else {
            return Decision::Internal;
        };
        if meta.cors_preflight && meta.method == Method::OPTIONS {
            return Decision::Forward {
                route,
                assert_for: None,
            };
        }
        let navigation = meta.is_navigation();
        let sign_in = |reauth: bool| {
            if navigation {
                Decision::SignIn { route, reauth }
            } else {
                Decision::Unauthenticated
            }
        };
        let view = match session {
            SessionState::StoreUnavailable => return Decision::Unavailable,
            SessionState::Absent => return sign_in(false),
            SessionState::Valid(view) => view,
        };
        // Provider binding (I1) and expiry, kept as defence in depth.
        if view.provider != provider.id || view.principal.idp.iss != provider.issuer {
            return sign_in(false);
        }
        if now >= view.absolute_expiry {
            return sign_in(false);
        }
        if !self.origin_allowed(r, meta) {
            return Decision::Forbidden(Refusal::OriginRefused);
        }
        let idp = &view.principal.idp;
        if policy
            .deny_subjects
            .iter()
            .any(|s| s.iss == idp.iss && s.sub == idp.sub)
        {
            return Decision::Forbidden(Refusal::Policy(DenyReason::DenyRule));
        }
        if !allow_matches(policy, view) {
            return Decision::Forbidden(Refusal::Policy(DenyReason::NoAllowRule));
        }
        if let Some(max_age) = policy.max_auth_age {
            // A clock rollback or replica skew can put a stored login in the future.
            let age = now.0.checked_sub(view.auth_time.0);
            if !view.auth_time_asserted || age.is_none_or(|s| s > max_age.get().as_secs()) {
                return sign_in(true);
            }
        }
        if let Some(reason) = claims_refusal(app, view) {
            return Decision::Forbidden(Refusal::Policy(reason));
        }
        Decision::Forward {
            route,
            assert_for: Some(app.id.clone()),
        }
    }

    /// The route's own origin as browsers serialise it (routing.md §5.4).
    #[must_use]
    pub fn route_origin(&self, host: &str) -> String {
        let l = &self.config.config().listeners;
        let (scheme, default_port) = match l.external_scheme {
            ExternalScheme::Https => ("https", 443),
            ExternalScheme::Http => ("http", 80),
        };
        if l.external_port == default_port {
            format!("{scheme}://{host}")
        } else {
            format!("{scheme}://{host}:{}", l.external_port)
        }
    }

    /// routing.md §5.4. Only state-changing methods and WebSocket upgrades are checked.
    fn origin_allowed(&self, r: &Route, meta: &RequestMeta) -> bool {
        let safe = meta.method == Method::GET
            || meta.method == Method::HEAD
            || meta.method == Method::OPTIONS;
        if safe && !meta.websocket_upgrade {
            return true;
        }
        match &meta.origin {
            OriginHeader::Null => false,
            OriginHeader::Value(o) => {
                o.eq_ignore_ascii_case(&self.route_origin(&r.host))
                    || r.allowed_origins.iter().any(|a| a.eq_ignore_ascii_case(o))
            }
            // Non-browser clients send neither header; a browser always sends one of the
            // safe values on a same-origin request. Unknown values are refused.
            OriginHeader::Absent => meta
                .fetch
                .site
                .as_deref()
                .is_none_or(|s| s == "same-origin" || s == "none"),
        }
    }
}

/// Whether any allow rule of `policy` matches (configuration.md §2.11.1). The provider
/// binding is checked before this, so `allow_any_authenticated` means "any user of the
/// route's provider".
fn allow_matches(policy: &Policy, view: &SessionView) -> bool {
    let idp = &view.principal.idp;
    policy.allow_any_authenticated
        || policy
            .allow_subjects
            .iter()
            .any(|s| s.iss == idp.iss && s.sub == idp.sub)
        || policy
            .allow_groups
            .iter()
            .any(|g| view.groups.iter().any(|vg| vg == g))
        || (!policy.allow_email_domains.is_empty()
            && verified_email_domain(&view.claims.id_token)
                .is_some_and(|d| policy.allow_email_domains.contains(&d)))
        || (!policy.allow_hosted_domains.is_empty()
            && view
                .claims
                .id_token
                .get("hd")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|hd| policy.allow_hosted_domains.iter().any(|a| a == hd)))
}

/// The domain of an ID token's email, as `allow_email_domains` sees it (configuration.md
/// §2.11.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EmailDomain {
    /// No verified address: `email_verified` is not the JSON boolean `true`, `email` is
    /// not a string, or it does not have exactly one `@` after a non-empty local part. No
    /// email-domain rule matches.
    Unverified,
    /// The canonical ASCII form of the verified address's domain
    /// ([`crate::domain::canonical_domain`]).
    Canonical(String),
    /// A verified address whose domain fails UTS #46 conversion. The login is refused
    /// (endpoints.md §3.3, reason `provider_string_invalid`), so a session never holds one.
    Invalid,
}

/// The domain of an ID token's verified email (configuration.md §2.11.1).
#[must_use]
pub fn email_domain(id_token: &serde_json::Map<String, serde_json::Value>) -> EmailDomain {
    if id_token.get("email_verified") != Some(&serde_json::Value::Bool(true)) {
        return EmailDomain::Unverified;
    }
    let Some(email) = id_token.get("email").and_then(serde_json::Value::as_str) else {
        return EmailDomain::Unverified;
    };
    let Some((local, domain)) = email.split_once('@') else {
        return EmailDomain::Unverified;
    };
    if local.is_empty() || domain.contains('@') {
        return EmailDomain::Unverified;
    }
    match crate::domain::canonical_domain(domain) {
        Some(d) => EmailDomain::Canonical(d),
        None => EmailDomain::Invalid,
    }
}

/// The canonical ASCII domain of a verified email (configuration.md §2.11.1):
/// `email_verified` is the JSON boolean `true`, `email` has exactly one `@`, and its
/// domain converts by UTS #46 ([`crate::domain::canonical_domain`]). Compared with
/// configured domains, which validation stores in the same form.
#[must_use]
pub fn verified_email_domain(
    id_token: &serde_json::Map<String, serde_json::Value>,
) -> Option<String> {
    match email_domain(id_token) {
        EmailDomain::Canonical(d) => Some(d),
        EmailDomain::Unverified | EmailDomain::Invalid => None,
    }
}

/// The value one mapped claim has in the assertion for this session (identity-jwt.md §7),
/// or `None` if the claim would be left out: no value of the declared type, over its
/// limits, or a refused provider string. The same check as issuance
/// ([`check_claim`](crate::claims::check_claim)), so the two never disagree.
#[must_use]
pub fn resolve_claim(
    mapping: &ClaimMapping,
    app: &Application,
    view: &SessionView,
) -> Option<serde_json::Value> {
    match check_claim(mapping, &app.roles, view) {
        ClaimCheck::Value(v) => Some(v),
        ClaimCheck::Absent | ClaimCheck::Oversize | ClaimCheck::RefusedString => None,
    }
}

/// Why the application's assertion claims refuse this session (403), if they do
/// (identity-jwt.md §7, §9), with the check issuance applies:
///
/// - a claim whose provider value holds a refused character: `provider_string_invalid`,
///   whether or not the claim is required (it was mapped after the session's login, so the
///   login-time check never saw it; it is never emitted);
/// - a `required` claim without a value of its type, or over its limits with
///   `on_oversize = "omit"` (it would be left out): `required_claim_missing`.
///
/// A `required` claim over its limits with `on_oversize = "reject"` is not a refusal here:
/// issuance fails it with 500 and `assertion.failed` reason `oversize`, as `reject` says.
#[must_use]
pub fn claims_refusal(app: &Application, view: &SessionView) -> Option<DenyReason> {
    let mut missing = false;
    for m in &app.claims {
        match check_claim(m, &app.roles, view) {
            ClaimCheck::RefusedString => return Some(DenyReason::ProviderStringInvalid),
            ClaimCheck::Absent => missing |= m.required,
            ClaimCheck::Oversize => missing |= m.required && m.on_oversize == OnOversize::Omit,
            ClaimCheck::Value(_) => {}
        }
    }
    missing.then_some(DenyReason::RequiredClaimMissing)
}

#[cfg(test)]
pub(crate) mod tests;
