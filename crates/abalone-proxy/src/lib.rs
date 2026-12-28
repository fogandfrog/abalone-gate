//! The transport (track 2): hyper server and client, framing and limits, header hygiene
//! (routing.md §6), forwarding, upgrades and long-lived connection re-checks.
//!
//! The proxy owns bytes and connections; it does not know about sessions, OIDC or keys.
//! It calls into the rest of Abalone through three hooks, implemented in the binary:
//!
//! 1. [`Gate`] for every routed request: session, policy decision, assertion.
//! 2. [`Endpoints`] for `/.abalone/…` on the public listener, and the internal listener.
//! 3. [`Observer`] for telemetry (track 5).
//!
//! Order per request (routing.md, "Processing order"): framing → canonicalisation
//! ([`abalone_core::canon`]) → client address → `Core::select_route` → [`Gate::admit`] →
//! header hygiene, assertion injection, forwarding → response hygiene.

use std::fmt;
use std::future::Future;

use abalone_core::policy::RequestMeta;
use abalone_core::route::RouteIndex;
use abalone_core::secret::REDACTED;
use bytes::Bytes;

mod body;
pub mod client_ip;
mod conn;
mod frame_limit;
mod handler;
pub mod hygiene;
pub mod observe;
mod report;
mod server;
mod settings;
mod upgrade;
mod upstream;
mod watchdog;

pub use handler::current_request;
pub use observe::{NullObserver, Observer};
pub use server::{BuildError, CLOSE_WAIT, INTERNAL_MAX_CONNECTIONS, Proxy};
pub use upgrade::websocket_accept;

/// The `Abalone-Assertion` header value. Secret-equivalent for 60 s: never logged.
#[derive(Clone)]
pub struct AssertionHeader(pub http::HeaderValue);

impl fmt::Debug for AssertionHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

/// Opaque handle for re-checking the session of an upgraded connection or streaming
/// response every `recheck_interval` (ADR 0004, configuration.md §2.4). Issued by the gate.
#[derive(Clone)]
pub struct RecheckToken(pub std::sync::Arc<dyn std::any::Any + Send + Sync>);

impl fmt::Debug for RecheckToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecheckToken")
    }
}

/// Key for the per-session `max_concurrent_upgrades` limit (configuration.md §2.11): a
/// keyed hash of the session, chosen by the gate, so the proxy never sees an identifier.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionLimitKey(pub [u8; 32]);

impl fmt::Debug for SessionLimitKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

/// What the gate allows.
#[derive(Debug)]
pub enum Admission {
    /// Forward, adding `assertion` if present (`browser` routes).
    Forward {
        assertion: Option<AssertionHeader>,
        recheck: Option<RecheckToken>,
        /// The session's key for the per-session upgrade limit; `None` for requests
        /// without a session (only the per-route limit applies).
        session_key: Option<SessionLimitKey>,
        /// Response headers the gate needs on the forwarded response (for example a
        /// cookie clear after a duplicate-cookie request, routing.md §6.2 step 5). Added
        /// after response hygiene, so they are the only `Set-Cookie` for Abalone's names.
        extra_response_headers: http::HeaderMap,
        /// What the gate counts this request with while it is open; `None` if nothing.
        hold: Option<RequestHold>,
    },
    /// Answer from Abalone: redirect, 401, 403, 503 or 500, rendered by the endpoint layer
    /// (page for navigations, JSON otherwise).
    Respond(http::Response<Bytes>),
    /// Refused by a configured request limit (routing.md §5.2): a 429 or 503 rendered by
    /// the gate, reported as [`observe::Outcome::RequestLimited`].
    Limited(http::Response<Bytes>),
}

impl Admission {
    /// Forward without assertion, re-check or extra headers (`public`, `upstream-auth`).
    #[must_use]
    pub fn forward() -> Self {
        Self::Forward {
            assertion: None,
            recheck: None,
            session_key: None,
            extra_response_headers: http::HeaderMap::new(),
            hold: None,
        }
    }
}

/// Something of the gate's that must live exactly as long as the request: the proxy keeps
/// it, without knowing what it is, and drops it when the request ends (audit-events.md §7),
/// however it ends.
pub struct RequestHold(pub Box<dyn std::any::Any + Send + Sync>);

impl std::fmt::Debug for RequestHold {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RequestHold")
    }
}

/// A status the proxy reaches on its own (routing.md §5.3), rendered by [`Gate::render`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyError {
    /// 400: canonicalisation, target form, forwarding headers, malicious `Connection`,
    /// route stability, `CONNECT`.
    BadRequest,
    /// 404.
    NotFound,
    /// 405.
    MethodNotAllowed,
    /// 413.
    PayloadTooLarge,
    /// 414.
    UriTooLong,
    /// 431.
    HeadersTooLarge,
    /// 417: an `Expect` other than one `100-continue` (routing.md §5.3).
    ExpectationFailed,
    /// 505.
    VersionNotSupported,
    /// 502.
    BadGateway,
    /// 504.
    GatewayTimeout,
    /// 503: `max_concurrent_upgrades` reached on the route.
    UpgradeLimit,
    /// 429: per-session upgrade limit reached.
    SessionUpgradeLimit,
    /// 500.
    Internal,
}

impl ProxyError {
    #[must_use]
    pub const fn status(self) -> http::StatusCode {
        use http::StatusCode as S;
        match self {
            Self::BadRequest => S::BAD_REQUEST,
            Self::NotFound => S::NOT_FOUND,
            Self::MethodNotAllowed => S::METHOD_NOT_ALLOWED,
            Self::PayloadTooLarge => S::PAYLOAD_TOO_LARGE,
            Self::UriTooLong => S::URI_TOO_LONG,
            Self::HeadersTooLarge => S::REQUEST_HEADER_FIELDS_TOO_LARGE,
            Self::ExpectationFailed => S::EXPECTATION_FAILED,
            Self::VersionNotSupported => S::HTTP_VERSION_NOT_SUPPORTED,
            Self::BadGateway => S::BAD_GATEWAY,
            Self::GatewayTimeout => S::GATEWAY_TIMEOUT,
            Self::UpgradeLimit => S::SERVICE_UNAVAILABLE,
            Self::SessionUpgradeLimit => S::TOO_MANY_REQUESTS,
            Self::Internal => S::INTERNAL_SERVER_ERROR,
        }
    }
}

/// The plain rendering of a [`ProxyError`]: empty body, `Cache-Control: no-store`,
/// `X-Content-Type-Options: nosniff`. Gates use it for API requests and as a fallback.
#[must_use]
pub fn plain_response(error: ProxyError) -> http::Response<Bytes> {
    let mut resp = http::Response::new(Bytes::new());
    *resp.status_mut() = error.status();
    let h = resp.headers_mut();
    h.insert(
        http::header::CACHE_CONTROL,
        http::HeaderValue::from_static("no-store"),
    );
    h.insert(
        http::header::X_CONTENT_TYPE_OPTIONS,
        http::HeaderValue::from_static("nosniff"),
    );
    resp
}

/// The per-request hook into sessions, the policy core and the assertion issuer.
pub trait Gate: Send + Sync + 'static {
    /// Admits a routed request. `head` carries the request's cookies; the gate reads only
    /// Abalone's own cookies from it. Its extensions hold the request's
    /// [`observe::RequestId`] (also for [`Endpoints::public`]), for audit events. Must fail closed: any internal failure yields a
    /// 503 or 500 response.
    fn admit(
        &self,
        route: RouteIndex,
        meta: &RequestMeta,
        head: &http::request::Parts,
    ) -> impl Future<Output = Admission> + Send;

    /// Re-checks a long-lived connection's session; `false` closes it (hard close; the
    /// gate emits the `connection.closed` audit event, since it knows the reason).
    /// Re-checks are due at fixed times, every `recheck_interval` from admission
    /// (configuration.md §2.4). One that has not answered when the next is due is
    /// abandoned (its future dropped) and [`Gate::recheck_overdue`] decides instead.
    fn recheck(&self, token: &RecheckToken) -> impl Future<Output = bool> + Send;

    /// A re-check of `token` had not answered when the next one was due; `false` closes
    /// the connection (the gate emits the audit events).
    fn recheck_overdue(&self, token: &RecheckToken) -> bool;

    /// Renders a status the proxy reached on its own (404, 400, 405, 413, 414, 431, 505,
    /// 502, 503, 504, 429, 500) consistently with the gate's pages. `meta` is `None` when
    /// the request could not be canonicalised. The body must not contain request data.
    fn render(&self, error: ProxyError, meta: Option<&RequestMeta>) -> http::Response<Bytes>;
}

/// Abalone's own endpoints under `/.abalone/` (endpoints.md §2–§3) and the internal
/// listener (§6). Bodies are read by the proxy up to [`MAX_ENDPOINT_BODY`] first (413
/// above). The proxy calls `public` only on the auth origin's host and on hosts with a
/// `browser` route; every other host answers 404 itself (endpoints.md, "Notation").
pub trait Endpoints: Send + Sync + 'static {
    fn public(
        &self,
        meta: &RequestMeta,
        head: http::request::Parts,
        body: Bytes,
    ) -> impl Future<Output = http::Response<Bytes>> + Send;

    /// A request on an internal listener. `head.extensions` holds its
    /// [`observe::RequestId`] (unless the generator failed) and its
    /// [`observe::InternalPeer`], for audit events. On a listener served by
    /// [`Proxy::serve_internal_with`], they also hold the value its handshake returned for
    /// the connection; on the plain internal listener there is none.
    fn internal(
        &self,
        head: http::request::Parts,
        body: Bytes,
    ) -> impl Future<Output = http::Response<Bytes>> + Send;
}

/// Largest request body Abalone reads for its own endpoints (logout form, back-channel
/// logout token).
pub const MAX_ENDPOINT_BODY: usize = 64 * 1024;
