//! Telemetry hooks for track 5 (ADR 0013). The proxy reports what happened through
//! [`Observer`]; it exports nothing itself. Every field is an identifier from
//! configuration, a fixed code or a number: no header value, query or raw target ever
//! reaches an observer (audit-events.md §4).

use std::fmt;
use std::net::IpAddr;
use std::panic::Location;
use std::time::Duration;

use abalone_core::units::Id;
use http::{HeaderValue, Method};

/// The TCP peer address of a request on an internal listener, in its extensions next to
/// its [`RequestId`], for audit events (audit-events.md §2). Internal listeners read no
/// forwarding header: the peer is the client. IPv4-mapped IPv6 addresses are normalised
/// to IPv4 (routing.md §7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InternalPeer(pub IpAddr);

/// Abalone's request ID: 128 random bits, forwarded as 32 lowercase hex characters
/// (routing.md §6.2 step 8).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct RequestId(pub [u8; 16]);

impl RequestId {
    /// A fresh random ID from aws-lc-rs, or `None` if the generator failed (the request
    /// then fails closed).
    #[must_use]
    pub fn generate() -> Option<Self> {
        let mut bytes = [0u8; 16];
        aws_lc_rs::rand::fill(&mut bytes).ok()?;
        Some(Self(bytes))
    }

    /// The 32-character lowercase hex form.
    #[must_use]
    pub fn hex(&self) -> String {
        hex(&self.0)
    }
}

impl fmt::Debug for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.hex())
    }
}

impl fmt::Display for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.hex())
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        for nibble in [b >> 4, b & 0x0f] {
            if let Some(&c) = DIGITS.get(usize::from(nibble)) {
                s.push(char::from(c));
            }
        }
    }
    s
}

/// What happened to a request, as a fixed code (metric label and span attribute safe).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Forwarded; `status` is the upstream's.
    Forwarded,
    /// Answered by the gate (redirect, 401, 403, 429, 500, 503).
    Gate,
    /// 429 / 503: refused by a configured request limit (configuration.md §2.18).
    RequestLimited,
    /// Answered by Abalone's own endpoints.
    Endpoint,
    /// 404: no route, or `/.abalone/` on a host without session endpoints.
    NoRoute,
    /// 400: route stability or `;` without `allow_semicolon` (routing.md §3.1).
    RouteUnstable,
    /// 400: canonicalisation, target form, forwarding headers, malicious `Connection`,
    /// `CONNECT`; 417: an `Expect` other than `100-continue` (routing.md §5.3).
    BadRequest,
    /// 405.
    MethodNotAllowed,
    /// 505.
    VersionNotSupported,
    /// 413, 414, 431.
    TooLarge,
    /// 502: upstream connect failure or invalid response.
    UpstreamError,
    /// 504.
    UpstreamTimeout,
    /// 503 / 429: `max_concurrent_upgrades` per route / per session.
    UpgradeLimit,
    /// The request body broke `max_body` or `body_read_timeout` after forwarding began:
    /// both streams reset, no response.
    BodyAborted,
    /// 500: internal failure (random generator).
    Internal,
}

impl Outcome {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Forwarded => "forwarded",
            Self::Gate => "gate",
            Self::RequestLimited => "request_limited",
            Self::Endpoint => "endpoint",
            Self::NoRoute => "no_route",
            Self::RouteUnstable => "route_unstable",
            Self::BadRequest => "bad_request",
            Self::MethodNotAllowed => "method_not_allowed",
            Self::VersionNotSupported => "version_not_supported",
            Self::TooLarge => "too_large",
            Self::UpstreamError => "upstream_error",
            Self::UpstreamTimeout => "upstream_timeout",
            Self::UpgradeLimit => "upgrade_limit",
            Self::BodyAborted => "body_aborted",
            Self::Internal => "internal",
        }
    }
}

/// Something Abalone did to a request without refusing it, as a fixed code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Reason {
    /// Request headers whose name contains `_` were dropped (routing.md §6.1).
    HeaderDropped,
}

impl Reason {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::HeaderDropped => "header.dropped",
        }
    }
}

/// How a request ended, as a fixed code (metric label and span attribute safe).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Completion {
    /// The response body (or the upgraded connection) reached its end.
    Complete,
    /// The client went away first: stream reset, connection closed.
    ClientAbort,
    /// The upstream failed or closed before the response was complete.
    UpstreamAbort,
    /// A time limit ended it: `request_timeout`, `body_read_timeout`,
    /// `stream_max_duration`, `limits.idle_timeout` on the stream or the connection, or
    /// the HTTP/2 keep-alive `PING` the client did not acknowledge in time.
    Timeout,
    /// The request body went over `max_body` after forwarding began.
    TooLarge,
    /// The session re-check closed a long-lived response or connection.
    Recheck,
    /// The shutdown grace period ended.
    Shutdown,
}

impl Completion {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::ClientAbort => "client_abort",
            Self::UpstreamAbort => "upstream_abort",
            Self::Timeout => "timeout",
            Self::TooLarge => "too_large",
            Self::Recheck => "recheck",
            Self::Shutdown => "shutdown",
        }
    }
}

/// One request on the public listener, reported once when it ends: when its response body
/// ends, when its upgraded connection closes, or when its stream is reset
/// (audit-events.md §7).
#[derive(Clone, Debug)]
pub struct RequestSummary {
    pub request_id: Option<RequestId>,
    pub method: Method,
    /// Matched route, if any; for [`Outcome::RouteUnstable`], the route the request's own
    /// path selected.
    pub route: Option<Id>,
    pub upstream: Option<Id>,
    /// The canonical path, only for requests that matched a route (audit-events.md §4).
    pub canonical_path: Option<String>,
    /// Status sent, or 0 when the stream was reset without a response.
    pub status: u16,
    pub outcome: Outcome,
    /// How the request ended.
    pub completion: Completion,
    /// From the request head to the end of the request.
    pub duration: Duration,
    /// From the request head to the response head (equal to `duration` without one).
    pub head_duration: Duration,
    /// Request body bytes read from the client, counted as each frame arrives, also for a
    /// body then refused or cut short (client to upstream on an upgraded connection).
    pub request_bytes: u64,
    /// Response body bytes handed to the client connection (upstream to client on an
    /// upgraded connection).
    pub response_bytes: u64,
    /// What Abalone changed in the request on the way, without refusing it.
    pub reasons: Vec<Reason>,
}

/// Why a long-lived connection (upgrade or streaming response) ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseReason {
    /// The gate's re-check closed it: revoked or expired session, or a second store
    /// failure in a row (`store_unavailable`); the gate knows which and emits
    /// `connection.closed` with the precise reason.
    Recheck,
    /// `stream_max_duration` reached.
    MaxDuration,
    /// `limits.idle_timeout` with no bytes in either direction.
    Idle,
    /// Either side closed or failed.
    Peer,
    /// Shutdown grace period over.
    Shutdown,
}

impl CloseReason {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Recheck => "recheck",
            Self::MaxDuration => "max_duration",
            Self::Idle => "idle",
            Self::Peer => "peer",
            Self::Shutdown => "shutdown",
        }
    }

    /// The request's completion when a long-lived response or connection ends for this
    /// reason (`Peer`: one side ended it, the normal end of a WebSocket).
    #[must_use]
    pub const fn completion(self) -> Completion {
        match self {
            Self::Recheck => Completion::Recheck,
            Self::MaxDuration | Self::Idle => Completion::Timeout,
            Self::Peer => Completion::Complete,
            Self::Shutdown => Completion::Shutdown,
        }
    }
}

/// Kind of long-lived connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LongLivedKind {
    WebSocket,
    Streaming,
}

/// A long-lived connection ended.
#[derive(Clone, Debug)]
pub struct LongLivedSummary {
    pub request_id: Option<RequestId>,
    pub route: Id,
    pub kind: LongLivedKind,
    pub reason: CloseReason,
    pub duration: Duration,
}

/// Telemetry hooks. Every method has a no-op default; calls are synchronous and must not
/// block (track 5 hands them to its bounded queue).
pub trait Observer: Send + Sync + 'static {
    /// A request ended: its response body ended, its upgraded connection closed, or its
    /// stream was reset. Called exactly once per request on the public listener.
    fn request_finished(&self, summary: &RequestSummary) {
        let _ = summary;
    }

    /// An upgraded connection or a streaming response ended.
    fn long_lived_closed(&self, summary: &LongLivedSummary) {
        let _ = summary;
    }

    /// A connection to an upstream with `allow_plaintext` was not opened, because
    /// `address`, what its url names or resolves to, is not private (configuration.md §4
    /// rule 8). Called once per request that failed for it.
    fn upstream_address_refused(&self, upstream: &Id, address: IpAddr) {
        let _ = (upstream, address);
    }

    /// A request failed closed (500) on a check that should always hold: a bug in Abalone.
    /// `code` is from a fixed set (audit-events.md §8), `at` the check's source position.
    fn internal_error(
        &self,
        request_id: Option<&RequestId>,
        code: &'static str,
        at: &'static Location<'static>,
    ) {
        let _ = (request_id, code, at);
    }

    /// The `traceparent` forwarded upstream (routing.md §6.2 step 7). The default starts a
    /// new, unsampled trace whose trace ID is the request ID; track 5 replaces it with the
    /// request span's context.
    fn traceparent(&self, request_id: &RequestId) -> Option<HeaderValue> {
        let mut span = [0u8; 8];
        aws_lc_rs::rand::fill(&mut span).ok()?;
        HeaderValue::from_str(&format!("00-{}-{}-00", request_id.hex(), hex(&span))).ok()
    }
}

/// An observer that reports nothing.
#[derive(Clone, Copy, Debug, Default)]
pub struct NullObserver;

impl Observer for NullObserver {}
