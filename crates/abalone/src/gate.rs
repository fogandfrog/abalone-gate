//! The proxy's [`Gate`]: session load → [`Core::decide`] → assertion issuance, the
//! re-check of long-lived connections, and Abalone's rendering of the statuses the proxy
//! reaches on its own (routing.md §5.2–§5.3, endpoints.md §4).

use std::collections::HashSet;
use std::panic::Location;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use abalone_core::config::{LimitKey, Mode, PageCode};
use abalone_core::policy::{
    Core, Decision, DenyReason, Refusal, RequestMeta, SessionDigest, SessionState, SessionView,
    UnixTime,
};
use abalone_core::request_limit::{Caller, LimitReached, LimitedRequest, RequestLimits, Slot};
use abalone_core::route::RouteIndex;
use abalone_core::units::Id;
use abalone_jwt::{Issuer, JwtError, TokenIssuer};
use abalone_oidc::endpoints::{AuthService, Handled};
use abalone_oidc::{HttpClient, cookies};
use abalone_proxy::observe::RequestId;
use abalone_proxy::{
    Admission, AssertionHeader, Gate, ProxyError, RecheckToken, RequestHold, SessionLimitKey,
    plain_response,
};
use abalone_session::{Backend, ExpiryKind, SessionId, Sessions, SidMapRecord, StoreError};
use abalone_telemetry::{Envelope, Event, InternalError, SessionKind, Telemetry};
use aws_lc_rs::hmac;
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Response, StatusCode, header};

use crate::audit;

/// Bound on `sid`s remembered as recorded by this replica.
const MAX_RECORDED_SIDS: usize = 100_000;

/// What the gate and the endpoints share.
pub struct Shared<B: Backend, C: HttpClient> {
    pub core: Arc<Core>,
    pub auth: Arc<AuthService<B, C>>,
    pub sessions: Arc<Sessions<B>>,
    pub issuer: Arc<TokenIssuer>,
    pub telemetry: Arc<Telemetry>,
    /// The auth origin's host.
    pub auth_host: String,
    /// Keys the per-session upgrade limit (never logged; the proxy sees only the tag).
    pub limit_key: hmac::Key,
    /// `[[request_limits]]` (ADR 0016).
    pub request_limits: RequestLimits,
    /// `sid`s whose `sidmap` this replica has written.
    pub recorded_sids: Mutex<HashSet<String>>,
}

impl<B: Backend, C: HttpClient> std::fmt::Debug for Shared<B, C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shared").finish_non_exhaustive()
    }
}

impl<B: Backend, C: HttpClient> Shared<B, C> {
    /// `session.idle_timeout_s` for `session.created`.
    pub fn idle_timeout_s(&self) -> u64 {
        self.sessions.settings().idle_timeout.as_secs()
    }

    /// The request envelope: request ID from the extensions, client address, host.
    pub fn envelope(
        &self,
        meta: &RequestMeta,
        head: &http::request::Parts,
        route: Option<Id>,
    ) -> Envelope {
        audit::envelope(meta, head, route)
    }

    /// Adds the principal and the keyed session hash of `view`.
    pub fn with_session(&self, mut env: Envelope, view: &SessionView) -> Envelope {
        env.principal = Some(audit::principal(view, self.telemetry.context().log_email));
        env.session = Some(self.telemetry.session_hash(&view.central));
        env
    }

    /// Emits the events an [`AuthService`] handler returned.
    pub fn emit_handled(&self, env: &Envelope, h: &Handled) {
        for e in &h.events {
            match audit::from_oidc(e, self.idle_timeout_s()) {
                Some(ev) => self.telemetry.audit(env.clone(), ev),
                None => self.telemetry.log(
                    abalone_telemetry::Level::Warn,
                    "logout request refused",
                    &audit::oidc_log_fields(e),
                ),
            }
        }
    }

    /// `connection.closed` for a long-lived connection a re-check closes.
    fn connection_closed(&self, t: &Recheck, reason: &'static str) {
        self.telemetry.audit(
            t.envelope.clone(),
            Event::ConnectionClosed {
                application: t.application.clone(),
                duration_s: t.started.elapsed().as_secs(),
                reason,
            },
        );
    }

    /// `store.unavailable` and the `abalone_store_up` gauge.
    pub fn store_failed(&self, env: &Envelope, operation: &'static str, e: StoreError) {
        self.telemetry.metrics().store_available(false);
        self.telemetry.audit(
            env.clone(),
            Event::StoreUnavailable {
                operation,
                reason: e.audit_reason().unwrap_or("protocol"),
                suppressed: 0,
            },
        );
    }

    /// Negotiate the page independently of login navigation.
    pub fn respond(&self, code: PageCode, meta: &RequestMeta, head: &HeaderMap) -> Response<Bytes> {
        if meta.wants_html_error() {
            let mut r = self
                .auth
                .pages()
                .error_page(code, meta, head.get(header::ACCEPT_LANGUAGE));
            r.headers_mut().insert(
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            );
            return r;
        }
        api_error(code)
    }

    /// The answer to a request that failed on a check that should always hold: a bug,
    /// reported with the caller's source position (audit-events.md §8).
    #[track_caller]
    fn internal(
        &self,
        code: &'static str,
        meta: &RequestMeta,
        head: &http::request::Parts,
    ) -> Response<Bytes> {
        self.internal_error(code, head);
        self.respond(PageCode::Error, meta, &head.headers)
    }

    #[track_caller]
    fn internal_error(&self, code: &'static str, head: &http::request::Parts) {
        let id = head.extensions.get::<RequestId>().map(RequestId::hex);
        self.telemetry
            .internal_error(&InternalError::new(code, Location::caller(), id));
    }

    /// Reports an [`AuthService`] answer of 500: it could not build its response.
    pub fn check_handled(&self, h: &Handled, head: &http::request::Parts) {
        if h.response.status() == StatusCode::INTERNAL_SERVER_ERROR {
            self.internal_error("auth.response", head);
        }
    }

    /// Counts a request against the limits of its route with these `keys`.
    async fn check_limits(
        &self,
        keys: &[LimitKey],
        caller: impl Fn(LimitKey) -> Caller + Send,
        (route, route_id): (RouteIndex, &Id),
        meta: &RequestMeta,
        slots: &mut Vec<Slot>,
    ) -> Result<(), LimitReached> {
        let limited = LimitedRequest {
            route,
            method: &meta.method,
            // The session read can separate the IP check from the user and total checks.
            now: Instant::now(),
        };
        self.request_limits
            .check(keys, caller, &limited, slots, |limit, action| {
                self.telemetry.metrics().request_limited(
                    limit.as_str(),
                    route_id.as_str(),
                    action.name(),
                );
            })
            .await
    }

    /// The answer to a request over an enforced limit (routing.md §5.2).
    fn limited(
        &self,
        reached: LimitReached,
        meta: &RequestMeta,
        head: &HeaderMap,
    ) -> Response<Bytes> {
        let code = if reached.overloaded {
            PageCode::Unavailable
        } else {
            PageCode::RequestLimited
        };
        let mut r = self.respond(code, meta, head);
        r.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(reached.retry_after));
        r
    }

    /// Writes the `sidmap` record the first time this replica issues a `sid`.
    async fn record_sid(&self, sid: &str, app_audience: &str, view: &SessionView, now: UnixTime) {
        let fresh = {
            let mut set = self
                .recorded_sids
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if set.len() >= MAX_RECORDED_SIDS {
                set.clear();
            }
            set.insert(sid.to_owned())
        };
        if !fresh {
            return;
        }
        let record = SidMapRecord {
            sid: sid.to_owned(),
            central: view.central,
            audience: app_audience.to_owned(),
            expires: view.absolute_expiry,
        };
        if self.sessions.record_sid(record, now).await.is_err() {
            // Retried on the next issuance; the lookup API answers `session_ended` meanwhile.
            self.recorded_sids
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(sid);
        }
    }

    fn limit_key(&self, central: &SessionDigest) -> SessionLimitKey {
        let tag = hmac::sign(&self.limit_key, &central.0);
        let mut out = [0u8; 32];
        for (o, b) in out.iter_mut().zip(tag.as_ref()) {
            *o = *b;
        }
        SessionLimitKey(out)
    }

    /// Drops cached assertions of revoked sessions (logout, rotation).
    pub fn forget(&self, centrals: &[SessionDigest]) {
        for c in centrals {
            self.issuer.forget(c);
        }
    }
}

/// The API bodies of routing.md §5.2.
fn api_error(code: PageCode) -> Response<Bytes> {
    let (status, body) = match code {
        PageCode::AccessDenied => (StatusCode::FORBIDDEN, "access_denied"),
        PageCode::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
        PageCode::TooManyRequests => (StatusCode::TOO_MANY_REQUESTS, "too_many_requests"),
        PageCode::RequestLimited => (StatusCode::TOO_MANY_REQUESTS, "request_limited"),
        PageCode::BadRequest => (StatusCode::BAD_REQUEST, "bad_request"),
        PageCode::NotFound => (StatusCode::NOT_FOUND, "not_found"),
        _ => (StatusCode::INTERNAL_SERVER_ERROR, "internal"),
    };
    let mut r = json(status, body);
    if status == StatusCode::SERVICE_UNAVAILABLE {
        r.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
    }
    r
}

/// `{"error":"<code>"}` with `no-store` and `nosniff`.
pub fn json(status: StatusCode, code: &'static str) -> Response<Bytes> {
    let mut r = Response::new(Bytes::from(format!("{{\"error\":\"{code}\"}}")));
    *r.status_mut() = status;
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    r
}

/// The 401 challenge of routing.md §5.2.
fn unauthenticated(host: &str, mut r: Response<Bytes>) -> Response<Bytes> {
    // The host is canonical (routing.md §1.2): it cannot carry a quote.
    if let Ok(v) = HeaderValue::from_str(&format!("Abalone realm=\"{host}\"")) {
        r.headers_mut().insert(header::WWW_AUTHENTICATE, v);
    }
    r
}

fn clear_session_cookie(h: &mut HeaderMap) {
    if let Ok(v) = HeaderValue::from_str(&cookies::clear(cookies::SESSION)) {
        h.append(header::SET_COOKIE, v);
    }
}

/// Consecutive re-checks that find the session store unavailable before a long-lived
/// connection is closed (configuration.md §2.4): one is tolerated, the second closes it.
pub const RECHECK_STORE_FAILURES: u32 = 2;

/// What a long-lived connection's re-check needs.
struct Recheck {
    origin_id: SessionId,
    origin: String,
    application: Id,
    started: Instant,
    envelope: Envelope,
    /// Consecutive re-checks that found the store unavailable; a valid one resets it.
    store_failures: AtomicU32,
}

/// The `kind` of `session.expired` (audit-events.md §3): the session record found expired.
/// Idle expiry is tracked on the central session only. Absolute expiry is found on the
/// origin session record first: it carries the central session's `absolute_expiry`
/// (abalone-session `check_request` reads it before the central record).
#[must_use]
pub const fn expired_kind(kind: ExpiryKind) -> SessionKind {
    match kind {
        ExpiryKind::Idle => SessionKind::Central,
        ExpiryKind::Absolute => SessionKind::Origin,
    }
}

/// The gate.
pub struct AbaloneGate<B: Backend, C: HttpClient>(pub Arc<Shared<B, C>>);

impl<B: Backend, C: HttpClient> std::fmt::Debug for AbaloneGate<B, C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AbaloneGate")
    }
}

/// The `policy_rule` of `access.denied`: the policy key that refused (null when no allow
/// rule matched, audit-events.md §3).
const fn policy_rule(r: DenyReason) -> Option<&'static str> {
    match r {
        DenyReason::NoAllowRule => None,
        DenyReason::DenyRule => Some("deny_subjects"),
        DenyReason::RequiredClaimMissing => Some("required_claims"),
        DenyReason::ProviderStringInvalid => Some("claims"),
        DenyReason::AuthTooOld => Some("max_auth_age"),
    }
}

impl<B: Backend, C: HttpClient> Gate for AbaloneGate<B, C> {
    async fn admit(
        &self,
        route: RouteIndex,
        meta: &RequestMeta,
        head: &http::request::Parts,
    ) -> Admission {
        let s = &*self.0;
        let now = UnixTime::now();
        let Some(r) = s.core.route(route) else {
            return Admission::Respond(s.internal("gate.route_missing", meta, head));
        };
        // Request limits, from the narrowest key to the broadest (ADR 0016). A refusal
        // further down drops `slots` with everything taken so far.
        let mut slots: Vec<Slot> = Vec::new();
        // Before the session is read, so this one protects the session store too.
        if let Err(reached) = s
            .check_limits(
                &[LimitKey::ClientIp],
                |_| meta.client_ip.into(),
                (route, &r.id),
                meta,
                &mut slots,
            )
            .await
        {
            return Admission::Limited(s.limited(reached, meta, &head.headers));
        }
        let mut env = s.envelope(meta, head, Some(r.id.clone()));
        let browser = r.mode == Mode::Browser;
        let preflight = meta.cors_preflight && meta.method == http::Method::OPTIONS;
        let mut duplicate = false;
        let mut origin_id = None;
        let origin = s.core.route_origin(&meta.host);
        let state = if browser && !preflight {
            match cookies::read(&head.headers, cookies::SESSION) {
                cookies::CookieRead::Duplicate => {
                    duplicate = true;
                    SessionState::Absent
                }
                cookies::CookieRead::Absent => SessionState::Absent,
                cookies::CookieRead::One(v) => {
                    match cookies::decode32(&v).and_then(SessionId::from_bytes) {
                        None => SessionState::Absent,
                        Some(id) => {
                            let checked = s.sessions.check_request(&id, &origin, now).await;
                            if checked.integrity_failure {
                                s.store_failed(&env, "session_read", StoreError::Integrity);
                            }
                            if let Some(kind) = checked.expired {
                                s.telemetry.audit(
                                    env.clone(),
                                    Event::SessionExpired {
                                        kind: expired_kind(kind),
                                        reason: match kind {
                                            ExpiryKind::Idle => "idle",
                                            ExpiryKind::Absolute => "absolute",
                                        },
                                    },
                                );
                            }
                            match &checked.state {
                                SessionState::StoreUnavailable => {
                                    s.store_failed(&env, "session_read", StoreError::Connection);
                                }
                                SessionState::Valid(view) => {
                                    s.telemetry.metrics().store_available(true);
                                    env = s.with_session(env, view);
                                }
                                SessionState::Absent => {}
                            }
                            origin_id = Some(id);
                            checked.state
                        }
                    }
                }
            }
        } else {
            SessionState::Absent
        };
        let mut extra = HeaderMap::new();
        if duplicate {
            clear_session_cookie(&mut extra);
        }
        let with_extra = |mut resp: Response<Bytes>| {
            for v in extra.get_all(header::SET_COOKIE) {
                resp.headers_mut().append(header::SET_COOKIE, v.clone());
            }
            resp
        };
        let respond = |resp| Admission::Respond(with_extra(resp));
        // A store round trip can cross the session expiry or max_auth_age boundary.
        // Use the policy decision time for assertion issuance as well.
        let now = UnixTime::now();
        match s.core.decide(route, meta, &state, now) {
            Decision::Forward {
                assert_for: None, ..
            } => {
                // A preflight on a browser route carries no identity: `client_ip` only.
                if !browser
                    && let Err(reached) = s
                        .check_limits(
                            &[LimitKey::Total],
                            |_| Caller::Everyone,
                            (route, &r.id),
                            meta,
                            &mut slots,
                        )
                        .await
                {
                    return Admission::Limited(with_extra(s.limited(reached, meta, &head.headers)));
                }
                Admission::Forward {
                    assertion: None,
                    recheck: None,
                    session_key: None,
                    extra_response_headers: extra,
                    hold: hold(slots),
                }
            }
            Decision::Forward {
                assert_for: Some(app_id),
                ..
            } => {
                let (SessionState::Valid(view), Some(origin_id)) = (&state, origin_id) else {
                    return respond(s.internal("gate.session_state", meta, head));
                };
                let caller = |key| match key {
                    LimitKey::User => Caller::from(&view.principal.sub),
                    LimitKey::ClientIp => meta.client_ip.into(),
                    LimitKey::Total => Caller::Everyone,
                };
                let keys = [LimitKey::User, LimitKey::Total];
                if let Err(reached) = s
                    .check_limits(&keys, caller, (route, &r.id), meta, &mut slots)
                    .await
                {
                    return Admission::Limited(with_extra(s.limited(reached, meta, &head.headers)));
                }
                let Some(app) = s
                    .core
                    .config()
                    .config()
                    .applications
                    .iter()
                    .find(|a| a.id == app_id)
                else {
                    return respond(s.internal("gate.application_missing", meta, head));
                };
                let assertion = match s.issuer.issue(app, view, now) {
                    Ok(a) => a,
                    Err(e) => {
                        let reason = match e {
                            JwtError::Oversize | JwtError::ClaimRejected(_) => "oversize",
                            _ => "signing_error",
                        };
                        s.telemetry.audit(
                            env.clone(),
                            Event::AssertionFailed {
                                application: app.id.clone(),
                                reason,
                            },
                        );
                        return respond(match e {
                            // The user's claims are too large: nothing is broken.
                            JwtError::Oversize | JwtError::ClaimRejected(_) => {
                                s.respond(PageCode::Error, meta, &head.headers)
                            }
                            _ => s.internal("gate.assertion_signing", meta, head),
                        });
                    }
                };
                if assertion.iat == now {
                    for claim in &assertion.omitted_claims {
                        s.telemetry.audit(
                            env.clone(),
                            Event::AssertionClaimOmitted {
                                application: app.id.clone(),
                                claim: claim.clone(),
                                reason: "oversize",
                            },
                        );
                    }
                }
                s.record_sid(&assertion.sid, &app.audience, view, now).await;
                let Ok(value) = HeaderValue::from_str(&assertion.compact) else {
                    return respond(s.internal("gate.assertion_header", meta, head));
                };
                let token = Recheck {
                    origin_id,
                    origin,
                    application: app.id.clone(),
                    started: Instant::now(),
                    envelope: env,
                    store_failures: AtomicU32::new(0),
                };
                Admission::Forward {
                    assertion: Some(AssertionHeader(value)),
                    recheck: Some(RecheckToken(Arc::new(token))),
                    session_key: Some(s.limit_key(&view.central)),
                    extra_response_headers: extra,
                    hold: hold(slots),
                }
            }
            Decision::SignIn { reauth, .. } => {
                let max_auth_age = r
                    .policy
                    .as_ref()
                    .and_then(|p| p.max_auth_age)
                    .filter(|_| reauth)
                    .map(|d| d.get().as_secs());
                match s
                    .auth
                    .sign_in(
                        meta,
                        head,
                        &meta.target.forwarded(),
                        reauth,
                        max_auth_age,
                        now,
                    )
                    .await
                {
                    Ok(h) => {
                        // abalone-oidc enforces the login-start limits (429).
                        if h.response.status() == StatusCode::TOO_MANY_REQUESTS {
                            s.telemetry.metrics().login_rate_limited();
                        }
                        s.check_handled(&h, head);
                        s.emit_handled(&env, &h);
                        respond(h.response)
                    }
                    Err(e) => {
                        s.store_failed(&env, "login", e);
                        respond(s.respond(PageCode::Unavailable, meta, &head.headers))
                    }
                }
            }
            Decision::Unauthenticated => {
                let response = if meta.wants_html_error() {
                    s.auth
                        .pages()
                        .authentication_required(head.headers.get(header::ACCEPT_LANGUAGE))
                } else {
                    json(StatusCode::UNAUTHORIZED, "authentication_required")
                };
                respond(unauthenticated(&meta.host, response))
            }
            Decision::Forbidden(Refusal::Policy(reason)) => {
                if let Some(app) = r.application.clone() {
                    s.telemetry.audit(
                        env,
                        Event::AccessDenied {
                            application: app,
                            policy_rule: policy_rule(reason).map(str::to_owned),
                            reason,
                        },
                    );
                }
                respond(s.respond(PageCode::AccessDenied, meta, &head.headers))
            }
            Decision::Forbidden(Refusal::OriginRefused | Refusal::ServiceWorker)
                if meta.wants_html_error() && !meta.is_navigation() =>
            {
                respond(s.respond(PageCode::AccessDenied, meta, &head.headers))
            }
            Decision::Forbidden(Refusal::OriginRefused) => {
                respond(json(StatusCode::FORBIDDEN, "origin_refused"))
            }
            Decision::Forbidden(Refusal::ServiceWorker) => {
                respond(json(StatusCode::FORBIDDEN, "service_worker_refused"))
            }
            Decision::Unavailable => respond(s.respond(PageCode::Unavailable, meta, &head.headers)),
            Decision::Internal => respond(s.internal("gate.decision", meta, head)),
        }
    }

    async fn recheck(&self, token: &RecheckToken) -> bool {
        let s = &*self.0;
        let Some(t) = token.0.downcast_ref::<Recheck>() else {
            return false;
        };
        let now = UnixTime::now();
        let checked = s.sessions.check_request(&t.origin_id, &t.origin, now).await;
        if checked.integrity_failure {
            s.store_failed(&t.envelope, "session_read", StoreError::Integrity);
        }
        let reason = match checked.state {
            SessionState::Valid(view) if UnixTime::now() >= view.absolute_expiry => {
                "session_expired"
            }
            SessionState::Valid(_) => {
                t.store_failures.store(0, Ordering::Relaxed);
                s.telemetry.metrics().store_available(true);
                return true;
            }
            // A store outage is not a revocation, but it hides one: the connection
            // survives one failed re-check and closes on the second in a row (owner
            // decision 2026-12-10).
            SessionState::StoreUnavailable => {
                s.store_failed(&t.envelope, "session_read", StoreError::Connection);
                let failures = t
                    .store_failures
                    .fetch_add(1, Ordering::Relaxed)
                    .saturating_add(1);
                if failures < RECHECK_STORE_FAILURES {
                    return true;
                }
                "store_unavailable"
            }
            SessionState::Absent if checked.expired.is_some() => "session_expired",
            SessionState::Absent => "session_revoked",
        };
        s.connection_closed(t, reason);
        false
    }

    fn recheck_overdue(&self, token: &RecheckToken) -> bool {
        let s = &*self.0;
        let Some(t) = token.0.downcast_ref::<Recheck>() else {
            return false;
        };
        // The store has not answered for a whole interval: that re-check failed, and so
        // does the one due now, which cannot be answered either. Two in a row close the
        // connection (configuration.md §2.4), whatever the count was.
        s.store_failed(&t.envelope, "session_read", StoreError::Timeout);
        t.store_failures
            .store(RECHECK_STORE_FAILURES, Ordering::Relaxed);
        s.connection_closed(t, "store_unavailable");
        false
    }

    fn render(&self, error: ProxyError, meta: Option<&RequestMeta>) -> Response<Bytes> {
        let code = match error {
            ProxyError::BadRequest => Some(PageCode::BadRequest),
            ProxyError::NotFound => Some(PageCode::NotFound),
            ProxyError::Internal => Some(PageCode::Error),
            ProxyError::SessionUpgradeLimit => Some(PageCode::TooManyRequests),
            _ => None,
        };
        match (code, meta) {
            (Some(code), Some(meta)) if meta.wants_html_error() => {
                let mut r = self.0.auth.pages().error_page(code, meta, None);
                r.headers_mut().insert(
                    header::X_CONTENT_TYPE_OPTIONS,
                    HeaderValue::from_static("nosniff"),
                );
                r
            }
            _ => plain_response(error),
        }
    }
}

/// The slots of an admitted request, for the proxy to keep until the request ends.
fn hold(slots: Vec<Slot>) -> Option<RequestHold> {
    (!slots.is_empty()).then(|| RequestHold(Box::new(slots)))
}
