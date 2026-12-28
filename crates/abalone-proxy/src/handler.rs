//! The per-request pipeline on the public listener (routing.md, "Processing order").

use std::cell::Cell;
use std::net::SocketAddr;
use std::panic::Location;
use std::sync::Arc;
use std::time::Duration;

use abalone_core::canon::{self, CanonError, CanonicalHost, CanonicalTarget, HostInput};
use abalone_core::config::Mode;
use abalone_core::policy::{FetchMetadata, OriginHeader, RequestMeta, RouteSelection};
use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::uri::{Authority, Scheme};
use http::{Method, Request, Response, StatusCode, Uri, Version};
use http_body::Body as _;
use http_body_util::{BodyExt, Limited};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::body::{self, Bound, CloseSignal, Counted, RequestBody, ResponseBody, TrailerFilter};
use crate::conn::{ConnState, Tunnel};
use crate::hygiene::{self, NameRule};
use crate::observe::{
    CloseReason, Completion, LongLivedKind, LongLivedSummary, Outcome, Reason, RequestId,
};
use crate::report::{ClientBody, Ctx, Tracker};
use crate::server::{Inner, Phase};
use crate::settings::RouteRt;
use crate::upgrade;
use crate::upstream::{AddressRefused, BoxError, ProxyBody};
use crate::watchdog;
use crate::{Admission, Endpoints, Gate, MAX_ENDPOINT_BODY, ProxyError, RecheckToken};

const ASSERTION: HeaderName = HeaderName::from_static("abalone-assertion");
const X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");
const TRACEPARENT: HeaderName = HeaderName::from_static("traceparent");
const XFF: HeaderName = HeaderName::from_static("x-forwarded-for");
const XFP: HeaderName = HeaderName::from_static("x-forwarded-proto");
const XFH: HeaderName = HeaderName::from_static("x-forwarded-host");

tokio::task_local! {
    /// The request whose pipeline is running, for [`current_request`].
    static REQUEST: Cell<Option<RequestId>>;
}

/// The public listener's request that the current task is deciding or forwarding, up to its
/// response head. For the panic hook.
#[must_use]
pub fn current_request() -> Option<RequestId> {
    REQUEST.try_with(Cell::get).ok().flatten()
}

/// How long Abalone waits for the body of a request to its own endpoints.
const ENDPOINT_BODY_TIMEOUT: Duration = Duration::from_secs(30);

/// The client stream must be reset without a response (`max_body` or
/// `body_read_timeout` broken after forwarding began, configuration.md §2.11).
#[derive(Debug, thiserror::Error)]
#[error("request stream reset")]
pub(crate) struct Reset;

/// Handles one request. `Err` resets the stream (HTTP/1.1: closes the connection
/// without a response; HTTP/2: `RST_STREAM`). The request's summary is reported when the
/// response body ends, the upgraded connection closes or the stream is reset.
pub(crate) async fn handle<G: Gate, E: Endpoints>(
    inner: Arc<Inner<G, E>>,
    req: Request<Incoming>,
    peer: SocketAddr,
    conn: Arc<ConnState>,
) -> Result<Response<ClientBody>, Reset> {
    let active = conn.request_started();
    let started = Instant::now();
    let method = req.method().clone();
    let is_h1 = req.version() != Version::HTTP_2;
    // A WebSocket upgrade request: an edge may take it for granted and start tunnelling.
    let wants_upgrade = is_h1
        && req.headers().get_all(header::UPGRADE).iter().any(|v| {
            v.to_str().is_ok_and(|v| {
                v.split(',')
                    .any(|t| t.trim().eq_ignore_ascii_case("websocket"))
            })
        });
    let mut tracker = Tracker::new(Arc::clone(&inner.observer), &conn, method.clone(), started);
    let pipeline = pipeline(&inner, req, peer, started, &mut tracker.ctx);
    match REQUEST.scope(Cell::new(None), pipeline).await {
        Ok(mut resp) => {
            let status = resp.status();
            // An HTTP/1.1 connection that must not carry another request: after a 505, and
            // after a refused `CONNECT` or WebSocket upgrade, whose client (or an edge that took the
            // upgrade for granted) may already be sending tunnel bytes (routing.md §1.1).
            if is_h1
                && (status == StatusCode::HTTP_VERSION_NOT_SUPPORTED
                    || method == Method::CONNECT
                    || (wants_upgrade && status != StatusCode::SWITCHING_PROTOCOLS))
            {
                resp.headers_mut()
                    .insert(header::CONNECTION, HeaderValue::from_static("close"));
            }
            tracker.head(status.as_u16());
            let bodiless = method == Method::HEAD
                || status == StatusCode::NO_CONTENT
                || status == StatusCode::NOT_MODIFIED
                || status.is_informational();
            // The response's bound, armed where the task that sends the response polls it
            // whether or not hyper polls the body (watchdog.rs; Codex reviews CX-F2-01,
            // CX-FN-02).
            let bound = tracker.ctx.bound.take().filter(|_| !bodiless);
            let armed = bound.and_then(|b| {
                let watch = if is_h1 {
                    Some(Arc::clone(conn.watch()))
                } else {
                    watchdog::stream_watch()
                };
                watch.map(|w| w.arm(b))
            });
            let tracker = match tracker.ctx.tunnel.take() {
                // Reported by the tunnel when it closes.
                Some(plan) => {
                    conn.set_tunnel(plan(tracker));
                    None
                }
                None => Some(tracker),
            };
            Ok(resp.map(|b| ClientBody::new(b, tracker, bodiless, armed, Some(active))))
        }
        Err(Reset) => {
            tracker.abort(0);
            drop(active);
            Err(Reset)
        }
    }
}

fn bytes_response(resp: Response<Bytes>) -> Response<ProxyBody> {
    resp.map(body::full)
}

impl<G: Gate, E: Endpoints> Inner<G, E> {
    fn render(
        &self,
        ctx: &mut Ctx,
        outcome: Outcome,
        error: ProxyError,
        meta: Option<&RequestMeta>,
    ) -> Response<ProxyBody> {
        ctx.outcome = outcome;
        bytes_response(self.gate.render(error, meta))
    }

    /// Fails closed with 500 where a request never should: a bug, reported with the
    /// caller's source position.
    #[track_caller]
    fn internal(
        &self,
        ctx: &mut Ctx,
        code: &'static str,
        meta: Option<&RequestMeta>,
    ) -> Response<ProxyBody> {
        self.observer
            .internal_error(ctx.request_id.as_ref(), code, Location::caller());
        self.render(ctx, Outcome::Internal, ProxyError::Internal, meta)
    }
}

async fn pipeline<G: Gate, E: Endpoints>(
    inner: &Arc<Inner<G, E>>,
    mut req: Request<Incoming>,
    peer: SocketAddr,
    started: Instant,
    ctx: &mut Ctx,
) -> Result<Response<ProxyBody>, Reset> {
    // The request ID exists from the start, so the gate's and the endpoints' audit events
    // carry it (audit-events.md §2): it travels in the request extensions.
    let Some(request_id) = RequestId::generate() else {
        return Ok(inner.internal(ctx, "proxy.request_id", None));
    };
    ctx.request_id = Some(request_id);
    let _ = REQUEST.try_with(|r| r.set(Some(request_id)));
    req.extensions_mut().insert(request_id);

    // 1. Framing and limits that hyper leaves to us.
    let version = req.version();
    if version != Version::HTTP_11 && version != Version::HTTP_2 {
        return Ok(inner.render(
            ctx,
            Outcome::VersionNotSupported,
            ProxyError::VersionNotSupported,
            None,
        ));
    }
    // `CONNECT` is never supported (routing.md §1.1). HTTP/2 extended `CONNECT` (RFC 8441)
    // never gets here: `SETTINGS_ENABLE_CONNECT_PROTOCOL` is not advertised, so h2 resets
    // a stream carrying `:protocol`.
    if *req.method() == Method::CONNECT {
        return Ok(inner.render(ctx, Outcome::BadRequest, ProxyError::BadRequest, None));
    }
    if !is_allowed_method(req.method()) {
        return Ok(inner.render(
            ctx,
            Outcome::MethodNotAllowed,
            ProxyError::MethodNotAllowed,
            None,
        ));
    }
    if req.headers().len() > inner.limits.max_headers {
        return Ok(inner.render(ctx, Outcome::TooLarge, ProxyError::HeadersTooLarge, None));
    }
    if version == Version::HTTP_2 && req.headers().contains_key(header::TRANSFER_ENCODING) {
        return Ok(inner.render(ctx, Outcome::BadRequest, ProxyError::BadRequest, None));
    }
    // A repeated or layered transfer coding (`chunked` twice, `identity, chunked`): hyper
    // would decode it once; RFC 9112 forbids applying chunked twice, and an edge may read
    // it differently (§6.2 step 1).
    if hygiene::transfer_coding_count(req.headers()) > 1 {
        return Ok(inner.render(ctx, Outcome::BadRequest, ProxyError::BadRequest, None));
    }
    // `Expect` (§5.3): only `100-continue` is supported. Abalone answers it itself: hyper
    // sends `100 Continue` when the body is first read, which is when forwarding starts,
    // after the route, session, origin and policy decisions. It is never forwarded
    // (§6.2 step 2).
    if !expectation_supported(req.headers()) {
        return Ok(inner.render(
            ctx,
            Outcome::BadRequest,
            ProxyError::ExpectationFailed,
            None,
        ));
    }
    // §6.1: names with `_` are dropped before routing and before the gate sees the
    // request; an upstream with `allow_underscore_headers` gets them back in step 7.
    let underscored = hygiene::take_underscore_headers(req.headers_mut());
    if !underscored.is_empty() {
        ctx.reasons.push(Reason::HeaderDropped);
    }

    // 2. Canonicalisation (routing.md §1).
    let host = match canonical_host(&req, inner.external_port) {
        Ok(h) => h,
        Err(_) => return Ok(inner.render(ctx, Outcome::BadRequest, ProxyError::BadRequest, None)),
    };
    let raw_target = req.uri().path_and_query().map_or("", |p| p.as_str());
    let target = match canon::canonical_target(raw_target.as_bytes(), inner.limits.max_uri_bytes) {
        Ok(t) => t,
        Err(CanonError::UriTooLong) => {
            return Ok(inner.render(ctx, Outcome::TooLarge, ProxyError::UriTooLong, None));
        }
        Err(CanonError::BadRequest) => {
            return Ok(inner.render(ctx, Outcome::BadRequest, ProxyError::BadRequest, None));
        }
    };

    // 3. Client address and scheme (§7).
    let Ok(client_ip) = inner.trust.client_address(peer.ip(), req.headers()) else {
        return Ok(inner.render(ctx, Outcome::BadRequest, ProxyError::BadRequest, None));
    };

    let host_name = match host {
        CanonicalHost::Name(n) => n,
        // IP literal or another port: same 404 as an unknown path (§2).
        CanonicalHost::NoRoute => String::new(),
    };
    let mut meta = request_meta(&req, host_name, target, client_ip);
    if meta.host.is_empty() {
        return Ok(inner.render(ctx, Outcome::NoRoute, ProxyError::NotFound, Some(&meta)));
    }

    // 4–5. Reserved paths, route matching and stability.
    let route = match inner.core.select_route(&meta.host, &meta.target) {
        RouteSelection::Reserved => return endpoint(inner, req, meta, ctx).await,
        RouteSelection::NoRoute => {
            return Ok(inner.render(ctx, Outcome::NoRoute, ProxyError::NotFound, Some(&meta)));
        }
        RouteSelection::Unstable(r) => {
            // Counted per route in `abalone_route_unstable_total{route}` (§3.1): the route
            // the request's own path selected. No canonical path: nothing was routed.
            ctx.route = inner.core.table().get(r).map(|e| e.id.clone());
            return Ok(inner.render(
                ctx,
                Outcome::RouteUnstable,
                ProxyError::BadRequest,
                Some(&meta),
            ));
        }
        RouteSelection::Route(r) => r,
    };
    let Some(rt) = inner.routes.get(route.0).and_then(Option::as_ref) else {
        return Ok(inner.internal(ctx, "proxy.route_missing", Some(&meta)));
    };
    ctx.route = Some(rt.id.clone());
    ctx.canonical_path = Some(meta.target.path.clone());
    let Some(up) = inner.upstreams.get(rt.upstream) else {
        return Ok(inner.internal(ctx, "proxy.upstream_missing", Some(&meta)));
    };
    ctx.upstream = Some(up.id.clone());
    if hygiene::connection_is_malicious(req.headers(), &rt.strip) {
        return Ok(inner.render(
            ctx,
            Outcome::BadRequest,
            ProxyError::BadRequest,
            Some(&meta),
        ));
    }
    meta.websocket_upgrade =
        rt.allow_upgrade && upgrade::is_websocket_request(req.method(), version, req.headers());
    let websocket = meta.websocket_upgrade;

    // 6. Mode handling, classification and origin checks: the gate.
    // The upgrade handle lives in the extensions: take it before `into_parts`.
    let client_upgrade = websocket.then(|| hyper::upgrade::on(&mut req));
    let (mut parts, incoming) = req.into_parts();
    // Re-checks of a long-lived response are due every interval from here
    // (configuration.md §2.4): the gate reads the session after this instant.
    let admitted = Instant::now();
    let admission = inner.gate.admit(route, &meta, &parts).await;
    let (assertion, recheck, session_key, extra) = match admission {
        Admission::Respond(resp) => {
            ctx.outcome = Outcome::Gate;
            return Ok(bytes_response(resp));
        }
        Admission::Limited(resp) => {
            ctx.outcome = Outcome::RequestLimited;
            return Ok(bytes_response(resp));
        }
        Admission::Forward {
            assertion,
            recheck,
            session_key,
            extra_response_headers,
            hold,
        } => {
            ctx.hold = hold;
            (assertion, recheck, session_key, extra_response_headers)
        }
    };
    if assertion.is_some() && (rt.mode != Mode::Browser || up.allow_plaintext) {
        // Only `browser` routes carry an assertion (§6.2 step 11), and validation keeps
        // them off plaintext upstreams (rule 8): a bug, fail closed.
        return Ok(inner.internal(ctx, "proxy.assertion_misplaced", Some(&meta)));
    }

    // Limits known before forwarding.
    let hint = incoming.size_hint();
    if hint.lower() > rt.max_body || hint.exact().is_some_and(|n| n > rt.max_body) {
        return Ok(inner.render(
            ctx,
            Outcome::TooLarge,
            ProxyError::PayloadTooLarge,
            Some(&meta),
        ));
    }
    let slot = if websocket {
        match rt.upgrades.acquire(session_key) {
            Ok(s) => Some(s),
            // The counter's lock is poisoned: an earlier panic.
            Err(ProxyError::Internal) => {
                return Ok(inner.internal(ctx, "proxy.upgrade_counter", Some(&meta)));
            }
            Err(e) => return Ok(inner.render(ctx, Outcome::UpgradeLimit, e, Some(&meta))),
        }
    } else {
        None
    };
    // 7. Request header hygiene (§6.2), assertion injection, forwarding.
    let had_authorization = parts.headers.contains_key(header::AUTHORIZATION);
    let te_trailers = hygiene::te_trailers(&parts.headers);
    let ws_key = parts.headers.get(header::SEC_WEBSOCKET_KEY).cloned();
    let nominated = hygiene::connection_tokens(&parts.headers);
    let h = &mut parts.headers;
    hygiene::strip_hop_by_hop(h);
    hygiene::remove_matching(h, &inner.builtin_rules);
    hygiene::remove_matching(h, &rt.strip);
    hygiene::filter_request_cookies(h);
    let request_trailers: TrailerFilter = if rt.trailers {
        let rules: Vec<NameRule> = inner
            .builtin_rules
            .iter()
            .chain(&rt.strip)
            .cloned()
            .collect();
        let filter = move |t: &mut HeaderMap| hygiene::request_trailer_hygiene(t, &rules);
        hygiene::filter_trailer_declaration(h, &filter);
        Some(Box::new(filter))
    } else {
        h.remove(header::TRAILER);
        None
    };
    if rt.allow_underscore_headers && !underscored.is_empty() {
        let mut dropped = false;
        for (name, value) in underscored {
            let denied = hygiene::dashed_name_denied(name.as_str(), &inner.builtin_rules)
                || hygiene::dashed_name_denied(name.as_str(), &rt.strip)
                || nominated
                    .iter()
                    .any(|t| t.as_slice() == name.as_str().as_bytes());
            if denied {
                dropped = true;
            } else {
                h.append(name, value);
            }
        }
        if !dropped {
            ctx.reasons.retain(|r| *r != Reason::HeaderDropped);
        }
    }
    if !rt.forward_authorization {
        h.remove(header::AUTHORIZATION);
    }
    if let Some(tp) = inner.observer.traceparent(&request_id) {
        h.insert(TRACEPARENT, tp);
    }
    let set = |h: &mut HeaderMap, name: HeaderName, value: &str| {
        if let Ok(v) = HeaderValue::from_str(value) {
            h.insert(name, v);
        }
    };
    set(h, X_REQUEST_ID, &request_id.hex());
    set(h, XFF, &client_ip.to_string());
    set(h, XFP, inner.external_scheme);
    set(h, XFH, &meta.host);
    let authority = if rt.preserve_host {
        match meta.host.parse::<Authority>() {
            Ok(a) => a,
            Err(_) => {
                return Ok(inner.internal(ctx, "proxy.authority", Some(&meta)));
            }
        }
    } else {
        up.authority.clone()
    };
    if up.http2 && !websocket {
        // `:authority` carries the host (§6.2 step 10). A WebSocket goes over HTTP/1.1 even
        // to an `http2` upstream, so it needs the `Host` line below.
        if te_trailers {
            h.insert(header::TE, HeaderValue::from_static("trailers"));
        }
    } else {
        set(h, header::HOST, authority.as_str());
    }
    if websocket {
        h.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        h.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    }
    if let Some(a) = assertion {
        h.insert(ASSERTION, a.0);
    }
    let Ok(uri) = Uri::builder()
        .scheme(up.scheme.clone())
        .authority(authority)
        .path_and_query(meta.target.forwarded())
        .build()
    else {
        return Ok(inner.internal(ctx, "proxy.upstream_uri", Some(&meta)));
    };
    parts.uri = uri;
    parts.version = if up.http2 && !websocket {
        Version::HTTP_2
    } else {
        Version::HTTP_11
    };
    parts.extensions = http::Extensions::new();

    let progress = Arc::clone(&ctx.progress);
    let body: ProxyBody = if websocket {
        body::empty()
    } else {
        RequestBody::new(
            incoming,
            rt.max_body,
            rt.body_read_timeout,
            Arc::clone(&progress),
            request_trailers,
        )
        .boxed_unsync()
    };
    let upstream_req = Request::from_parts(parts, body);
    let deadline = started.checked_add(rt.request_timeout).unwrap_or(started);
    let wait = up
        .response_header_timeout
        .min(deadline.saturating_duration_since(Instant::now()));
    let sent = async {
        if websocket {
            up.send_dedicated(upstream_req).await
        } else {
            up.send(upstream_req).await
        }
    };
    // Re-checks are due from admission, also while the request waits for its response
    // head (configuration.md §2.4; Codex review CX-F2-01): one that closes then ends the
    // request, without a response. They start only if the head is still awaited when the
    // first is due, so a request answered sooner costs no timer more than before.
    let mut schedule = recheck.map(|t| recheck_schedule(inner, t, admitted, rt.recheck_interval));
    let mut sent = std::pin::pin!(sent);
    let head_due = Instant::now().checked_add(wait);
    let first_due = admitted.checked_add(rt.recheck_interval);
    let head = match (schedule.as_mut(), first_due.zip(head_due)) {
        (Some(s), Some((first, head))) if first < head => {
            match tokio::time::timeout_at(first, sent.as_mut()).await {
                Ok(r) => Ok(r),
                Err(_) => tokio::select! {
                    biased;
                    r = tokio::time::timeout_at(head, sent) => r,
                    () = s.as_mut() => {
                        progress.end_response(CloseReason::Recheck);
                        ctx.outcome = Outcome::Forwarded;
                        return Err(Reset);
                    }
                },
            }
        }
        _ => tokio::time::timeout(wait, sent).await,
    };
    let mut resp = match head {
        Ok(Ok(resp)) => resp,
        Ok(Err(_)) | Err(_) if progress.cut().is_some() => {
            ctx.outcome = Outcome::BodyAborted;
            return Err(Reset);
        }
        Ok(Err(e)) => {
            if let Some(refused) = AddressRefused::find(&e) {
                inner
                    .observer
                    .upstream_address_refused(&up.id, refused.address);
            }
            return Ok(inner.render(
                ctx,
                Outcome::UpstreamError,
                ProxyError::BadGateway,
                Some(&meta),
            ));
        }
        Err(_) => {
            return Ok(inner.render(
                ctx,
                Outcome::UpstreamTimeout,
                ProxyError::GatewayTimeout,
                Some(&meta),
            ));
        }
    };

    // 8. Response (§6.3, §6.4).
    let switching = resp.status() == StatusCode::SWITCHING_PROTOCOLS;
    if switching {
        let accepted = websocket
            && ws_key.as_ref().is_some_and(|k| {
                upgrade::upstream_accepted(resp.status(), resp.headers(), k.as_bytes())
            });
        if !accepted {
            // A 101 that is not a verified WebSocket handshake would leave a raw
            // connection behind routing and hygiene: 502, and both connections close.
            let mut r = inner.render(
                ctx,
                Outcome::UpstreamError,
                ProxyError::BadGateway,
                Some(&meta),
            );
            r.headers_mut()
                .insert(header::CONNECTION, HeaderValue::from_static("close"));
            return Ok(r);
        }
    }
    let upstream_upgrade = switching.then(|| hyper::upgrade::on(&mut resp));
    let (mut rparts, rbody) = resp.into_parts();
    hygiene::response_hygiene(&mut rparts.headers, switching);
    // Before the downstream version reset, after stripping Connection nominees.
    if inner.core.config().config().proxy.response_via {
        let via = match rparts.version {
            Version::HTTP_10 => Some("1.0 Abalone"),
            Version::HTTP_11 => Some("1.1 Abalone"),
            Version::HTTP_2 => Some("2 Abalone"),
            _ => None,
        };
        if let Some(value) = via
            && rparts
                .headers
                .try_append(header::VIA, HeaderValue::from_static(value))
                .is_err()
        {
            return Ok(inner.internal(ctx, "proxy.via_header", Some(&meta)));
        }
    }
    hygiene::filter_clear_site_data(&mut rparts.headers, rt.allow_clear_site_data);
    let response_trailers = || -> TrailerFilter {
        rt.trailers
            .then(|| -> Box<dyn Fn(&mut HeaderMap) + Send + Sync> {
                Box::new(hygiene::response_trailer_hygiene)
            })
    };
    if rt.trailers {
        hygiene::filter_trailer_declaration(&mut rparts.headers, hygiene::response_trailer_hygiene);
    } else {
        rparts.headers.remove(header::TRAILER);
    }
    // Replace all upstream occurrences after stripping Connection nominees, but
    // keep the cache rewrite authoritative even for a configured Cache-Control.
    for (name, value) in &rt.response_headers {
        if rparts
            .headers
            .try_insert(name.clone(), value.clone())
            .is_err()
        {
            return Ok(inner.internal(ctx, "proxy.response_header", Some(&meta)));
        }
    }
    let cache_rewrite = !rt.cache_upstream
        && (rt.mode == Mode::Browser || (rt.mode == Mode::UpstreamAuth && had_authorization));
    if cache_rewrite {
        hygiene::rewrite_cache_headers(&mut rparts.headers);
    }
    for (name, value) in &extra {
        rparts.headers.append(name.clone(), value.clone());
    }
    rparts.version = Version::default();
    ctx.outcome = Outcome::Forwarded;

    if let (Some(client), Some(upstream)) = (client_upgrade, upstream_upgrade) {
        // `max_concurrent_upgrades` counts the open tunnel, so the gate stops counting the
        // request. Only here, after a verified 101: upgrade headers alone must not free it.
        ctx.hold = None;
        let close = close_signal(inner, schedule, rt, admitted);
        let idle = inner.limits.idle_timeout;
        let observer = Arc::clone(&inner.observer);
        let route_id = rt.id.clone();
        // Run by the connection task once hyper hands the socket over (RT-05); the
        // request's summary is reported when the tunnel closes.
        ctx.tunnel = Some(Box::new(move |mut tracker: Tracker| -> Tunnel {
            Box::pin(async move {
                let opened = Instant::now();
                let (reason, completion, forward, backward) = match (client.await, upstream.await) {
                    (Ok(c), Ok(u)) => {
                        let end =
                            upgrade::tunnel(TokioIo::new(c), TokioIo::new(u), idle, close).await;
                        (
                            end.reason,
                            end.reason.completion(),
                            end.forward,
                            end.backward,
                        )
                    }
                    (Err(_), _) => (CloseReason::Peer, Completion::ClientAbort, 0, 0),
                    (Ok(_), Err(_)) => (CloseReason::Peer, Completion::UpstreamAbort, 0, 0),
                };
                drop(slot);
                observer.long_lived_closed(&LongLivedSummary {
                    request_id: Some(request_id),
                    route: route_id,
                    kind: LongLivedKind::WebSocket,
                    reason,
                    duration: opened.elapsed(),
                });
                tracker.report(completion, backward, forward);
            })
        }));
        return Ok(Response::from_parts(rparts, body::empty()));
    }
    drop(slot);

    let streaming = is_event_stream(&rparts.headers)
        || (rt.streaming && !rparts.headers.contains_key(header::CONTENT_LENGTH));
    // Shared with the watch of the task that sends the response ([`handle`]).
    let (bound, idle, on_end) = if streaming {
        let observer = Arc::clone(&inner.observer);
        let route_id = rt.id.clone();
        let opened = Instant::now();
        let on_end: body::OnEnd = Box::new(move |reason| {
            observer.long_lived_closed(&LongLivedSummary {
                request_id: Some(request_id),
                route: route_id,
                kind: LongLivedKind::Streaming,
                reason,
                duration: opened.elapsed(),
            });
        });
        let close = close_signal(inner, schedule, rt, admitted);
        (
            Bound::close(close, progress),
            Some(inner.limits.idle_timeout),
            Some(on_end),
        )
    } else {
        (Bound::deadline(deadline, progress), None, None)
    };
    ctx.bound = Some(Arc::clone(&bound));
    let body = ResponseBody::new(rbody, bound, idle, on_end, response_trailers()).boxed_unsync();
    Ok(Response::from_parts(rparts, body))
}

/// A request's re-checks, due from its admission ([`recheck_on_schedule`]); completes
/// when one closes the connection.
type Schedule = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

fn recheck_schedule<G: Gate, E: Endpoints>(
    inner: &Arc<Inner<G, E>>,
    token: RecheckToken,
    admitted: Instant,
    interval: Duration,
) -> Schedule {
    let gate = Arc::clone(&inner.gate);
    Box::pin(async move { recheck_on_schedule(gate.as_ref(), &token, admitted, interval).await })
}

/// Ends a long-lived stream: re-check failure (`schedule`, running since admission),
/// `stream_max_duration` from admission, or shutdown. `admitted` is when the gate was asked
/// to admit the request (its session read).
fn close_signal<G: Gate, E: Endpoints>(
    inner: &Arc<Inner<G, E>>,
    schedule: Option<Schedule>,
    rt: &RouteRt,
    admitted: Instant,
) -> CloseSignal {
    let max = admitted.checked_add(rt.stream_max_duration);
    let mut phase: watch::Receiver<Phase> = inner.phase.subscribe();
    Box::pin(async move {
        let recheck = async {
            match schedule {
                Some(s) => s.await,
                None => std::future::pending::<()>().await,
            }
        };
        let max_duration = async {
            match max {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending::<()>().await,
            }
        };
        let shutdown = async {
            loop {
                if *phase.borrow_and_update() == Phase::Closing {
                    return;
                }
                if phase.changed().await.is_err() {
                    std::future::pending::<()>().await;
                }
            }
        };
        tokio::select! {
            () = recheck => CloseReason::Recheck,
            () = max_duration => CloseReason::MaxDuration,
            () = shutdown => CloseReason::Shutdown,
        }
    })
}

/// Re-checks `token` until a re-check closes the connection (configuration.md §2.4).
/// Re-checks are due at fixed times, not one interval after the previous one answered,
/// so neither store latency nor a late response head can stretch the schedule: the first
/// one interval after `admitted`, then every `interval`. The schedule runs from
/// admission, also while the request waits for its response head (Codex review
/// CX-F2-01). Each has until the next is due; one still waiting for the store then is
/// dropped and [`Gate::recheck_overdue`] decides. Counted from the due time of the last
/// re-check that found the session valid (or from admission), a store outage therefore
/// closes the connection two intervals later, plus however long the store takes to fail
/// the re-check due then (at most one more interval).
async fn recheck_on_schedule<G: Gate>(
    gate: &G,
    token: &RecheckToken,
    admitted: Instant,
    interval: Duration,
) {
    let mut due = admitted.checked_add(interval).unwrap_or(admitted);
    loop {
        tokio::time::sleep_until(due).await;
        // An instant the clock cannot represent closes the connection; not reachable, as
        // `recheck_interval` is at most 10 minutes (configuration.md §2.11).
        let Some(next) = due.checked_add(interval) else {
            return;
        };
        let open = match tokio::time::timeout_at(next, gate.recheck(token)).await {
            Ok(open) => open,
            Err(_) => gate.recheck_overdue(token),
        };
        if !open {
            return;
        }
        due = next;
    }
}

/// `Content-Type: text/event-stream` (configuration.md §2.11 `stream_max_duration`).
fn is_event_stream(headers: &HeaderMap) -> bool {
    headers.get(header::CONTENT_TYPE).is_some_and(|v| {
        v.as_bytes()
            .split(|&b| b == b';')
            .next()
            .unwrap_or_default()
            .trim_ascii()
            .eq_ignore_ascii_case(b"text/event-stream")
    })
}

/// No `Expect` field, or exactly one whose value is `100-continue` (RFC 9110 §10.1.1,
/// routing.md §5.3). A list, a repeated field or any other expectation gets 417.
fn expectation_supported(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(header::EXPECT).iter();
    match (values.next(), values.next()) {
        (None, _) => true,
        (Some(v), None) => v
            .as_bytes()
            .trim_ascii()
            .eq_ignore_ascii_case(b"100-continue"),
        (Some(_), Some(_)) => false,
    }
}

fn is_allowed_method(m: &Method) -> bool {
    [
        Method::GET,
        Method::HEAD,
        Method::POST,
        Method::PUT,
        Method::PATCH,
        Method::DELETE,
        Method::OPTIONS,
    ]
    .contains(m)
}

/// §1.2 with the transport's inputs: HTTP/1.1 `Host` and absolute-form authority, or
/// HTTP/2 `:authority` and any `Host` header.
fn canonical_host<B>(req: &Request<B>, external_port: u16) -> Result<CanonicalHost, CanonError> {
    let hosts: Vec<&[u8]> = req
        .headers()
        .get_all(header::HOST)
        .iter()
        .map(HeaderValue::as_bytes)
        .collect();
    let is_http2 = req.version() == Version::HTTP_2;
    let authority = req.uri().authority().map(|a| a.as_str().as_bytes());
    if !is_http2
        && let Some(scheme) = req.uri().scheme()
        && *scheme != Scheme::HTTP
        && *scheme != Scheme::HTTPS
    {
        return Err(CanonError::BadRequest);
    }
    canon::canonical_host(&HostInput {
        host_headers: &hosts,
        authority: if is_http2 { authority } else { None },
        absolute_form_authority: if is_http2 { None } else { authority },
        is_http2,
        external_port,
    })
}

// Only a missing field may use the non-browser fallback. An empty string
// matches none of the accepted Fetch Metadata tokens, including at logout.
fn fetch_token(headers: &HeaderMap, name: &str) -> Option<String> {
    let mut values = headers.get_all(name).iter();
    let first = values.next()?;
    if values.next().is_some() {
        return Some(String::new());
    }
    Some(
        first
            .to_str()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase(),
    )
}

/// Only an explicit HTML preference opts non-navigation requests into pages.
/// A generic */* retains the default, as used by many API clients.
fn accept_preferences(headers: &HeaderMap) -> (bool, Option<bool>) {
    let mut html = None;
    let mut json = None;
    let mut application = None;
    let mut any = None;
    for line in headers.get_all(header::ACCEPT) {
        for item in hygiene::split_list(line.as_bytes()) {
            let mut parts = item.split(|&b| b == b';');
            let media = parts.next().unwrap_or_default().trim_ascii();
            let slot = if media.eq_ignore_ascii_case(b"text/html") {
                &mut html
            } else if media.eq_ignore_ascii_case(b"application/json") {
                &mut json
            } else if media.eq_ignore_ascii_case(b"application/*") {
                &mut application
            } else if media == b"*/*" {
                &mut any
            } else {
                continue;
            };
            let q = parts
                .filter_map(|p| std::str::from_utf8(p).ok()?.split_once('='))
                .find(|(name, _)| name.trim().eq_ignore_ascii_case("q"))
                .map_or(1000, |(_, value)| {
                    abalone_core::policy::parse_q(value).unwrap_or(0)
                });
            *slot = Some(slot.unwrap_or(0).max(q));
        }
    }
    let errors = match html {
        Some(q) => Some(q > 0 && q >= json.or(application).or(any).unwrap_or(0)),
        None if json.is_some() || application.is_some() => Some(false),
        None => None,
    };
    // Preserve the pre-existing navigation rule regardless of q (routing §5.1).
    (html.is_some(), errors)
}

/// The policy core's view of the request (routing.md §5.1, §5.4).
fn request_meta<B>(
    req: &Request<B>,
    host: String,
    target: CanonicalTarget,
    client_ip: std::net::IpAddr,
) -> RequestMeta {
    let h = req.headers();
    let (accepts_html, html_errors) = accept_preferences(h);
    let mut origins = h.get_all(header::ORIGIN).iter();
    let origin = match (origins.next(), origins.next()) {
        (None, _) => OriginHeader::Absent,
        // Several `Origin` headers, a non-ASCII one or `null` never match.
        (Some(o), None) => match o.to_str() {
            Ok(s) if s.trim() != "null" => OriginHeader::Value(s.trim().to_owned()),
            _ => OriginHeader::Null,
        },
        (Some(_), Some(_)) => OriginHeader::Null,
    };
    RequestMeta {
        method: req.method().clone(),
        host,
        target,
        client_ip,
        fetch: FetchMetadata {
            mode: fetch_token(h, "sec-fetch-mode"),
            dest: fetch_token(h, "sec-fetch-dest"),
            site: fetch_token(h, "sec-fetch-site"),
            accepts_html,
            html_errors,
        },
        origin,
        websocket_upgrade: false,
        cors_preflight: *req.method() == Method::OPTIONS
            && h.contains_key(header::ACCESS_CONTROL_REQUEST_METHOD),
        service_worker_script: h
            .get_all("service-worker")
            .iter()
            .any(|v| v.as_bytes().trim_ascii().eq_ignore_ascii_case(b"script")),
    }
}

/// `/.abalone/…` (routing.md §4, endpoints.md): only on the auth origin's host and on
/// hosts with a `browser` route; 404 everywhere else.
async fn endpoint<G: Gate, E: Endpoints>(
    inner: &Arc<Inner<G, E>>,
    req: Request<Incoming>,
    meta: RequestMeta,
    ctx: &mut Ctx,
) -> Result<Response<ProxyBody>, Reset> {
    let serves = inner.auth_host.as_deref() == Some(meta.host.as_str())
        || inner.core.table().app_origin_provider(&meta.host).is_some();
    if !serves {
        return Ok(inner.render(ctx, Outcome::NoRoute, ProxyError::NotFound, Some(&meta)));
    }
    // The body (at most `MAX_ENDPOINT_BODY`) is read before the endpoint's own checks: an
    // `Expect: 100-continue` is answered here (routing.md §5.3).
    // Counted as it arrives, so a body refused or cut short still reports what was read.
    let (parts, body) = req.into_parts();
    let body = Counted::new(body, Arc::clone(&ctx.progress));
    let body = match read_endpoint_body(body).await {
        Ok(b) => b,
        Err(e) => return Ok(inner.render(ctx, Outcome::TooLarge, e, Some(&meta))),
    };
    ctx.outcome = Outcome::Endpoint;
    Ok(bytes_response(
        inner.endpoints.public(&meta, parts, body).await,
    ))
}

/// Reads at most [`MAX_ENDPOINT_BODY`] bytes (413 above, 400 on a read failure or
/// timeout).
pub(crate) async fn read_endpoint_body<B>(body: B) -> Result<Bytes, ProxyError>
where
    B: http_body::Body<Data = Bytes>,
    B::Error: Into<BoxError>,
{
    let max = u64::try_from(MAX_ENDPOINT_BODY).unwrap_or(u64::MAX);
    if body.size_hint().lower() > max {
        return Err(ProxyError::PayloadTooLarge);
    }
    match tokio::time::timeout(
        ENDPOINT_BODY_TIMEOUT,
        Limited::new(body, MAX_ENDPOINT_BODY).collect(),
    )
    .await
    {
        Ok(Ok(c)) => Ok(c.to_bytes()),
        Ok(Err(e)) if e.is::<http_body_util::LengthLimitError>() => {
            Err(ProxyError::PayloadTooLarge)
        }
        _ => Err(ProxyError::BadRequest),
    }
}
