//! The proxy's [`Endpoints`]: `/.abalone/…` on the public listener (endpoints.md §2–§3,
//! through [`AuthService::handle_public`], plus the JWKS) and the internal listener
//! (§6: health, readiness, metrics, JWKS, lookup API).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use abalone_core::config::PageCode;
use abalone_core::policy::{RequestMeta, SessionDigest, SessionState, SessionView, UnixTime};
use abalone_core::san::San;
use abalone_core::units::Id;
use abalone_jwt::lookup::lookup_served_on;
use abalone_jwt::lookup::{Channel, LookupRequest, LookupService};
use abalone_jwt::{JWKS_CACHE_CONTROL, JWKS_CONTENT_TYPE, jwks_served_on};
use abalone_oidc::endpoints::Event as OidcEvent;
use abalone_oidc::{HttpClient, cookies};
use abalone_proxy::Endpoints;
use abalone_proxy::observe::{InternalPeer, RequestId};
use abalone_session::{Backend, SessionId};
use abalone_telemetry::{Envelope, Event};
use bytes::Bytes;
use http::{HeaderValue, Method, Response, StatusCode, header};

use crate::gate::Shared;
use crate::internal_tls::{InternalTls, TlsPeer};
use crate::lookup_store::StoreLookup;
use crate::picture::Fetch;

/// The endpoints, public and internal.
pub struct AbaloneEndpoints<B: Backend, C: HttpClient, F: Fetch> {
    pub shared: Arc<Shared<B, C>>,
    pub lookup: LookupService<StoreLookup<B, F>>,
    /// The JWKS document, serialised once.
    pub jwks: Bytes,
    /// `[development] allow_insecure`.
    pub allow_insecure: bool,
    /// Set on SIGTERM: readiness answers 503 `draining`.
    pub draining: Arc<AtomicBool>,
    /// The internal TLS listener's client certificate verifiers, with
    /// `listeners.internal_tls`.
    pub internal_tls: Option<InternalTls>,
}

impl<B: Backend, C: HttpClient, F: Fetch> std::fmt::Debug for AbaloneEndpoints<B, C, F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AbaloneEndpoints")
    }
}

fn text(status: StatusCode, body: &'static str) -> Response<Bytes> {
    let mut r = Response::new(Bytes::from_static(body.as_bytes()));
    *r.status_mut() = status;
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    r
}

/// The JWKS response (identity-jwt.md §8.3).
fn jwks_response(jwks: &Bytes) -> Response<Bytes> {
    let mut r = Response::new(jwks.clone());
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(JWKS_CONTENT_TYPE),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(JWKS_CACHE_CONTROL),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    r
}

use abalone_jwt::lookup::bearer_audience;

/// The lookup error code of a response body, if any.
fn error_code(body: &[u8]) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(body).ok()?;
    v.get("error")?.as_str().map(str::to_owned)
}

impl<B: Backend, C: HttpClient, F: Fetch> AbaloneEndpoints<B, C, F> {
    /// The session a cookie value names: a central cookie on the auth origin, the origin
    /// session cookie on an app origin. `None` when absent, unknown or unreadable.
    async fn view_of_cookie(
        &self,
        meta: &RequestMeta,
        name: &str,
        value: &str,
    ) -> Option<SessionView> {
        let s = &*self.shared;
        let id = cookies::decode32(value).and_then(SessionId::from_bytes)?;
        let now = UnixTime::now();
        if name == cookies::SESSION {
            let origin = s.core.route_origin(&meta.host);
            match s.sessions.check_request(&id, &origin, now).await.state {
                SessionState::Valid(v) => Some(*v),
                _ => None,
            }
        } else if name.starts_with(cookies::CENTRAL_PREFIX) {
            let digest = id.digest();
            let rec = s.sessions.central_by_digest(&digest, now).await.ok()??;
            Some(crate::lookup_store::view_of(digest, rec))
        } else {
            None
        }
    }

    /// Sessions this request's cookies name: the origin session's on an app origin,
    /// every provider's central cookie on the auth origin.
    async fn sessions_of(
        &self,
        meta: &RequestMeta,
        head: &http::request::Parts,
    ) -> Vec<SessionView> {
        let c = self.shared.core.config().config();
        let mut names: Vec<String> = c
            .providers
            .iter()
            .map(|p| cookies::central_name(p.id.as_str()))
            .collect();
        names.push(cookies::SESSION.to_owned());
        let mut out = Vec::new();
        for name in names {
            if let Some(v) = cookies::read(&head.headers, &name).value()
                && let Some(view) = self.view_of_cookie(meta, &name, v).await
            {
                out.push(view);
            }
        }
        out
    }

    /// The session a response creates (a `Set-Cookie` for a session cookie).
    async fn session_set_by(&self, meta: &RequestMeta, r: &Response<Bytes>) -> Option<SessionView> {
        for v in r.headers().get_all(header::SET_COOKIE) {
            let Ok(v) = v.to_str() else { continue };
            let pair = v.split(';').next().unwrap_or_default();
            let Some((name, value)) = pair.split_once('=') else {
                continue;
            };
            if value.is_empty() {
                continue;
            }
            if let Some(view) = self.view_of_cookie(meta, name.trim(), value.trim()).await {
                return Some(view);
            }
        }
        None
    }

    fn application_of(&self, audience: &str) -> Option<Id> {
        self.shared
            .core
            .config()
            .config()
            .applications
            .iter()
            .find(|a| a.audience == audience)
            .map(|a| a.id.clone())
    }

    /// The `client_cert_subjects` entry of the application named `audience` that one of
    /// `client_sans` (a client certificate verified against that application's
    /// `client_ca_file`) matches, for the lookup audit events: a configured name, never
    /// a value the client chose.
    fn client_cert_subject(&self, audience: Option<&str>, client_sans: &[San]) -> Option<String> {
        let audience = audience?;
        self.shared
            .core
            .config()
            .config()
            .applications
            .iter()
            .find(|a| a.audience == audience)?
            .lookup
            .client_cert_subjects
            .iter()
            .find(|e| San::subject(e).is_some_and(|s| client_sans.contains(&s)))
            .cloned()
    }

    /// The lookup API (lookup-api.md). `tls` is the connection's client certificate on the
    /// internal TLS listener, `None` on the plain one.
    async fn lookup(&self, head: &http::request::Parts, tls: Option<&TlsPeer>) -> Response<Bytes> {
        let s = &*self.shared;
        let authorization: Vec<&[u8]> = head
            .headers
            .get_all(header::AUTHORIZATION)
            .iter()
            .map(HeaderValue::as_bytes)
            .collect();
        let audience = bearer_audience(&authorization);
        // The certificate is verified against the CA of the application the token names;
        // the lookup service then requires that token to be valid for that application.
        let client_sans = match (tls, &self.internal_tls, &audience) {
            (Some(peer), Some(t), Some(aud)) => t.client_sans(aud, peer),
            _ => Vec::new(),
        };
        let req = LookupRequest {
            method: head.method.as_str(),
            path: head.uri.path(),
            authorization: &authorization,
            channel: match tls {
                Some(_) => Channel::Tls {
                    client_sans: &client_sans,
                },
                None => Channel::Plain,
            },
        };
        let resp = self
            .lookup
            .handle(&req, UnixTime::now(), Instant::now())
            .await;
        let client_cert = self.client_cert_subject(audience.as_deref(), &client_sans);
        let application = audience.and_then(|a| self.application_of(&a));
        let picture = head.uri.path() == abalone_jwt::lookup::PICTURE_PATH;
        s.telemetry
            .metrics()
            .lookup(application.as_ref().map(Id::as_str), resp.status);
        let event = match (resp.status, error_code(&resp.body).as_deref()) {
            (200, _) => application.clone().map(|application| Event::LookupServed {
                application,
                picture,
                client_cert,
            }),
            (
                _,
                Some(
                    code
                    @ ("invalid_token" | "session_ended" | "lookup_disabled" | "mtls_required"),
                ),
            ) => {
                let reason = match code {
                    "invalid_token" => "invalid_token",
                    "session_ended" => "session_ended",
                    "lookup_disabled" => "lookup_disabled",
                    _ => "mtls_required",
                };
                Some(Event::LookupDenied {
                    // An invalid token names nothing reliable.
                    application: (reason != "invalid_token").then_some(application).flatten(),
                    client_cert,
                    reason,
                })
            }
            _ => None,
        };
        if let Some(e) = event {
            // The internal listener's request context (audit-events.md §3 rules): its
            // request ID and the TCP peer; no host or route, and no principal or session,
            // which the lookup service does not hand back.
            let envelope = Envelope {
                request_id: head.extensions.get::<RequestId>().map(RequestId::hex),
                client_ip: head.extensions.get::<InternalPeer>().map(|p| p.0),
                ..Envelope::default()
            };
            s.telemetry.audit(envelope, e);
        }
        let mut out = Response::new(Bytes::from(resp.body));
        *out.status_mut() =
            StatusCode::from_u16(resp.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        for (k, v) in resp.headers {
            if let Ok(v) = HeaderValue::from_str(&v) {
                out.headers_mut().append(k, v);
            }
        }
        out
    }

    fn metrics(&self) -> Response<Bytes> {
        let s = &*self.shared;
        // Includes the store's integrity failure counters (app.rs).
        s.telemetry.sync_metrics();
        let mut r = Response::new(Bytes::from(s.telemetry.metrics().encode()));
        r.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/openmetrics-text; version=1.0.0; charset=utf-8"),
        );
        r.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        r
    }
}

impl<B: Backend, C: HttpClient, F: Fetch> Endpoints for AbaloneEndpoints<B, C, F> {
    async fn public(
        &self,
        meta: &RequestMeta,
        head: http::request::Parts,
        body: Bytes,
    ) -> Response<Bytes> {
        let s = &*self.shared;
        let now = UnixTime::now();
        let env = s.envelope(meta, &head, None);
        let path = meta.target.matching_path.as_str();
        let get = meta.method == Method::GET || meta.method == Method::HEAD;
        if path == "/.abalone/jwks.json" && get && meta.host == s.auth_host {
            return jwks_response(&self.jwks);
        }
        // Only the requests whose events concern a session pay for reading it: logout
        // (the sessions it revokes) and the steps that create one.
        let before = if meta.method == Method::POST && path == "/.abalone/logout" {
            self.sessions_of(meta, &head).await
        } else {
            Vec::new()
        };
        let Some(handled) = s.auth.handle_public(meta, &head, &body, now).await else {
            return s.respond(PageCode::NotFound, meta, &head.headers);
        };
        // abalone-oidc enforces the login-start limits (429).
        if handled.response.status() == StatusCode::TOO_MANY_REQUESTS {
            s.telemetry.metrics().login_rate_limited();
        }
        s.check_handled(&handled, &head);
        if !handled.events.is_empty() {
            let subject = match before.first() {
                Some(v) => Some(v.clone()),
                None => self.session_set_by(meta, &handled.response).await,
            };
            let env = match &subject {
                Some(v) => s.with_session(env, v),
                None => env,
            };
            s.emit_handled(&env, &handled);
        }
        if handled
            .events
            .iter()
            .any(|e| matches!(e, OidcEvent::SessionRevoked { .. }))
        {
            let digests: Vec<SessionDigest> = before.iter().map(|v| v.central).collect();
            s.forget(&digests);
        }
        let mut r = handled.response;
        r.headers_mut()
            .entry(header::X_CONTENT_TYPE_OPTIONS)
            .or_insert(HeaderValue::from_static("nosniff"));
        r
    }

    async fn internal(&self, head: http::request::Parts, _body: Bytes) -> Response<Bytes> {
        let get = head.method == Method::GET || head.method == Method::HEAD;
        // Set by the internal TLS listener's handshake; absent on the plain listener.
        let tls = head.extensions.get::<TlsPeer>();
        match head.uri.path() {
            "/healthz" if get => text(StatusCode::OK, "ok"),
            "/readyz" if get => {
                if self.draining.load(Ordering::Relaxed) {
                    text(StatusCode::SERVICE_UNAVAILABLE, "draining")
                } else {
                    text(StatusCode::OK, "ready")
                }
            }
            "/metrics" if get => self.metrics(),
            "/jwks.json" if get && jwks_served_on(tls.is_none(), self.allow_insecure) => {
                jwks_response(&self.jwks)
            }
            p if (p == abalone_jwt::lookup::IDENTITY_PATH
                || p == abalone_jwt::lookup::PICTURE_PATH)
                && lookup_served_on(tls.is_none(), self.allow_insecure) =>
            {
                self.lookup(&head, tls).await
            }
            _ => text(StatusCode::NOT_FOUND, "not found"),
        }
    }
}
