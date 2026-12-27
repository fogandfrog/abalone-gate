//! Abalone's own endpoints under `/.abalone/` (endpoints.md §2–§3): the sign-in hop, the
//! OIDC flow, the code redemption, logout, back-channel logout and the static pages. Built
//! on [`abalone_session::Sessions`] and [`RelyingParty`]; the proxy's `Endpoints` and `Gate`
//! implementations call [`AuthService::handle_public`] and [`AuthService::sign_in`].
//!
//! Every absolute URL comes from configuration (the auth origin, the app origins of
//! `browser` hosts), never from `Host` or forwarded headers (T6, P14). Each handler returns
//! the response and the audit events to emit; emission belongs to the telemetry layer.

mod logout_token;

use std::collections::BTreeMap;
use std::sync::Arc;

use abalone_core::config::{Application, Config, ExternalScheme, Mode, PageCode};
use abalone_core::policy::{OriginHeader, RequestMeta, SessionDigest, SessionState, UnixTime};
use abalone_core::secret::{Key32, SecretBytes};
use abalone_core::units::Id;
use abalone_session::{
    Backend, CentralRecord, CodeRecord, FlowRecord, FlowTake, HopId, HopRecord, HopVisit,
    OneTimeCode, Redemption, RevokeReason, SessionId, Sessions, StoreError,
};
use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest;
use aws_lc_rs::hmac;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Response, StatusCode, header};

use crate::cookies::{self, CookieRead};
use crate::limits::{LoginLimiter, LoginLimits};
use crate::pages::Pages;
use crate::rp::parse_callback_query;
use crate::{FlowContext, HttpClient, OidcError, RelyingParty};

/// Longest `return_path` kept; longer ones become `/` (endpoints.md §2.1).
pub const MAX_RETURN_PATH: usize = 2048;

/// `session.revoked` reason (count 0) of a valid back-channel logout token naming a `sid`
/// that no session of the provider carries (security review H2, endpoints.md §3.4).
pub const BACKCHANNEL_UNMATCHED_SID: &str = "provider_backchannel_unmatched_sid";
/// `session.revoked` reason (count 0) of a valid back-channel logout token naming only a
/// `sub` that no session of the provider has.
pub const BACKCHANNEL_UNMATCHED_SUB: &str = "provider_backchannel_unmatched_sub";

/// Audit events produced by the endpoints (audit-events.md §3). Values never contain
/// identifiers, codes or tokens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    LoginStarted {
        provider: Id,
        reauth: bool,
    },
    LoginSucceeded {
        provider: Id,
        amr: Option<Vec<String>>,
        auth_time: UnixTime,
        /// With `backchannel_logout = true`, whether the ID token carried `sid` (`false`:
        /// a logout token naming a `sid` cannot find this session, security review H2);
        /// `None` for a provider without back-channel logout.
        backchannel_sid: Option<bool>,
    },
    LoginFailed {
        provider: Id,
        reason: &'static str,
    },
    HopCompleted {
        target_origin: String,
    },
    HopFailed {
        target_origin: Option<String>,
        reason: &'static str,
    },
    SessionCreated {
        kind: &'static str,
        absolute_expires_at: UnixTime,
    },
    SessionRevoked {
        count: u32,
        reason: &'static str,
    },
    StoreUnavailable {
        reason: &'static str,
    },
    LogoutRejected {
        reason: &'static str,
    },
    BackchannelRejected {
        provider: Id,
        reason: &'static str,
    },
}

/// A response and the events to emit for it.
#[derive(Debug)]
pub struct Handled {
    pub response: Response<Bytes>,
    pub events: Vec<Event>,
}

impl Handled {
    fn new(response: Response<Bytes>) -> Self {
        Self {
            response,
            events: Vec::new(),
        }
    }

    fn with(mut self, event: Event) -> Self {
        self.events.push(event);
        self
    }

    fn cookie(mut self, value: &str) -> Self {
        if let Ok(v) = HeaderValue::from_str(value) {
            self.response.headers_mut().append(header::SET_COOKIE, v);
        }
        self
    }
}

/// The configured origins: the auth origin and every app origin with its provider.
#[derive(Clone, Debug)]
pub struct Origins {
    /// `https://auth.example.com` (configuration.md `auth.origin`).
    pub auth_origin: String,
    /// The auth origin's host.
    pub auth_host: String,
    /// App host → (origin, provider), for hosts with `browser` routes.
    pub apps: BTreeMap<String, (String, Id)>,
    /// Application selecting the logout policy on each browser host (rule 20).
    pub logout_apps: BTreeMap<String, Id>,
}

impl Origins {
    /// From the configuration: one provider per host (validation rule), the route's
    /// provider or the only configured one.
    #[must_use]
    pub fn from_config(config: &Config) -> Self {
        let scheme = match config.listeners.external_scheme {
            ExternalScheme::Https => "https",
            ExternalScheme::Http => "http",
        };
        let default_port = match config.listeners.external_scheme {
            ExternalScheme::Https => 443,
            ExternalScheme::Http => 80,
        };
        let port = config.listeners.external_port;
        let origin_of = |host: &str| {
            if port == default_port {
                format!("{scheme}://{host}")
            } else {
                format!("{scheme}://{host}:{port}")
            }
        };
        let only = match config.providers.as_slice() {
            [p] => Some(p.id.clone()),
            _ => None,
        };
        let mut apps = BTreeMap::new();
        let mut logout_apps = BTreeMap::new();
        for r in &config.routes {
            if r.mode != Mode::Browser {
                continue;
            }
            if let Some(p) = r.provider.clone().or_else(|| only.clone()) {
                if let Some(id) = &r.application {
                    logout_apps.insert(r.host.to_ascii_lowercase(), id.clone());
                }
                apps.entry(r.host.to_ascii_lowercase())
                    .or_insert_with(|| (origin_of(&r.host.to_ascii_lowercase()), p));
            }
        }
        let auth_origin = config.auth.origin.trim_end_matches('/').to_owned();
        let auth_host = url::Url::parse(&auth_origin)
            .ok()
            .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
            .unwrap_or_default();
        Self {
            auth_origin,
            auth_host,
            apps,
            logout_apps,
        }
    }

    fn app(&self, host: &str) -> Option<&(String, Id)> {
        self.apps.get(host)
    }

    fn is_app_origin_for(&self, origin: &str, provider: &Id) -> bool {
        self.apps
            .values()
            .any(|(o, p)| o == origin && p == provider)
    }
}

/// A provider's relying party and client secret.
#[derive(Debug)]
pub struct ProviderEntry<C: HttpClient> {
    pub rp: RelyingParty<C>,
    pub client_secret: SecretBytes,
}

/// Lifetimes the cookies need (`Max-Age`).
#[derive(Clone, Copy, Debug)]
pub struct CookieLifetimes {
    pub signin_hop_ttl: u64,
    pub login_flow_ttl: u64,
}

/// The `/.abalone/` endpoints.
#[derive(Debug)]
pub struct AuthService<B: Backend, C: HttpClient> {
    sessions: Arc<Sessions<B>>,
    providers: BTreeMap<Id, ProviderEntry<C>>,
    origins: Origins,
    pages: Pages,
    logout_csrf_key: Key32,
    lifetimes: CookieLifetimes,
    /// Every configured application: the claims they map decide which provider strings
    /// the login-time check covers (identity-jwt.md §9).
    applications: Arc<[Application]>,
    /// Login-start rate per client and pending-login ceiling (configuration.md §2.12).
    limiter: LoginLimiter,
}

fn sha256(b: &[u8]) -> [u8; 32] {
    let d = digest::digest(&digest::SHA256, b);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

fn random32() -> Option<[u8; 32]> {
    let mut b = [0u8; 32];
    SystemRandom::new().fill(&mut b).ok()?;
    Some(b)
}

fn redirect(location: &str) -> Response<Bytes> {
    Response::builder()
        .status(StatusCode::FOUND)
        .header(header::LOCATION, location)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::REFERRER_POLICY, "no-referrer")
        .body(Bytes::new())
        .unwrap_or_else(|_| status_only(StatusCode::INTERNAL_SERVER_ERROR))
}

fn status_only(status: StatusCode) -> Response<Bytes> {
    let mut r = Response::new(Bytes::new());
    *r.status_mut() = status;
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// One query parameter, refusing duplicates.
fn query_param(query: Option<&str>, name: &str) -> Result<Option<String>, ()> {
    let mut found = None;
    for (k, v) in url::form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
        if k == name {
            if found.is_some() {
                return Err(());
            }
            found = Some(v.into_owned());
        }
    }
    Ok(found)
}

/// A return path: starts with `/`, not `//` or `/\`, printable ASCII, canonical
/// (routing.md §1.3), at most 2048 bytes; anything else is `/` (endpoints.md §2.2).
#[must_use]
pub fn safe_return_path(rd: &str) -> String {
    let shape_ok = rd.len() <= MAX_RETURN_PATH
        && rd.starts_with('/')
        && !rd.starts_with("//")
        && !rd.starts_with("/\\")
        && !rd.contains('\\')
        && rd.bytes().all(|b| b.is_ascii_graphic());
    if !shape_ok {
        return "/".to_owned();
    }
    match abalone_core::canon::canonical_target(rd.as_bytes(), 8192) {
        Ok(t) => {
            let f = t.forwarded();
            if f.len() <= MAX_RETURN_PATH && f.starts_with('/') && !f.starts_with("//") {
                f
            } else {
                "/".to_owned()
            }
        }
        Err(_) => "/".to_owned(),
    }
}

impl<B: Backend, C: HttpClient> AuthService<B, C> {
    /// Builds the service. `logout_csrf_key` is the HKDF subkey of configuration.md §2.6.
    /// Login starts are limited with [`LoginLimits::default`] until
    /// [`Self::with_login_limits`] sets the configured values.
    pub fn new(
        sessions: Arc<Sessions<B>>,
        providers: BTreeMap<Id, ProviderEntry<C>>,
        origins: Origins,
        pages: Pages,
        logout_csrf_key: Key32,
        lifetimes: CookieLifetimes,
        applications: Arc<[Application]>,
    ) -> Self {
        Self {
            sessions,
            providers,
            origins,
            pages,
            logout_csrf_key,
            lifetimes,
            applications,
            limiter: LoginLimiter::new(LoginLimits::default()),
        }
    }

    /// Sets the login-start limits, normally [`LoginLimits::from_config`].
    #[must_use]
    pub fn with_login_limits(mut self, limits: LoginLimits) -> Self {
        self.limiter = LoginLimiter::new(limits);
        self
    }

    /// The login-start limiter.
    pub fn login_limiter(&self) -> &LoginLimiter {
        &self.limiter
    }

    pub fn sessions(&self) -> &Sessions<B> {
        &self.sessions
    }

    pub fn pages(&self) -> &Pages {
        &self.pages
    }

    fn page(
        &self,
        code: PageCode,
        meta: &RequestMeta,
        head: &http::request::Parts,
    ) -> Response<Bytes> {
        if meta.wants_html_error() {
            self.pages
                .error_page(code, meta, head.headers.get(header::ACCEPT_LANGUAGE))
        } else {
            let body = format!("{{\"error\":\"{}\"}}", crate::pages::code_name(code));
            Response::builder()
                .status(code.status())
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::CACHE_CONTROL, "no-store")
                .body(Bytes::from(body))
                .unwrap_or_else(|_| status_only(StatusCode::INTERNAL_SERVER_ERROR))
        }
    }

    fn store_failure(
        &self,
        e: StoreError,
        meta: &RequestMeta,
        head: &http::request::Parts,
    ) -> Handled {
        Handled::new(self.page(PageCode::Unavailable, meta, head)).with(Event::StoreUnavailable {
            reason: e.audit_reason().unwrap_or("protocol"),
        })
    }

    // ---- sign-in hop start (endpoints.md §2.1) -------------------------------------------

    /// The 429 page (or JSON) when a login start is over the per-client rate or the
    /// pending-login ceiling (endpoints.md §2.1, §4 `too_many_requests`).
    fn admit_login_start(
        &self,
        meta: &RequestMeta,
        head: &http::request::Parts,
        now: UnixTime,
    ) -> Result<(), Handled> {
        self.limiter
            .admit(meta.client_ip, now)
            .map_err(|_| Handled::new(self.page(PageCode::TooManyRequests, meta, head)))
    }

    /// Starts the sign-in hop for a navigation on the app host `meta.host` (the gate's
    /// `Decision::SignIn`, and `/.abalone/signin`). `meta.client_ip` (the proxy's resolved
    /// client address) is charged against the login-start rate; over it, or over the
    /// pending-login ceiling, the answer is 429. `return_path` must already be canonical
    /// (routing.md §1.3): anything [`safe_return_path`] would change, including `//`, `/\`
    /// and backslashes, is replaced by `/`.
    pub async fn sign_in(
        &self,
        meta: &RequestMeta,
        head: &http::request::Parts,
        return_path: &str,
        reauth: bool,
        max_auth_age: Option<u64>,
        now: UnixTime,
    ) -> Result<Handled, StoreError> {
        let host = meta.host.to_ascii_lowercase();
        let Some((origin, provider)) = self.origins.app(&host) else {
            return Ok(Handled::new(status_only(StatusCode::NOT_FOUND)));
        };
        let safe = safe_return_path(return_path);
        let return_path = if safe == return_path {
            return_path
        } else {
            "/"
        };
        if let Err(refused) = self.admit_login_start(meta, head, now) {
            return Ok(refused);
        }
        let hop_id = HopId::generate().map_err(|_| StoreError::Protocol)?;
        let state = cookies::encode(&random32().ok_or(StoreError::Protocol)?);
        self.sessions
            .create_hop(HopRecord {
                hop_id: hop_id.clone(),
                provider: provider.clone(),
                target_origin: origin.clone(),
                return_path: return_path.to_owned(),
                state_digest: sha256(state.as_bytes()),
                created_at: now,
                reauth,
                max_auth_age,
                visited: false,
            })
            .await?;
        self.limiter.record_pending(UnixTime(
            now.0.saturating_add(self.lifetimes.signin_hop_ttl),
        ));
        let location = format!(
            "{}/.abalone/hop?h={}",
            self.origins.auth_origin,
            cookies::encode(&hop_id.0)
        );
        Ok(Handled::new(redirect(&location)).cookie(&cookies::set(
            cookies::HOP,
            &state,
            Some(self.lifetimes.signin_hop_ttl),
        )))
    }

    // ---- dispatch -----------------------------------------------------------------------

    /// Handles a request under `/.abalone/` on the public listener. `None` for paths owned
    /// by another component (`/.abalone/jwks.json`, track 4).
    pub async fn handle_public(
        &self,
        meta: &RequestMeta,
        head: &http::request::Parts,
        body: &Bytes,
        now: UnixTime,
    ) -> Option<Handled> {
        let path = meta.target.matching_path.as_str();
        let query = meta.target.query.as_deref();
        let host = meta.host.to_ascii_lowercase();
        let on_auth = host == self.origins.auth_host;
        let app = self.origins.app(&host).cloned();
        if !on_auth && app.is_none() {
            // Session endpoints answer 404 on hosts without browser routes.
            return Some(Handled::new(self.page(PageCode::NotFound, meta, head)));
        }
        let get = meta.method == Method::GET || meta.method == Method::HEAD;
        let post = meta.method == Method::POST;
        let r = match path {
            "/.abalone/jwks.json" if on_auth => return None,
            "/.abalone/assets/abalone.css" if get => Handled::new(self.pages.stylesheet()),
            crate::pages::LOGO_PATH if get && self.pages.logo.is_some() => {
                Handled::new(self.pages.logo_response())
            }
            "/.abalone/signin" if get => match app {
                Some(_) => {
                    let rd = query_param(query, "rd").ok().flatten().unwrap_or_default();
                    match self
                        .sign_in(meta, head, &safe_return_path(&rd), false, None, now)
                        .await
                    {
                        Ok(h) => h,
                        Err(e) => self.store_failure(e, meta, head),
                    }
                }
                None => Handled::new(self.page(PageCode::NotFound, meta, head)),
            },
            "/.abalone/callback" if get && app.is_some() => {
                self.redeem(meta, head, app.map(|a| a.0).unwrap_or_default(), now)
                    .await
            }
            "/.abalone/logout" if get => self.logout_page(meta, head, on_auth, now).await,
            "/.abalone/logout/token" if post && !on_auth => {
                self.issue_logout_token(meta, head, body, &app?.0, now)
                    .await
            }
            "/.abalone/logout" if post => {
                self.logout(meta, head, body, on_auth, app.map(|a| a.0), now)
                    .await
            }
            "/.abalone/hop" if get && on_auth => self.hop(meta, head, now).await,
            "/.abalone/logged-out" if get && on_auth => self.logged_out(head, query, now).await,
            p if on_auth && get && p.starts_with("/.abalone/oidc/callback/") => {
                let id = p.trim_start_matches("/.abalone/oidc/callback/");
                self.oidc_callback(meta, head, id, now).await
            }
            p if on_auth && post && p.starts_with("/.abalone/oidc/backchannel-logout/") => {
                let id = p.trim_start_matches("/.abalone/oidc/backchannel-logout/");
                self.backchannel(id, head, body, now).await
            }
            _ => Handled::new(self.page(PageCode::NotFound, meta, head)),
        };
        Some(r)
    }

    // ---- /.abalone/hop (§3.1) -----------------------------------------------------------

    async fn hop(&self, meta: &RequestMeta, head: &http::request::Parts, now: UnixTime) -> Handled {
        let expired = |reason| {
            Handled::new(self.page(PageCode::LoginExpired, meta, head)).with(Event::HopFailed {
                target_origin: None,
                reason,
            })
        };
        let Some(hop_id) = query_param(meta.target.query.as_deref(), "h")
            .ok()
            .flatten()
            .and_then(|h| cookies::decode16(&h))
            .map(HopId)
        else {
            return expired("hop_unknown");
        };
        let hop = match self.sessions.visit_hop(&hop_id, now).await {
            Ok(HopVisit::First(h)) => h,
            Ok(other) => return expired(other.refusal().unwrap_or("hop_unknown")),
            Err(e) => return self.store_failure(e, meta, head),
        };
        // Holds by construction; checked again (endpoints.md §3.1).
        if !self
            .origins
            .is_app_origin_for(&hop.target_origin, &hop.provider)
        {
            return Handled::new(self.page(PageCode::LoginFailed, meta, head)).with(
                Event::HopFailed {
                    target_origin: Some(hop.target_origin),
                    reason: "provider_mismatch",
                },
            );
        }
        let Some(entry) = self.providers.get(&hop.provider) else {
            return Handled::new(self.page(PageCode::LoginFailed, meta, head));
        };
        // A usable central session for the hop's provider: issue the code.
        let central =
            match cookies::read(&head.headers, &cookies::central_name(hop.provider.as_str()))
                .value()
                .and_then(cookies::decode32)
                .and_then(SessionId::from_bytes)
            {
                Some(id) => match self.sessions.central_by_id(&id, now).await {
                    Ok(c) => c.map(|c| (id, c)),
                    Err(e) => return self.store_failure(e, meta, head),
                },
                None => None,
            };
        if let Some((id, c)) = central
            && c.provider == hop.provider
            && !hop.reauth
            && hop.max_auth_age.is_none_or(|max| {
                // A future `auth_time` is never recent enough (RT-OIDC-6).
                c.auth_time_asserted
                    && c.auth_time <= now
                    && now.0.saturating_sub(c.auth_time.0) <= max
            })
        {
            return self.issue_code(meta, head, &hop, &id.digest(), now).await;
        }
        // Otherwise start an OIDC flow with the hop's provider (§3.2), within the
        // login-start limits.
        if let Err(refused) = self.admit_login_start(meta, head, now) {
            return refused;
        }
        let reauth = hop.reauth || hop.max_auth_age.is_some();
        let start = match entry.rp.start(reauth).await {
            Ok(s) => s,
            Err(e) => {
                return Handled::new(self.page(PageCode::ProviderUnavailable, meta, head)).with(
                    Event::LoginFailed {
                        provider: hop.provider.clone(),
                        reason: e.reason(),
                    },
                );
            }
        };
        let record = FlowRecord {
            provider: hop.provider.clone(),
            nonce: start.secrets.nonce,
            pkce_verifier: start.secrets.pkce_verifier,
            hop_id: hop.hop_id.clone(),
            reauth,
            requested_at: now,
        };
        if let Err(e) = self
            .sessions
            .create_flow(start.secrets.state.expose(), record)
            .await
        {
            return self.store_failure(e, meta, head);
        }
        self.limiter.record_pending(UnixTime(
            now.0.saturating_add(self.lifetimes.login_flow_ttl),
        ));
        let state = String::from_utf8_lossy(start.secrets.state.expose()).into_owned();
        Handled::new(redirect(&start.location))
            .cookie(&cookies::set(
                cookies::FLOW,
                &state,
                Some(self.lifetimes.login_flow_ttl),
            ))
            .with(Event::LoginStarted {
                provider: hop.provider,
                reauth,
            })
    }

    async fn issue_code(
        &self,
        meta: &RequestMeta,
        head: &http::request::Parts,
        hop: &HopRecord,
        central: &SessionDigest,
        now: UnixTime,
    ) -> Handled {
        let ttl = self.sessions.settings().signin_code_ttl.as_secs();
        let code = match self
            .sessions
            .create_code(CodeRecord {
                hop_id: hop.hop_id.clone(),
                provider: hop.provider.clone(),
                target_origin: hop.target_origin.clone(),
                central: *central,
                expires: UnixTime(now.0.saturating_add(ttl)),
            })
            .await
        {
            Ok(c) => c,
            Err(e) => return self.store_failure(e, meta, head),
        };
        let location = format!(
            "{}/.abalone/callback?code={}&h={}",
            hop.target_origin,
            cookies::encode(code.expose()),
            cookies::encode(&hop.hop_id.0)
        );
        Handled::new(redirect(&location))
    }

    // ---- /.abalone/oidc/callback/<id> (§3.3) ----------------------------------------------

    async fn oidc_callback(
        &self,
        meta: &RequestMeta,
        head: &http::request::Parts,
        provider_id: &str,
        now: UnixTime,
    ) -> Handled {
        let Some((pid, entry)) = self
            .providers
            .iter()
            .find(|(id, _)| id.as_str() == provider_id)
        else {
            return Handled::new(self.page(PageCode::NotFound, meta, head));
        };
        let fail = |e: &OidcError| {
            let code = if *e == OidcError::ProviderUnavailable {
                PageCode::ProviderUnavailable
            } else if matches!(e, OidcError::FlowExpired | OidcError::FlowReplayed) {
                PageCode::LoginExpired
            } else {
                PageCode::LoginFailed
            };
            Handled::new(self.page(code, meta, head))
                .cookie(&cookies::clear(cookies::FLOW))
                .with(Event::LoginFailed {
                    provider: pid.clone(),
                    reason: e.reason(),
                })
        };
        let params = match parse_callback_query(meta.target.query.as_deref().unwrap_or_default()) {
            Ok(p) => p,
            Err(e) => return fail(&e),
        };
        // Cookie present and equal to `state`, constant-time (login CSRF).
        let state = match (cookies::read(&head.headers, cookies::FLOW), &params.state) {
            (CookieRead::One(c), Some(s))
                if verify_slices_are_equal(c.as_bytes(), s.as_bytes()).is_ok() =>
            {
                c
            }
            _ => return fail(&OidcError::StateMismatch),
        };
        let flow = match self.sessions.take_flow(state.as_bytes(), now).await {
            Ok(FlowTake::Found(f)) => f,
            Ok(FlowTake::Missing) => return fail(&OidcError::FlowReplayed),
            Ok(FlowTake::Expired) => return fail(&OidcError::FlowExpired),
            Err(e) => return self.store_failure(e, meta, head),
        };
        // Mix-up defence: the flow must belong to the provider whose callback was reached.
        if flow.provider != *pid {
            return fail(&OidcError::ProviderMismatch);
        }
        let ctx = FlowContext {
            nonce: &flow.nonce,
            pkce_verifier: &flow.pkce_verifier,
            reauth: flow.reauth,
            requested_at: flow.requested_at,
        };
        let login = match entry
            .rp
            .callback(&params, ctx, &entry.client_secret, now)
            .await
        {
            Ok(l) => l,
            Err(e) => return fail(&e),
        };
        // Provider strings with control characters are refused, not stripped: they would
        // break the assertion size budget (identity-jwt.md §9).
        if let Err(e) =
            abalone_jwt::check_provider_strings(&self.applications, &login.identity, &login.claims)
        {
            return Handled::new(self.page(PageCode::LoginFailed, meta, head))
                .cookie(&cookies::clear(cookies::FLOW))
                .with(Event::LoginFailed {
                    provider: pid.clone(),
                    reason: e.reason(),
                });
        }
        let previous = cookies::read(&head.headers, &cookies::central_name(pid.as_str()))
            .value()
            .and_then(cookies::decode32)
            .and_then(SessionId::from_bytes);
        let absolute = self.sessions.central_absolute_expiry(now);
        // H2: a provider that sends `sid` in logout tokens but not in ID tokens would make
        // back-channel logout by `sid` find nothing; the login records it.
        let backchannel_sid = entry
            .rp
            .provider()
            .backchannel_logout
            .then_some(login.provider_sid.is_some());
        let record = CentralRecord {
            provider: pid.clone(),
            identity: login.identity,
            provider_sid: login.provider_sid,
            auth_time: login.auth_time,
            auth_time_asserted: login.auth_time_asserted,
            claims: login.claims,
            groups: login.groups,
            id_token: login.id_token,
            created_at: now,
            last_seen: now,
            absolute_expiry: absolute,
        };
        let (id, revoked) = match self
            .sessions
            .login_central(record, previous.as_ref(), login.issued_at)
            .await
        {
            Ok(r) => r,
            Err(StoreError::LoggedOut) => return fail(&OidcError::LoggedOutDuringLogin),
            Err(e) => return self.store_failure(e, meta, head),
        };
        let mut events = vec![
            Event::LoginSucceeded {
                provider: pid.clone(),
                amr: login.amr,
                auth_time: login.auth_time,
                backchannel_sid,
            },
            Event::SessionCreated {
                kind: "central",
                absolute_expires_at: absolute,
            },
        ];
        if let Some(r) = revoked {
            events.push(Event::SessionRevoked {
                count: r.count,
                reason: r.reason.code(),
            });
        }
        let central_cookie = cookies::set(
            &cookies::central_name(pid.as_str()),
            &cookies::encode(id.expose()),
            None,
        );
        // Continue the hop (§3.1, now with a valid session).
        let mut h = match self.sessions.get_hop(&flow.hop_id, now).await {
            Ok(Some(hop)) if hop.provider == *pid => {
                self.issue_code(meta, head, &hop, &id.digest(), now).await
            }
            Ok(_) => {
                Handled::new(self.page(PageCode::LoginExpired, meta, head)).with(Event::HopFailed {
                    target_origin: None,
                    reason: "hop_expired",
                })
            }
            Err(e) => self.store_failure(e, meta, head),
        };
        h.events.splice(0..0, events);
        h.cookie(&central_cookie)
            .cookie(&cookies::clear(cookies::FLOW))
    }

    // ---- /.abalone/callback (§2.3) --------------------------------------------------------

    async fn redeem(
        &self,
        meta: &RequestMeta,
        head: &http::request::Parts,
        origin: String,
        now: UnixTime,
    ) -> Handled {
        let q = meta.target.query.as_deref();
        let code = query_param(q, "code")
            .ok()
            .flatten()
            .and_then(|c| cookies::decode32(&c))
            .and_then(OneTimeCode::from_bytes);
        let hop_id = query_param(q, "h")
            .ok()
            .flatten()
            .and_then(|h| cookies::decode16(&h))
            .map(HopId);
        let failed = |reason| {
            Handled::new(self.page(PageCode::LoginFailed, meta, head))
                .cookie(&cookies::clear(cookies::HOP))
                .with(Event::HopFailed {
                    target_origin: Some(origin.clone()),
                    reason,
                })
        };
        let (Some(code), Some(hop_id)) = (code, hop_id) else {
            return failed("code_invalid");
        };
        // Without the cookie the redemption still runs, so code and hop are consumed.
        let state = cookies::read(&head.headers, cookies::HOP);
        let state = state.value().unwrap_or_default();
        match self
            .sessions
            .redeem_code(&code, &hop_id, state.as_bytes(), &origin, now)
            .await
        {
            Ok(Redemption::Created {
                origin_id,
                return_path,
                absolute_expiry,
            }) => {
                if let Some(old) = cookies::read(&head.headers, cookies::SESSION)
                    .value()
                    .and_then(cookies::decode32)
                    .and_then(SessionId::from_bytes)
                {
                    let _ = self.sessions.delete_origin(&old).await;
                }
                Handled::new(redirect(&return_path))
                    .cookie(&cookies::set(
                        cookies::SESSION,
                        &cookies::encode(origin_id.expose()),
                        None,
                    ))
                    .cookie(&cookies::clear(cookies::HOP))
                    .with(Event::HopCompleted {
                        target_origin: origin.clone(),
                    })
                    .with(Event::SessionCreated {
                        kind: "origin",
                        absolute_expires_at: absolute_expiry,
                    })
            }
            Ok(Redemption::Refused(reason)) => failed(reason),
            Err(e) => self.store_failure(e, meta, head),
        }
    }

    // ---- logout (§2.4, §2.5, §3.5) --------------------------------------------------------

    /// The sessions a logout on this origin ends, and the digest the CSRF token binds to.
    async fn logout_targets(
        &self,
        head: &http::request::Parts,
        on_auth: bool,
        origin: Option<&str>,
        now: UnixTime,
    ) -> Result<(Vec<(Id, SessionDigest)>, Option<[u8; 32]>, u64), StoreError> {
        let mut targets = Vec::new();
        let mut expiry = u64::MAX;
        let mut binding = Vec::new();
        if let Some(origin) = origin
            && let Some(id) = cookies::read(&head.headers, cookies::SESSION)
                .value()
                .and_then(cookies::decode32)
                .and_then(SessionId::from_bytes)
        {
            match self.sessions.load_for_request(&id, origin, now).await {
                SessionState::Valid(v) => {
                    targets.push((v.provider.clone(), v.central));
                    expiry = v.absolute_expiry.0;
                    binding.extend_from_slice(&id.digest().0);
                }
                SessionState::StoreUnavailable => return Err(StoreError::Connection),
                SessionState::Absent => {}
            }
        }
        if on_auth {
            for pid in self.providers.keys() {
                if let Some(id) = cookies::read(&head.headers, &cookies::central_name(pid.as_str()))
                    .value()
                    .and_then(cookies::decode32)
                    .and_then(SessionId::from_bytes)
                    && self.sessions.central_by_id(&id, now).await?.is_some()
                {
                    targets.push((pid.clone(), id.digest()));
                    binding.extend_from_slice(&id.digest().0);
                }
            }
        }
        let binding = (!binding.is_empty()).then(|| sha256(&binding));
        Ok((targets, binding, expiry))
    }

    /// `base64url(HMAC-SHA256(logout_csrf_key, "abalone-logout-v1" || 0 || digest))`.
    fn csrf(&self, digest: &[u8; 32]) -> String {
        let key = hmac::Key::new(hmac::HMAC_SHA256, self.logout_csrf_key.expose());
        let mut ctx = hmac::Context::with_key(&key);
        ctx.update(b"abalone-logout-v1\0");
        ctx.update(digest);
        cookies::encode(ctx.sign().as_ref())
    }

    fn this_origin(&self, on_auth: bool, app_origin: Option<&str>) -> String {
        match app_origin {
            Some(o) => o.to_owned(),
            None if on_auth => self.origins.auth_origin.clone(),
            None => String::new(),
        }
    }

    fn logout_app(&self, host: &str) -> Option<&Application> {
        let id = self.origins.logout_apps.get(&host.to_ascii_lowercase())?;
        self.applications.iter().find(|a| &a.id == id)
    }

    /// A browser session authorizes same-origin paths. Crossing origins
    /// requires an exact configured URL, including its query.
    fn logout_redirect(&self, host: &str, requested: Option<&str>) -> Result<Option<String>, ()> {
        use abalone_core::validate::logout_url;
        let app = self.logout_app(host);
        let default = app.and_then(|a| a.logout_redirect_uri.as_deref());
        let Some(raw) = requested.or(default) else {
            return Ok(None);
        };
        let (origin, _) = self.origins.app(&host.to_ascii_lowercase()).ok_or(())?;
        let url = if raw.starts_with('/') && safe_return_path(raw) == raw {
            logout_url(&format!("{origin}{raw}"))
        } else {
            logout_url(raw)
        }
        .ok_or(())?;
        let same_origin = url.origin() == url::Url::parse(origin).map_err(|_| ())?.origin();
        let configured = app.is_some_and(|a| {
            a.logout_redirect_uri
                .iter()
                .chain(&a.logout_redirect_uris)
                .any(|s| logout_url(s).as_ref() == Some(&url))
        });
        if !same_origin && !configured {
            return Err(());
        }
        Ok(Some(url.into()))
    }

    async fn logout_page(
        &self,
        meta: &RequestMeta,
        head: &http::request::Parts,
        on_auth: bool,
        now: UnixTime,
    ) -> Handled {
        let app = self
            .origins
            .app(&meta.host.to_ascii_lowercase())
            .map(|a| a.0.clone());
        let origin = if on_auth { None } else { app };
        match self
            .logout_targets(head, on_auth, origin.as_deref(), now)
            .await
        {
            Ok((targets, binding, _)) => {
                let token = binding.map(|b| self.csrf(&b));
                let mut response = self
                    .pages
                    .logout_confirm(token.as_deref(), head.headers.get(header::ACCEPT_LANGUAGE));
                if token.is_some() {
                    // Chromium also checks form-action on redirects after the POST.
                    let mut destinations = Vec::new();
                    for (pid, _) in targets {
                        if let Some(entry) = self.providers.get(&pid)
                            && let Ok(Some(endpoint)) = entry.rp.logout_endpoint().await
                        {
                            destinations.push(endpoint);
                        }
                    }
                    destinations.extend(url::Url::parse(&self.origins.auth_origin));
                    if let Some(uri) = self
                        .logout_app(&meta.host)
                        .and_then(|a| a.logout_redirect_uri.as_deref())
                    {
                        destinations.extend(url::Url::parse(uri));
                    }
                    if let Some(url) = self.pages.redirects.get(&PageCode::SignedOut) {
                        destinations.extend(url::Url::parse(url));
                    }
                    if let Some(csp) = self.pages.logout_csp(&destinations) {
                        response
                            .headers_mut()
                            .insert(header::CONTENT_SECURITY_POLICY, csp);
                    }
                }
                Handled::new(response)
            }
            Err(e) => self.store_failure(e, meta, head),
        }
    }

    async fn logout(
        &self,
        meta: &RequestMeta,
        head: &http::request::Parts,
        body: &Bytes,
        on_auth: bool,
        app_origin: Option<String>,
        now: UnixTime,
    ) -> Handled {
        let this = self.this_origin(on_auth, app_origin.as_deref());
        let forbidden = |reason| {
            Handled::new(if meta.wants_html_error() {
                self.pages
                    .logout_denied(head.headers.get(header::ACCEPT_LANGUAGE))
            } else {
                self.page(PageCode::AccessDenied, meta, head)
            })
            .with(Event::LogoutRejected { reason })
        };
        // `Origin` present and equal to this origin (threat-model P17).
        match &meta.origin {
            OriginHeader::Value(o) if *o == this => {}
            _ => return forbidden("origin"),
        }
        let mut csrf = None;
        for (k, v) in url::form_urlencoded::parse(body) {
            if k == "csrf" {
                if csrf.is_some() {
                    return forbidden("duplicate_csrf");
                }
                csrf = Some(v.into_owned());
            }
        }
        if csrf.is_none()
            && meta
                .fetch
                .site
                .as_deref()
                .is_some_and(|s| s != "same-origin")
        {
            return forbidden("cross_site");
        }
        let origin_for_session = if on_auth { None } else { app_origin.as_deref() };
        let (targets, binding, _) = match self
            .logout_targets(head, on_auth, origin_for_session, now)
            .await
        {
            Ok(t) => t,
            Err(e) => return self.store_failure(e, meta, head),
        };
        let redirect_uri = if let Some(binding) = binding {
            let requested = match csrf.as_deref() {
                Some(token) if token.starts_with("v2.") => {
                    match self.verify_logout_token(&binding, &this, token, now) {
                        Ok(url) => url,
                        Err(logout_token::Rejection::Expired) if meta.wants_html_error() => {
                            let mut response = redirect("/.abalone/logout");
                            *response.status_mut() = StatusCode::SEE_OTHER;
                            return Handled::new(response)
                                .with(Event::LogoutRejected { reason: "expired" });
                        }
                        Err(logout_token::Rejection::Expired) => return forbidden("expired"),
                        Err(logout_token::Rejection::Invalid) => return forbidden("csrf"),
                    }
                }
                Some(token)
                    if verify_slices_are_equal(
                        self.csrf(&binding).as_bytes(),
                        token.as_bytes(),
                    )
                    .is_err() =>
                {
                    return forbidden("csrf");
                }
                _ => None,
            };
            match self.logout_redirect(&meta.host, requested.as_deref()) {
                Ok(url) => url,
                Err(()) => return forbidden("destination"),
            }
        } else {
            // No active session. Never recover a destination from a stale or unbound token.
            None
        };
        let logged_out = format!("{}/.abalone/logged-out", self.origins.auth_origin);
        let mut location = logged_out.clone();
        let mut events = Vec::new();
        let mut total = 0u32;
        let mut not_deleted = false;
        for (pid, central) in &targets {
            // The ID token is read before the session goes, for `id_token_hint`.
            if location == logged_out
                && let Some(entry) = self.providers.get(pid)
                && let Ok(Some(c)) = self.sessions.central_by_digest(central, now).await
                && let Ok(Some(url)) = entry.rp.end_session_url(&c.id_token, &logged_out).await
            {
                location = url;
            }
            match self
                .sessions
                .revoke_central_checked(central, RevokeReason::UserLogout)
                .await
            {
                Ok(n) => total = total.saturating_add(n),
                Err(f) => {
                    // After the deletions (a `WAIT` shortfall, an unreadable `idx-derived`)
                    // the session is gone from the primary and the logout completes;
                    // before them it may still be valid (CX-FN-01).
                    not_deleted |= !f.deleted;
                    events.push(Event::StoreUnavailable {
                        reason: f.error.audit_reason().unwrap_or("protocol"),
                    });
                }
            }
        }
        if total > 0 {
            events.push(Event::SessionRevoked {
                count: total,
                reason: RevokeReason::UserLogout.code(),
            });
        }
        if not_deleted {
            // CX-FN-01: a session this logout should end may still be valid. Not a
            // success: the `unavailable` answer, no redirect, no `Clear-Site-Data`, and the
            // cookies stay, so the user still holds what a retry needs (endpoints.md §2.5).
            let mut h = Handled::new(self.page(PageCode::Unavailable, meta, head));
            h.events = events;
            return h;
        }
        if !targets.is_empty()
            && let Some(state) = random32()
        {
            // The provider callback stays fixed. Only random state travels through
            // the browser. A storage failure cannot undo a successful revocation.
            let flow = abalone_session::LogoutFlow {
                host: meta.host.clone(),
                uri: redirect_uri,
                targets: targets
                    .iter()
                    .map(|(pid, digest)| (pid.as_str().to_owned(), digest.0))
                    .collect(),
            };
            match self.sessions.create_logout_flow(&state, &flow, now).await {
                Ok(()) => {
                    let sep = if location.contains('?') { '&' } else { '?' };
                    location.push(sep);
                    location.push_str("state=");
                    location.push_str(&cookies::encode(&state));
                }
                Err(e) => events.push(Event::StoreUnavailable {
                    reason: e.audit_reason().unwrap_or("protocol"),
                }),
            }
        }
        let mut h = Handled::new(redirect(&location));
        h.events = events;
        h.response.headers_mut().insert(
            "Clear-Site-Data",
            HeaderValue::from_static("\"cache\", \"storage\""),
        );
        if on_auth {
            for (pid, _) in &targets {
                h = h.cookie(&cookies::clear(&cookies::central_name(pid.as_str())));
            }
        } else {
            h = h.cookie(&cookies::clear(cookies::SESSION));
        }
        h
    }

    /// Only a matching revoked session can complete an application logout.
    async fn logged_out(
        &self,
        head: &http::request::Parts,
        query: Option<&str>,
        now: UnixTime,
    ) -> Handled {
        let mut h = Handled::new(self.pages.render(
            PageCode::SignedOut,
            head.headers.get(header::ACCEPT_LANGUAGE),
        ));
        if head.method == Method::GET
            && let Ok(Some(raw)) = query_param(query, "state")
            && let Some(state) = cookies::decode32(&raw)
        {
            match self.sessions.take_logout_flow(&state, now).await {
                Ok(Some(flow)) => {
                    let matching: Vec<_> = flow
                        .targets
                        .into_iter()
                        .filter_map(|(provider, digest)| {
                            let name = cookies::central_name(&provider);
                            let id = SessionId::from_bytes(cookies::decode32(
                                cookies::read(&head.headers, &name).value()?,
                            )?)?;
                            (id.digest().0 == digest).then_some(name)
                        })
                        .collect();
                    if !matching.is_empty() {
                        if let Some(uri) = flow.uri
                            && let Ok(Some(destination)) =
                                self.logout_redirect(&flow.host, Some(&uri))
                        {
                            h.response = redirect(&destination);
                        }
                        for name in matching {
                            h = h.cookie(&cookies::clear(&name));
                        }
                        return h;
                    }
                }
                Err(e) => h.events.push(Event::StoreUnavailable {
                    reason: e.audit_reason().unwrap_or("protocol"),
                }),
                Ok(None) => {}
            }
        }
        // A stale callback may arrive after a new login. Never claim success for
        // a live session, or when the store cannot establish its absence.
        if head.method == Method::GET {
            for pid in self.providers.keys() {
                if let Some(id) = cookies::read(&head.headers, &cookies::central_name(pid.as_str()))
                    .value()
                    .and_then(cookies::decode32)
                    .and_then(SessionId::from_bytes)
                    && !matches!(self.sessions.central_by_id(&id, now).await, Ok(None))
                {
                    h.response = self
                        .pages
                        .logout_denied(head.headers.get(header::ACCEPT_LANGUAGE));
                    break;
                }
            }
        }
        h
    }

    // ---- back-channel logout (§3.4) --------------------------------------------------------

    async fn backchannel(
        &self,
        provider_id: &str,
        head: &http::request::Parts,
        body: &Bytes,
        now: UnixTime,
    ) -> Handled {
        let Some((pid, entry)) = self
            .providers
            .iter()
            .find(|(id, _)| id.as_str() == provider_id)
            .filter(|(_, e)| e.rp.provider().backchannel_logout)
        else {
            return Handled::new(status_only(StatusCode::NOT_FOUND));
        };
        let bad = |reason| {
            Handled::new(status_only(StatusCode::BAD_REQUEST)).with(Event::BackchannelRejected {
                provider: pid.clone(),
                reason,
            })
        };
        let form_ok = head
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| {
                v.split(';').next().is_some_and(|t| {
                    t.trim()
                        .eq_ignore_ascii_case("application/x-www-form-urlencoded")
                })
            });
        if !form_ok {
            return bad("malformed");
        }
        let mut token = None;
        for (k, v) in url::form_urlencoded::parse(body) {
            if k == "logout_token" {
                if token.is_some() {
                    return bad("malformed");
                }
                token = Some(v.into_owned());
            }
        }
        let Some(token) = token else {
            return bad("malformed");
        };
        let request = match entry.rp.backchannel_logout(token.as_bytes(), now).await {
            Ok(r) => r,
            Err(e) => return bad(e.reason()),
        };
        let unavailable = |e: StoreError| {
            Handled::new(status_only(StatusCode::SERVICE_UNAVAILABLE)).with(
                Event::StoreUnavailable {
                    reason: e.audit_reason().unwrap_or("protocol"),
                },
            )
        };
        // The `jti` is checked first and recorded only once the revocation succeeded
        // (RT-OIDC-1): a logout answered 503 is retried by the provider with the same
        // token, and that retry must revoke. Revocation is idempotent, so two concurrent
        // deliveries of one token both revoking is harmless. A revocation index, or the
        // central record of one of its members, that fails to open fails the revocation
        // with reason `integrity` (CX-ST-01), never "no session": 503, nothing recorded.
        match self
            .sessions
            .logout_jti_seen(pid.as_str(), &request.jti)
            .await
        {
            Ok(false) => {}
            Ok(true) => return bad("jti_replayed"),
            Err(e) => return unavailable(e),
        }
        // A logout marker is written first (same connection), then the indexes are
        // scanned: a login whose session is not indexed yet finds the marker instead.
        let count = match self
            .sessions
            .revoke_for_logout(
                pid,
                &request.issuer,
                request.sub.as_deref(),
                request.provider_sid.as_deref(),
                request.issued_at,
            )
            .await
        {
            Ok(count) => count,
            Err(e) => return unavailable(e),
        };
        // H2: a valid logout token that matched no session says so, and by which claim: a
        // provider whose logout tokens carry `sid` while its ID tokens do not (see
        // `auth.login.succeeded` `backchannel_sid`) revokes nothing this way.
        let reason = match (count, request.provider_sid.is_some()) {
            (0, true) => BACKCHANNEL_UNMATCHED_SID,
            (0, false) => BACKCHANNEL_UNMATCHED_SUB,
            _ => RevokeReason::ProviderBackchannel.code(),
        };
        // The revocation is durable, but without the `jti` marker a replay of this token
        // within its acceptance window would revoke a session the user signed in to since
        // (a `sub`-only token matches every session of the subject): answer 503 so the
        // provider retries, which revokes again (idempotent) and records the marker.
        if let Err(e) = self
            .sessions
            .record_logout_jti(pid.as_str(), &request.jti)
            .await
        {
            return unavailable(e).with(Event::SessionRevoked { count, reason });
        }
        Handled::new(status_only(StatusCode::OK)).with(Event::SessionRevoked { count, reason })
    }
}

/// Headers of a response, for tests and callers that merge them.
#[must_use]
pub fn set_cookies(headers: &HeaderMap) -> Vec<String> {
    headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok().map(str::to_owned))
        .collect()
}
