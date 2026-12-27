//! The identity lookup API (lookup-api.md), transport-independent: the internal listener
//! turns an HTTP request into a [`LookupRequest`], awaits [`LookupService::handle`] and
//! writes the [`LookupResponse`] back. The session store and the picture fetch are behind
//! [`LookupBackend`].

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use abalone_core::bucket::{Rate, TokenBucket};
use abalone_core::config::{Application, ClaimMapping};
use abalone_core::policy::{SessionView, UnixTime};
use abalone_core::san::San;
use abalone_verify::{Identity, KeySource, MAX_TOKEN_BYTES, Verifier, VerifierConfig};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;

use crate::claims::{Enforcement, map_claims};
use crate::keys::{KeySet, verify_alg};
use crate::{JwtError, derive_subject};

/// Identity path (lookup-api.md §3).
pub const IDENTITY_PATH: &str = "/v1/identity";
/// Picture path (lookup-api.md §5).
pub const PICTURE_PATH: &str = "/v1/identity/picture";
/// Largest picture served (lookup-api.md §5).
pub const MAX_PICTURE_BYTES: usize = 256 * 1024;
/// Per-`sid` limit: requests per minute, per replica (lookup-api.md §6).
pub const PER_SID_PER_MINUTE: u64 = 10;
/// Bound on per-`sid` limiter entries held by one replica.
const MAX_SID_ENTRIES: usize = 100_000;

/// Whether a listener may serve the lookup API (lookup-api.md §2), as
/// [`jwks_served_on`](crate::jwks_served_on) for the JWKS: the internal TLS listener
/// always; the plain internal listener only with `[development] allow_insecure`. The
/// answer carries authorization data and gets its integrity from TLS only (wave C review
/// JT-01); elsewhere the paths answer 404.
#[must_use]
pub const fn lookup_served_on(plain_internal_listener: bool, allow_insecure: bool) -> bool {
    !plain_internal_listener || allow_insecure
}

/// How the request reached the internal listener.
#[derive(Clone, Copy, Debug)]
pub enum Channel<'a> {
    /// The plain HTTP internal listener.
    Plain,
    /// The internal TLS listener; `client_sans` are the SANs of a client certificate that
    /// chained to the application's `client_ca_file` (empty without one), each with its
    /// type: a URI SAN only matches a URI entry of `client_cert_subjects`, a DNS SAN only a
    /// DNS name entry.
    Tls { client_sans: &'a [San] },
}

/// One lookup request.
#[derive(Clone, Copy, Debug)]
pub struct LookupRequest<'a> {
    pub method: &'a str,
    pub path: &'a str,
    /// Every `Authorization` header value.
    pub authorization: &'a [&'a [u8]],
    pub channel: Channel<'a>,
}

/// The response to write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LookupResponse {
    pub status: u16,
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
}

/// A session found behind a `sid`.
#[derive(Clone, Debug)]
pub struct LookupSession {
    pub view: SessionView,
    /// Whether a `picture` was captured at login and passed the provider's
    /// `picture_hosts` check.
    pub has_picture: bool,
}

/// The session store did not answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoreUnavailable;

/// Why a picture could not be served.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PictureError {
    /// The store did not answer (503).
    Unavailable,
    /// The provider fetch failed (502).
    Provider,
}

/// What the lookup API needs from the rest of Abalone.
pub trait LookupBackend: Send + Sync {
    /// The central session mapped to (`sid`, `audience`) by its `sidmap` record, if it still
    /// exists and is valid (lookup-api.md §2 item 3).
    fn session(
        &self,
        sid: &str,
        audience: &str,
        now: UnixTime,
    ) -> impl Future<Output = Result<Option<LookupSession>, StoreUnavailable>> + Send;

    /// The picture bytes: from the sealed `picture` record, or fetched from the provider
    /// under the rules of lookup-api.md §5 (allowlisted host, public addresses only, at
    /// most two redirects within `picture_hosts`) and then stored. `None`: no picture.
    fn picture(
        &self,
        session: &LookupSession,
        now: UnixTime,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, PictureError>> + Send;
}

#[derive(Debug)]
struct Bucket {
    rate: Rate,
    tokens: TokenBucket,
    last: Instant,
}

impl Bucket {
    fn new(rate: Rate, now: Instant) -> Self {
        Self {
            rate,
            tokens: TokenBucket::full(&rate),
            last: now,
        }
    }

    /// Takes one token, or returns the seconds until one is available.
    fn take(&mut self, now: Instant) -> Result<(), u64> {
        let elapsed = now.saturating_duration_since(self.last);
        self.last = self.last.max(now);
        self.tokens.take(&self.rate, elapsed)
    }
}

struct LookupApp {
    verifier: Verifier,
    enabled: bool,
    claims: Vec<ClaimMapping>,
    roles: BTreeMap<String, String>,
    picture: bool,
    require_mtls: bool,
    client_cert_subjects: Vec<San>,
    bucket: Mutex<Bucket>,
}

/// The lookup API of one replica.
pub struct LookupService<B> {
    apps: HashMap<String, LookupApp>,
    per_sid: Mutex<HashMap<String, Bucket>>,
    backend: B,
}

impl<B> std::fmt::Debug for LookupService<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LookupService")
            .field("applications", &self.apps.len())
            .finish_non_exhaustive()
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn error(status: u16, code: &str) -> LookupResponse {
    let mut headers = vec![
        ("content-type", "application/json".to_owned()),
        ("cache-control", "no-store".to_owned()),
    ];
    if status == 401 {
        headers.push((
            "www-authenticate",
            r#"Bearer error="invalid_token""#.to_owned(),
        ));
    }
    LookupResponse {
        status,
        headers,
        body: format!(r#"{{"error":"{code}"}}"#).into_bytes(),
    }
}

fn rate_limited(retry_after: u64) -> LookupResponse {
    let mut r = error(429, "rate_limited");
    r.headers.push(("retry-after", retry_after.to_string()));
    r
}

/// The token of `Authorization: Bearer <token>`; exactly one header, one space.
fn bearer<'a>(values: &[&'a [u8]]) -> Option<std::borrow::Cow<'a, [u8]>> {
    let [value] = values else {
        return None;
    };
    let space = value.iter().position(|b| *b == b' ')?;
    let (scheme, rest) = value.split_at(space);
    let token = rest.get(1..)?;
    if !scheme.eq_ignore_ascii_case(b"bearer") || token.is_empty() || token.contains(&b' ') {
        return None;
    }
    if token.contains(&b'.') {
        return Some(std::borrow::Cow::Borrowed(token));
    }
    if token.len() > MAX_TOKEN_BYTES.saturating_mul(4).div_ceil(3) {
        return None;
    }
    let json = URL_SAFE_NO_PAD.decode(token).ok()?;
    if json.first() != Some(&b'{') {
        return None;
    }
    Some(std::borrow::Cow::Owned(json))
}

/// Untrusted routing hint only. Verification still checks the signed audience.
pub fn bearer_audience(values: &[&[u8]]) -> Option<String> {
    peek_audience(&bearer(values)?)
}

/// The unverified `aud`, only to pick the verifier; the verifier then checks it.
fn peek_audience(token: &[u8]) -> Option<String> {
    if token.len() > MAX_TOKEN_BYTES {
        return None;
    }
    let payload = if token.first() == Some(&b'{') {
        let doc: Value = serde_json::from_slice(token).ok()?;
        URL_SAFE_NO_PAD.decode(doc.get("payload")?.as_str()?).ok()?
    } else {
        let mut parts = token.split(|b| *b == b'.');
        let _header = parts.next()?;
        URL_SAFE_NO_PAD.decode(parts.next()?).ok()?
    };
    let value: Value = serde_json::from_slice(&payload).ok()?;
    value.get("aud")?.as_str().map(str::to_owned)
}

/// Content type of an accepted picture, by magic bytes (lookup-api.md §5).
#[must_use]
pub fn sniff_picture(bytes: &[u8]) -> Option<&'static str> {
    if bytes.is_empty() || bytes.len() > MAX_PICTURE_BYTES {
        return None;
    }
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if bytes.starts_with(b"\xff\xd8\xff") {
        Some("image/jpeg")
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WEBP") {
        Some("image/webp")
    } else {
        None
    }
}

impl<B: LookupBackend> LookupService<B> {
    /// Builds the service for every application (those without `lookup.enabled` answer
    /// `lookup_disabled`). Tokens are verified against this deployment's own keys.
    pub fn new(
        issuer: &str,
        applications: &[Application],
        keys: &KeySet,
        replicas_hint: u32,
        backend: B,
        now: Instant,
    ) -> Result<Self, JwtError> {
        let replicas = u64::from(replicas_hint.max(1));
        let mut apps = HashMap::new();
        for app in applications {
            let jwks = keys.public_jwks_for(app.algorithm)?;
            // 30 s leeway on `nbf` and `iat` (replica clocks); `exp` is checked with zero
            // leeway separately (lookup-api.md §2 item 1).
            let mut config = VerifierConfig::new(
                issuer,
                app.audience.as_str(),
                verify_alg(app.algorithm),
                KeySource::Pinned(jwks),
            );
            config.format = match app.assertion_format() {
                abalone_core::config::AssertionFormat::Jwt => abalone_verify::AssertionFormat::Jwt,
                abalone_core::config::AssertionFormat::Jws => abalone_verify::AssertionFormat::Jws,
            };
            let verifier =
                Verifier::new(config).map_err(|_| JwtError::NoActiveKey(app.algorithm))?;
            let rate = u64::from(app.lookup.rate_limit_per_second)
                .checked_div(replicas)
                .unwrap_or(0)
                .max(1);
            apps.insert(
                app.audience.clone(),
                LookupApp {
                    verifier,
                    enabled: app.lookup.enabled,
                    claims: app.lookup.claims.clone(),
                    roles: app.roles.clone(),
                    picture: app.lookup.picture,
                    require_mtls: app.lookup.require_mtls,
                    // Typed by form (configuration.md §2.9.2); validation refuses an entry
                    // that is neither form, and one dropped here could match nothing.
                    client_cert_subjects: app
                        .lookup
                        .client_cert_subjects
                        .iter()
                        .filter_map(|s| San::subject(s))
                        .collect(),
                    bucket: Mutex::new(Bucket::new(
                        Rate::new(rate, Duration::from_secs(1), rate.saturating_mul(2)),
                        now,
                    )),
                },
            );
        }
        Ok(Self {
            apps,
            per_sid: Mutex::new(HashMap::new()),
            backend,
        })
    }

    /// The backend.
    pub fn backend(&self) -> &B {
        &self.backend
    }

    fn take_sid(&self, sid: &str, now: Instant) -> Result<(), u64> {
        take_sid_in(&mut lock(&self.per_sid), sid, now)
    }

    /// Answers one request. `now` is the wall clock (token and session times), `mono` the
    /// monotonic clock (rate limits).
    pub async fn handle(
        &self,
        req: &LookupRequest<'_>,
        now: UnixTime,
        mono: Instant,
    ) -> LookupResponse {
        let picture = match req.path {
            IDENTITY_PATH => false,
            PICTURE_PATH => true,
            _ => return error(404, "not_found"),
        };
        if req.method != "GET" {
            let mut r = error(405, "method_not_allowed");
            r.headers.push(("allow", "GET".to_owned()));
            return r;
        }
        // Item 1: the token, verified against this deployment's keys, zero leeway on exp.
        let Some(token) = bearer(req.authorization) else {
            return error(401, "invalid_token");
        };
        let Some(app) = peek_audience(&token).and_then(|aud| self.apps.get(&aud)) else {
            return error(401, "invalid_token");
        };
        let identity: Identity = match app.verifier.verify_token(&token, now.0) {
            Ok(id) if id.exp > now.0 => id,
            _ => return error(401, "invalid_token"),
        };
        // Item 2. Nested tokens never reach here: the verifier refuses any `chain`.
        if !app.enabled {
            return error(403, "lookup_disabled");
        }
        // Item 4, before the store is touched.
        if app.require_mtls {
            let allowed = match req.channel {
                Channel::Plain => false,
                Channel::Tls { client_sans } => client_sans
                    .iter()
                    .any(|san| app.client_cert_subjects.contains(san)),
            };
            if !allowed {
                return error(403, "mtls_required");
            }
        }
        // Item 5. The per-`sid` limit first: a request it refuses never takes from the
        // application's bucket, so one `sid` (one replayed token) cannot spend the budget
        // every other session of the application shares (wave C review JT-02).
        if let Err(retry) = self.take_sid(&identity.sid, mono) {
            return rate_limited(retry);
        }
        if let Err(retry) = lock(&app.bucket).take(mono) {
            return rate_limited(retry);
        }
        // Item 3.
        let session = match self
            .backend
            .session(&identity.sid, &app_audience(app), now)
            .await
        {
            Err(StoreUnavailable) => return error(503, "unavailable"),
            Ok(None) => return error(401, "session_ended"),
            Ok(Some(s)) => s,
        };
        if session.view.absolute_expiry <= now
            || derive_subject(&session.view.principal.idp).0 != identity.sub
        {
            return error(401, "session_ended");
        }
        if picture {
            self.picture(app, &session, now).await
        } else {
            identity_response(app, &identity, &session)
        }
    }

    async fn picture(
        &self,
        app: &LookupApp,
        session: &LookupSession,
        now: UnixTime,
    ) -> LookupResponse {
        if !app.picture || !session.has_picture {
            return error(404, "no_picture");
        }
        let bytes = match self.backend.picture(session, now).await {
            Err(PictureError::Unavailable) => return error(503, "unavailable"),
            Err(PictureError::Provider) => return error(502, "provider_unavailable"),
            Ok(None) => return error(404, "no_picture"),
            Ok(Some(b)) => b,
        };
        let Some(content_type) = sniff_picture(&bytes) else {
            return error(404, "no_picture");
        };
        LookupResponse {
            status: 200,
            headers: vec![
                ("content-type", content_type.to_owned()),
                ("cache-control", "private, max-age=3600".to_owned()),
                ("content-security-policy", "default-src 'none'".to_owned()),
                ("x-content-type-options", "nosniff".to_owned()),
            ],
            body: bytes,
        }
    }
}

fn app_audience(app: &LookupApp) -> String {
    app.verifier.config().audience.clone()
}

fn identity_response(
    app: &LookupApp,
    identity: &Identity,
    session: &LookupSession,
) -> LookupResponse {
    let Ok(mapped) = map_claims(&app.claims, &app.roles, &session.view, Enforcement::Lookup) else {
        return error(503, "unavailable");
    };
    let claims: serde_json::Map<String, Value> = mapped.values.into_iter().collect();
    // Members in the order of lookup-api.md §3; `claims` sorted by name.
    let body = format!(
        r#"{{"ver":1,"aud":{},"sub":{},"sid":{},"session_expires_at":{},"claims":{},"picture":{}}}"#,
        Value::from(app_audience(app)),
        Value::from(identity.sub.as_str()),
        Value::from(identity.sid.as_str()),
        session.view.absolute_expiry.0,
        Value::Object(claims),
        app.picture && session.has_picture,
    );
    LookupResponse {
        status: 200,
        headers: vec![
            ("content-type", "application/json".to_owned()),
            ("cache-control", "private, no-store".to_owned()),
        ],
        body: body.into_bytes(),
    }
}

/// The per-`sid` limiter (lookup-api.md §2): bounded to `MAX_SID_ENTRIES` buckets.
fn take_sid_in(map: &mut HashMap<String, Bucket>, sid: &str, now: Instant) -> Result<(), u64> {
    if !map.contains_key(sid) && map.len() >= MAX_SID_ENTRIES {
        map.retain(|_, b| now.saturating_duration_since(b.last) < Duration::from_secs(60));
        // Still full of buckets active in the last minute: refuse the new `sid` until one
        // ages out. Clearing or evicting would hand a spent `sid` a fresh budget.
        if map.len() >= MAX_SID_ENTRIES {
            return Err(60);
        }
    }
    map.entry(sid.to_owned())
        .or_insert_with(|| {
            Bucket::new(
                Rate::new(
                    PER_SID_PER_MINUTE,
                    Duration::from_secs(60),
                    PER_SID_PER_MINUTE,
                ),
                now,
            )
        })
        .take(now)
}

#[cfg(test)]
mod sid_limit_tests {
    use super::*;

    /// A full limiter refuses new `sid`s rather than dropping buckets: a `sid` that spent
    /// its budget stays limited however many other `sid`s arrive.
    #[test]
    fn full_limiter_keeps_spent_buckets() {
        let now = Instant::now();
        let mut map = HashMap::new();
        for _ in 0..PER_SID_PER_MINUTE {
            assert!(take_sid_in(&mut map, "victim", now).is_ok());
        }
        assert!(take_sid_in(&mut map, "victim", now).is_err());
        let later = now + Duration::from_millis(1);
        for i in 0..MAX_SID_ENTRIES {
            let _ = take_sid_in(&mut map, &format!("other-{i}"), later);
        }
        assert_eq!(map.len(), MAX_SID_ENTRIES);
        assert!(take_sid_in(&mut map, "victim", later).is_err());
        assert_eq!(take_sid_in(&mut map, "newcomer", later), Err(60));
        // Once the other buckets age out, new `sid`s are admitted again.
        let after = later + Duration::from_secs(61);
        assert!(take_sid_in(&mut map, "newcomer", after).is_ok());
    }
}
