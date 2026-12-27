//! An upstream application behind Abalone, kept small enough to read in one sitting
//! (docs/verifying-abalone-tokens.md walks through it).
//!
//! On every request it verifies the `Abalone-Assertion` header with `abalone-verify`
//! against pinned keys. The first time it sees a `sid`, it calls the lookup API on
//! Abalone's internal TLS listener for extra profile data, checks that the answer is about
//! the verified token (`aud`, `sub`, `sid`), and caches it for that `sid` while tokens of
//! that `sid` keep arriving, never past the session's absolute expiry.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use abalone_verify::{
    Algorithm, HEADER_NAME, Identity, KeySource, MAX_LEEWAY, PublicJwk, Verifier, VerifierConfig,
};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Full, Limited};
use hyper::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE};
use hyper::{Request, Response, StatusCode, Uri};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use serde_json::{Value, json};
use tokio::sync::OnceCell;

/// Settings, from the environment in `main`.
#[derive(Clone, Debug)]
pub struct Settings {
    /// Abalone's `iss`: its auth origin, e.g. `https://auth.example.com`.
    pub issuer: String,
    /// This application's `audience` in Abalone's configuration.
    pub audience: String,
    /// The required signature set configured for this application in Abalone.
    pub algorithm: Algorithm,
    /// Abalone's public keys, pinned (from a saved copy of its JWKS).
    pub keys: Vec<PublicJwk>,
    /// Where the lookup API is; `None` disables it.
    pub lookup: Option<LookupSettings>,
}

/// How to reach the lookup API (lookup-api.md §2). Its answers carry authorization data
/// (`groups`) and get their integrity from TLS alone, so the server certificate must be
/// verified against the deployment's internal CA.
#[derive(Clone, Debug)]
pub enum LookupSettings {
    /// `https://host:port` of Abalone's internal TLS listener, and the internal CA
    /// certificates (PEM) its certificate must chain to. Only these roots are trusted.
    Tls { url: String, ca_pem: Vec<u8> },
    /// `http://host:port` of the plain internal listener, which Abalone serves the lookup
    /// API on only with `[development] allow_insecure`. **Development only**: anything on
    /// the path can read the token and change the answer.
    Insecure { url: String },
}

/// Legacy scalar settings.
pub fn parse_algorithm(s: &str) -> Result<Algorithm, String> {
    Algorithm::configured(&Value::String(s.to_owned()), None)
        .map(|p| p.0)
        .map_err(|e| e.to_string())
}

/// Keep only keys from the configured signature set.
pub fn keys_from_jwks(jwks: &str, algorithm: Algorithm) -> Result<Vec<PublicJwk>, String> {
    let doc: Value = serde_json::from_str(jwks).map_err(|e| format!("JWKS: {e}"))?;
    let keys = doc
        .get("keys")
        .and_then(Value::as_array)
        .ok_or("JWKS: no keys array")?;
    let pinned: Vec<PublicJwk> = keys
        .iter()
        .filter(|k| {
            let name = k.get("alg").and_then(Value::as_str);
            algorithm
                .components()
                .iter()
                .any(|a| name == Some(a.jose_name()))
        })
        .map(|k| PublicJwk(k.to_string()))
        .collect();
    if pinned.is_empty() {
        return Err(format!("JWKS: no {} key", algorithm.jose_name()));
    }
    Ok(pinned)
}

/// A lookup answer, checked against the token it was asked for.
#[derive(Clone, Debug)]
struct Profile {
    sub: String,
    claims: Value,
    session_expires_at: u64,
}

/// The cache entry of one `sid`.
#[derive(Debug, Default)]
struct Entry {
    /// Concurrent first requests share one lookup (single flight).
    profile: OnceCell<Profile>,
    /// `exp` plus leeway of the latest verified token of this `sid`: once it passes with
    /// no newer token, the entry is idle and is looked up again (lookup-api.md §7).
    idle_until: AtomicU64,
}

enum Lookup {
    Found(Profile),
    SessionEnded,
}

const MAX_CACHED_SIDS: usize = 10_000;
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_ANSWER_BYTES: usize = 64 * 1024;

type HttpsClient = Client<HttpsConnector<HttpConnector>, Empty<Bytes>>;

/// The lookup API client: `GET /v1/identity` at one origin.
struct LookupClient {
    client: HttpsClient,
    identity_url: Uri,
}

impl LookupClient {
    /// TLS 1.3 only with the aws-lc-rs provider, as Abalone's own outbound client; in
    /// TLS mode, only the configured CA is trusted and plain `http` is refused.
    fn new(settings: &LookupSettings) -> Result<Self, String> {
        let (url, roots, tls) = match settings {
            LookupSettings::Tls { url, ca_pem } => (url, internal_roots(ca_pem)?, true),
            LookupSettings::Insecure { url } => (url, rustls::RootCertStore::empty(), false),
        };
        let uri: Uri = url
            .parse()
            .map_err(|_| format!("lookup URL {url:?} is not a URL"))?;
        let expected = if tls { "https" } else { "http" };
        if uri.scheme_str() != Some(expected) {
            return Err(if tls {
                format!(
                    "lookup URL {url:?}: the lookup API is reached over TLS (https://); \
                     plaintext is for development only and must be asked for explicitly"
                )
            } else {
                format!("lookup URL {url:?}: insecure mode takes an http:// URL")
            });
        }
        let authority = uri
            .authority()
            .filter(|a| !a.as_str().contains('@'))
            .ok_or_else(|| format!("lookup URL {url:?} has no host, or has userinfo"))?;
        if !matches!(uri.path(), "" | "/") || uri.query().is_some() {
            return Err(format!("lookup URL {url:?}: give the origin only"));
        }
        let identity_url: Uri = format!("{expected}://{authority}/v1/identity")
            .parse()
            .map_err(|_| format!("lookup URL {url:?} is not a URL"))?;

        let mut http = HttpConnector::new();
        http.enforce_http(false);
        http.set_connect_timeout(Some(LOOKUP_TIMEOUT));
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("TLS client: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let builder = HttpsConnectorBuilder::new().with_tls_config(config);
        let builder = if tls {
            builder.https_only()
        } else {
            builder.https_or_http()
        };
        let https = builder.enable_http1().wrap_connector(http);
        Ok(Self {
            client: Client::builder(TokioExecutor::new()).build(https),
            identity_url,
        })
    }
}

/// The internal CA certificates, from PEM. At least one is required.
fn internal_roots(ca_pem: &[u8]) -> Result<rustls::RootCertStore, String> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(ca_pem) {
        let cert = cert.map_err(|e| format!("lookup CA: {e}"))?;
        roots
            .add(cert)
            .map_err(|e| format!("lookup CA certificate: {e}"))?;
    }
    if roots.is_empty() {
        return Err("lookup CA: no certificate".to_owned());
    }
    Ok(roots)
}

/// The application.
pub struct App {
    verifier: Verifier,
    audience: String,
    lookup: Option<LookupClient>,
    profiles: Mutex<HashMap<String, Arc<Entry>>>,
}

impl std::fmt::Debug for App {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("App")
            .field("verifier", &self.verifier)
            .finish_non_exhaustive()
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn json_response(status: StatusCode, body: &Value) -> Response<Full<Bytes>> {
    let mut r = Response::new(Full::new(Bytes::from(body.to_string())));
    *r.status_mut() = status;
    let headers = r.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("application/json"),
    );
    headers.insert(
        CACHE_CONTROL,
        hyper::header::HeaderValue::from_static("no-store"),
    );
    r
}

impl App {
    pub fn new(settings: Settings) -> Result<Self, String> {
        let format = settings.algorithm.default_format();
        Self::with_format(settings, format)
    }
    pub fn with_format(
        settings: Settings,
        format: abalone_verify::AssertionFormat,
    ) -> Result<Self, String> {
        let lookup = settings
            .lookup
            .as_ref()
            .map(LookupClient::new)
            .transpose()?;
        let mut config = VerifierConfig::new(
            settings.issuer,
            settings.audience.clone(),
            settings.algorithm,
            KeySource::Pinned(settings.keys),
        );
        config.format = format;
        Ok(Self {
            verifier: Verifier::new(config).map_err(|e| e.to_string())?,
            audience: settings.audience,
            lookup,
            profiles: Mutex::new(HashMap::new()),
        })
    }

    /// Handles one request.
    pub async fn handle<B>(&self, req: Request<B>) -> Response<Full<Bytes>> {
        self.handle_at(req, now()).await
    }

    /// Handles one request at `now` (Unix seconds).
    pub async fn handle_at<B>(&self, req: Request<B>, now: u64) -> Response<Full<Bytes>> {
        // Every copy of the header: a request with none or two is refused (§10 item 1).
        let values: Vec<&[u8]> = req
            .headers()
            .get_all(HEADER_NAME)
            .iter()
            .map(|v| v.as_bytes())
            .collect();
        let identity = match self.verifier.verify(&values, now) {
            Ok(id) => id,
            // The reason is for the application's own logs, never for the client.
            Err(_) => {
                return json_response(
                    StatusCode::UNAUTHORIZED,
                    &json!({"error": "unauthenticated"}),
                );
            }
        };
        let profile = match (&self.lookup, values.first()) {
            (Some(client), Some(token)) => {
                match self.profile(client, &identity, token, now).await {
                    Ok(Some(p)) => p.claims,
                    // The session ended at Abalone: treat the request as unauthenticated.
                    Ok(None) => {
                        return json_response(
                            StatusCode::UNAUTHORIZED,
                            &json!({"error": "session_ended"}),
                        );
                    }
                    // The lookup API is an enrichment; this example degrades without it.
                    // A refused answer (TLS failure, answer about another token) lands
                    // here too and is never cached.
                    Err(()) => Value::Null,
                }
            }
            _ => Value::Null,
        };
        json_response(
            StatusCode::OK,
            &json!({
                "sub": identity.sub,
                "kind": identity.kind,
                "claims": identity.claims,
                "profile": profile,
            }),
        )
    }

    async fn profile(
        &self,
        client: &LookupClient,
        identity: &Identity,
        token: &[u8],
        now: u64,
    ) -> Result<Option<Profile>, ()> {
        let entry = {
            let mut map = self.profiles.lock().unwrap_or_else(PoisonError::into_inner);
            if !map.contains_key(&identity.sid) && map.len() >= MAX_CACHED_SIDS {
                map.retain(|_, e| e.idle_until.load(Ordering::Relaxed) > now);
                if map.len() >= MAX_CACHED_SIDS {
                    map.clear();
                }
            }
            let e = map.entry(identity.sid.clone()).or_default();
            // Idle: no valid token of this `sid` since the last one expired. Look up again.
            if e.profile.initialized() && e.idle_until.load(Ordering::Relaxed) <= now {
                *e = Arc::default();
            }
            Arc::clone(e)
        };
        // This token was just verified: the entry may serve until it expires (plus the
        // verifier's leeway), and a newer token extends that.
        let bound = identity.exp.saturating_add(MAX_LEEWAY.as_secs());
        entry.idle_until.fetch_max(bound, Ordering::Relaxed);
        let result = entry
            .profile
            .get_or_try_init(|| async {
                match lookup_identity(client, &self.audience, identity, token).await? {
                    Lookup::Found(p) => Ok(p),
                    Lookup::SessionEnded => Err(true),
                }
            })
            .await;
        match result {
            // Never past the session's absolute expiry; the `sub` check is defence in depth
            // (an answer is only cached after the `sid` and `sub` echo matched).
            Ok(p) if p.session_expires_at > now && p.sub == identity.sub => Ok(Some(p.clone())),
            // Expired, ended or failed: forget this `sid`; the next request looks up again.
            other => {
                let mut map = self.profiles.lock().unwrap_or_else(PoisonError::into_inner);
                if map
                    .get(&identity.sid)
                    .is_some_and(|e| Arc::ptr_eq(e, &entry))
                {
                    map.remove(&identity.sid);
                }
                match other {
                    Ok(_) | Err(true) => Ok(None),
                    Err(false) => Err(()),
                }
            }
        }
    }
}

/// `GET /v1/identity` (lookup-api.md §3). `Err(false)`: no usable answer (transport,
/// status, or an answer that is not about this token).
async fn lookup_identity(
    client: &LookupClient,
    audience: &str,
    identity: &Identity,
    token: &[u8],
) -> Result<Lookup, bool> {
    let call = async {
        let bearer = abalone_verify::lookup_authorization(token);
        let req = Request::get(client.identity_url.clone())
            .header(AUTHORIZATION, bearer)
            .body(Empty::<Bytes>::new())
            .map_err(|_| false)?;
        let resp = client.client.request(req).await.map_err(|_| false)?;
        let status = resp.status();
        let body = Limited::new(resp.into_body(), MAX_ANSWER_BYTES)
            .collect()
            .await
            .map_err(|_| false)?
            .to_bytes();
        let body: Value = serde_json::from_slice(&body).map_err(|_| false)?;
        match status {
            StatusCode::OK => checked_answer(&body, audience, identity)
                .map(Lookup::Found)
                .ok_or(false),
            StatusCode::UNAUTHORIZED
                if body.get("error").and_then(Value::as_str) == Some("session_ended") =>
            {
                Ok(Lookup::SessionEnded)
            }
            _ => Err(false),
        }
    };
    tokio::time::timeout(LOOKUP_TIMEOUT, call)
        .await
        .map_err(|_| false)?
}

/// The answer, if it is a version 1 answer about this very token: its echoed `aud`, `sub`
/// and `sid` must equal this application's audience and the verified token's `sub` and
/// `sid` (lookup-api.md §3). An answer about another session, user or application is
/// refused, never cached.
fn checked_answer(body: &Value, audience: &str, identity: &Identity) -> Option<Profile> {
    let field = |name: &str| body.get(name).and_then(Value::as_str);
    let echoes = body.get("ver").and_then(Value::as_u64) == Some(1)
        && field("aud") == Some(audience)
        && field("sub") == Some(identity.sub.as_str())
        && field("sid") == Some(identity.sid.as_str());
    if !echoes {
        return None;
    }
    Some(Profile {
        sub: identity.sub.clone(),
        claims: body.get("claims").filter(|c| c.is_object())?.clone(),
        session_expires_at: body.get("session_expires_at").and_then(Value::as_u64)?,
    })
}
