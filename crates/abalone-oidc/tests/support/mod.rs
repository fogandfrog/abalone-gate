//! In-process test identity provider and a small browser model, so the login, hop, logout
//! and back-channel flows run without a network. The IdP signs with ES384 and RS256 keys
//! (aws-lc-rs) and serves discovery, JWKS, token and userinfo through the `HttpClient`
//! seam.
// Fixtures: panicking on a broken fixture is the intended failure mode.
#![allow(
    dead_code,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::as_conversions
)]

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use abalone_core::config::Provider;
use abalone_core::policy::{FetchMetadata, OriginHeader, RequestMeta, UnixTime};
use abalone_core::secret::{Key32, SecretBytes};
use abalone_oidc::endpoints::{AuthService, CookieLifetimes, Handled, Origins, ProviderEntry};
use abalone_oidc::pages::Pages;
use abalone_oidc::{HttpClient, OidcError, RelyingParty};
use abalone_session::{
    Backend, MemoryBackend, Sealed, Sealer, SessionSettings, Sessions, StoreError, StoreKey,
    StoreKeys,
};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _, RSA_PKCS1_SHA256,
};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use bytes::Bytes;
use serde_json::{Map, Value, json};

pub const AUTH: &str = "https://auth.test";
pub const APP: &str = "https://app.test";
pub const APP2: &str = "https://app2.test";
pub const APP_B: &str = "https://b.test";

pub fn b64(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

pub fn now() -> UnixTime {
    UnixTime::now()
}

/// Signing keys of the test IdP.
pub struct Keys {
    es: EcdsaKeyPair,
    rs: aws_lc_rs::rsa::KeyPair,
}

impl Keys {
    pub fn generate() -> Self {
        Self {
            es: EcdsaKeyPair::generate(&ECDSA_P384_SHA384_FIXED_SIGNING).unwrap(),
            rs: aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap(),
        }
    }

    pub fn jwks(&self) -> Value {
        let p = self.es.public_key().as_ref();
        let pk = self.rs.public_key();
        json!({"keys": [
            {"kty": "EC", "crv": "P-384", "kid": "es-1", "use": "sig", "alg": "ES384",
             "x": b64(&p[1..49]), "y": b64(&p[49..97])},
            {"kty": "RSA", "kid": "rs-1", "use": "sig", "alg": "RS256",
             "n": b64(pk.modulus().big_endian_without_leading_zero()),
             "e": b64(pk.exponent().big_endian_without_leading_zero())},
        ]})
    }

    /// Signs `claims` with `header` (whose `alg` picks the key: ES384 or RS256).
    pub fn sign(&self, header: &Value, claims: &Value) -> String {
        let input = format!(
            "{}.{}",
            b64(header.to_string().as_bytes()),
            b64(claims.to_string().as_bytes())
        );
        let rng = SystemRandom::new();
        let sig = match header["alg"].as_str() {
            Some("RS256") => {
                let mut sig = vec![0; self.rs.public_modulus_len()];
                self.rs
                    .sign(&RSA_PKCS1_SHA256, &rng, input.as_bytes(), &mut sig)
                    .unwrap();
                sig
            }
            _ => self
                .es
                .sign(&rng, input.as_bytes())
                .unwrap()
                .as_ref()
                .to_vec(),
        };
        format!("{input}.{}", b64(&sig))
    }
}

type Mutator = Box<dyn Fn(&mut Map<String, Value>, &mut Map<String, Value>) + Send + Sync>;
type DocMutator = Box<dyn Fn(&mut Value) + Send + Sync>;

/// Behaviour switches for the next responses.
#[derive(Default)]
pub struct Knobs {
    pub down: bool,
    pub iss_supported: bool,
    /// Discovery names the token endpoint on this host instead.
    pub token_host: Option<String>,
    pub userinfo_sub: Option<String>,
    pub sub: Option<String>,
    pub sid: Option<String>,
    pub alg: Option<&'static str>,
    pub mutate: Option<Mutator>,
    pub raw_id_token: Option<String>,
    /// Key rotation: the JWKS also publishes the ES384 key under this `kid`.
    pub jwks_extra_kid: Option<String>,
    /// Rewrites the JWKS document before it is served.
    pub jwks_mutate: Option<DocMutator>,
    /// Rewrites the discovery document before it is served.
    pub discovery_mutate: Option<DocMutator>,
    /// Every response (or failure, with `down`) comes after this delay: a slow provider,
    /// so concurrent requests overlap.
    pub delay: Option<std::time::Duration>,
}

struct Grant {
    redirect_uri: String,
    challenge: String,
    nonce: String,
}

pub struct TestIdp {
    pub issuer: String,
    pub host: String,
    pub client_id: String,
    pub client_secret: String,
    pub keys: Keys,
    pub knobs: Mutex<Knobs>,
    grants: Mutex<HashMap<String, Grant>>,
    tokens: Mutex<HashMap<String, String>>,
    pub log: Mutex<Vec<String>>,
}

impl TestIdp {
    pub fn new(host: &str, alg: &'static str) -> Arc<Self> {
        Arc::new(Self {
            issuer: format!("https://{host}"),
            host: host.into(),
            client_id: "client-1".into(),
            client_secret: "secret:&=1".into(),
            keys: Keys::generate(),
            knobs: Mutex::new(Knobs {
                iss_supported: true,
                alg: Some(alg),
                ..Knobs::default()
            }),
            grants: Mutex::new(HashMap::new()),
            tokens: Mutex::new(HashMap::new()),
            log: Mutex::new(Vec::new()),
        })
    }

    pub fn knobs(&self) -> std::sync::MutexGuard<'_, Knobs> {
        self.knobs.lock().unwrap()
    }

    /// The browser at the authorization endpoint: the user signs in; returns the callback
    /// query the IdP redirects to.
    pub fn authorize(&self, location: &str) -> String {
        let url = url::Url::parse(location).unwrap();
        assert_eq!(url.host_str(), Some(self.host.as_str()));
        let q: BTreeMap<String, String> = url.query_pairs().into_owned().collect();
        assert_eq!(q["response_type"], "code");
        assert_eq!(q["code_challenge_method"], "S256");
        assert_eq!(q["client_id"], self.client_id);
        assert_eq!(q["state"].len(), 43);
        assert_eq!(q["nonce"].len(), 43);
        let code = b64(&rand32());
        self.grants.lock().unwrap().insert(
            code.clone(),
            Grant {
                redirect_uri: q["redirect_uri"].clone(),
                challenge: q["code_challenge"].clone(),
                nonce: q["nonce"].clone(),
            },
        );
        let mut s = url::form_urlencoded::Serializer::new(String::new());
        s.append_pair("code", &code)
            .append_pair("state", &q["state"]);
        if self.knobs().iss_supported {
            s.append_pair("iss", &self.issuer);
        }
        s.finish()
    }

    pub fn id_token(&self, nonce: &str) -> String {
        let k = self.knobs();
        let t = now().0;
        let mut header = Map::new();
        let alg = k.alg.unwrap_or("ES384");
        header.insert("alg".into(), alg.into());
        header.insert("typ".into(), "JWT".into());
        header.insert(
            "kid".into(),
            if alg == "RS256" { "rs-1" } else { "es-1" }.into(),
        );
        let mut c = Map::new();
        c.insert("iss".into(), self.issuer.clone().into());
        c.insert("sub".into(), k.sub.clone().unwrap_or("alice".into()).into());
        c.insert("aud".into(), self.client_id.clone().into());
        c.insert("exp".into(), (t + 300).into());
        c.insert("iat".into(), t.into());
        c.insert("auth_time".into(), t.into());
        c.insert("nonce".into(), nonce.into());
        c.insert("email".into(), "alice@example.com".into());
        c.insert("email_verified".into(), true.into());
        c.insert("groups".into(), json!(["admins"]));
        if let Some(sid) = &k.sid {
            c.insert("sid".into(), sid.clone().into());
        }
        if let Some(m) = &k.mutate {
            m(&mut header, &mut c);
        }
        if let Some(raw) = &k.raw_id_token {
            return raw.clone();
        }
        self.keys.sign(&Value::Object(header), &Value::Object(c))
    }

    /// A back-channel logout token.
    pub fn logout_token(
        &self,
        extra: impl FnOnce(&mut Map<String, Value>, &mut Map<String, Value>),
    ) -> String {
        let t = now().0;
        let mut header = Map::new();
        header.insert("alg".into(), self.knobs().alg.unwrap_or("ES384").into());
        header.insert("typ".into(), "logout+jwt".into());
        let alg = header["alg"].as_str().unwrap().to_owned();
        header.insert(
            "kid".into(),
            if alg == "RS256" { "rs-1" } else { "es-1" }.into(),
        );
        let mut c = Map::new();
        c.insert("iss".into(), self.issuer.clone().into());
        c.insert("aud".into(), self.client_id.clone().into());
        c.insert("iat".into(), t.into());
        c.insert("exp".into(), (t + 120).into());
        c.insert("jti".into(), b64(&rand32()).into());
        c.insert(
            "events".into(),
            json!({"http://schemas.openid.net/event/backchannel-logout": {}}),
        );
        extra(&mut header, &mut c);
        self.keys.sign(&Value::Object(header), &Value::Object(c))
    }

    fn respond(&self, req: &http::Request<Bytes>) -> http::Response<Bytes> {
        let path = req.uri().path();
        let json_resp = |status: u16, v: Value, extra: Option<(&str, &str)>| {
            let mut b = http::Response::builder()
                .status(status)
                .header("content-type", "application/json");
            if let Some((k, v)) = extra {
                b = b.header(k, v);
            }
            b.body(Bytes::from(v.to_string())).unwrap()
        };
        let base = &self.issuer;
        match (req.method().as_str(), path) {
            ("GET", "/.well-known/openid-configuration") => {
                let k = self.knobs();
                let token_host = k.token_host.clone().unwrap_or(self.host.clone());
                let mut doc = json!({
                    "issuer": base,
                    "authorization_endpoint": format!("{base}/authorize"),
                    "token_endpoint": format!("https://{token_host}/token"),
                    "jwks_uri": format!("{base}/jwks"),
                    "userinfo_endpoint": format!("{base}/userinfo"),
                    "end_session_endpoint": format!("{base}/session/end"),
                    "authorization_response_iss_parameter_supported": k.iss_supported,
                    "code_challenge_methods_supported": ["S256"],
                });
                if let Some(m) = &k.discovery_mutate {
                    m(&mut doc);
                }
                json_resp(200, doc, None)
            }
            ("GET", "/jwks") => {
                let mut set = self.keys.jwks();
                let k = self.knobs();
                if let Some(kid) = k.jwks_extra_kid.clone() {
                    let mut k = set["keys"][0].clone();
                    k["kid"] = kid.into();
                    set["keys"].as_array_mut().unwrap().push(k);
                }
                if let Some(m) = &k.jwks_mutate {
                    m(&mut set);
                }
                drop(k);
                json_resp(200, set, Some(("cache-control", "max-age=600")))
            }
            ("POST", "/token") => {
                let auth = req.headers()["authorization"].to_str().unwrap();
                let expected = format!(
                    "Basic {}",
                    STANDARD.encode(format!(
                        "client-1:{}",
                        url::form_urlencoded::byte_serialize(self.client_secret.as_bytes())
                            .collect::<String>()
                    ))
                );
                if auth != expected {
                    return json_resp(401, json!({"error": "invalid_client"}), None);
                }
                let form: BTreeMap<String, String> = url::form_urlencoded::parse(req.body())
                    .into_owned()
                    .collect();
                let Some(grant) = self.grants.lock().unwrap().remove(&form["code"]) else {
                    return json_resp(400, json!({"error": "invalid_grant"}), None);
                };
                let challenge = abalone_oidc::rp::pkce_challenge(form["code_verifier"].as_bytes());
                if form["grant_type"] != "authorization_code"
                    || form["redirect_uri"] != grant.redirect_uri
                    || challenge != grant.challenge
                {
                    return json_resp(400, json!({"error": "invalid_grant"}), None);
                }
                let at = b64(&rand32());
                let sub = {
                    let k = self.knobs();
                    k.userinfo_sub
                        .clone()
                        .or(k.sub.clone())
                        .unwrap_or("alice".into())
                };
                self.tokens.lock().unwrap().insert(at.clone(), sub);
                json_resp(
                    200,
                    json!({"id_token": self.id_token(&grant.nonce), "access_token": at, "token_type": "Bearer"}),
                    None,
                )
            }
            ("GET", "/userinfo") => {
                let auth = req.headers()["authorization"].to_str().unwrap();
                let at = auth.trim_start_matches("Bearer ");
                match self.tokens.lock().unwrap().get(at) {
                    Some(sub) => {
                        json_resp(200, json!({"sub": sub, "groups": ["from-userinfo"]}), None)
                    }
                    None => json_resp(401, json!({}), None),
                }
            }
            _ => json_resp(404, json!({}), None),
        }
    }
}

pub fn rand32() -> [u8; 32] {
    let mut b = [0; 32];
    aws_lc_rs::rand::fill(&mut b).unwrap();
    b
}

/// The `HttpClient` seam: routes requests to the IdP whose host they name.
#[derive(Clone)]
pub struct Net(pub Vec<Arc<TestIdp>>);

impl HttpClient for Net {
    async fn send(
        &self,
        _provider: &Provider,
        request: http::Request<Bytes>,
    ) -> Result<http::Response<Bytes>, OidcError> {
        let host = request.uri().host().unwrap_or_default().to_owned();
        let idp = self.0.iter().find(|i| i.host == host);
        let Some(idp) = idp else {
            return Err(OidcError::ProviderUnavailable);
        };
        idp.log
            .lock()
            .unwrap()
            .push(format!("{} {}", request.method(), request.uri()));
        let delay = idp.knobs().delay;
        if let Some(d) = delay {
            tokio::time::sleep(d).await;
        }
        if idp.knobs().down {
            return Err(OidcError::ProviderUnavailable);
        }
        Ok(idp.respond(&request))
    }
}

pub fn provider(id: &str, idp: &TestIdp, alg: &str, extra: &str) -> Provider {
    // `extra` may set `backchannel_logout` itself.
    let backchannel = if extra.contains("backchannel_logout") {
        ""
    } else {
        "backchannel_logout = true"
    };
    toml::from_str(&format!(
        r#"
id = "{id}"
issuer = "{}"
endpoint_hosts = ["{}"]
client_id = "client-1"
client_secret_file = "/dev/null"
id_token_algorithms = ["{alg}"]
{backchannel}
{extra}
"#,
        idp.issuer, idp.host
    ))
    .unwrap()
}

pub struct World<B: Backend = MemoryBackend> {
    pub idp_a: Arc<TestIdp>,
    pub idp_b: Arc<TestIdp>,
    pub svc: AuthService<B, Net>,
}

/// A memory backend whose reads (`get_many`) can be made to fail while writes keep
/// working: a store that times out in the middle of a multi-step operation. `fail_wait`
/// makes `WAIT` reach too few replicas, after the writes were applied. `fail_lease` makes
/// every revocation fail to get its connection (all leased, `redis_timeout` reached)
/// while reads and writes keep working.
#[derive(Debug, Default)]
pub struct FlakyBackend {
    pub inner: MemoryBackend,
    pub fail_reads: std::sync::atomic::AtomicBool,
    pub fail_wait: std::sync::atomic::AtomicBool,
    pub fail_lease: std::sync::atomic::AtomicBool,
    /// `put_if_absent` fails for `jti` keys (the back-channel `jti` marker cannot be
    /// written); the logout marker written before the revocation is unaffected.
    pub fail_put_if_absent: std::sync::atomic::AtomicBool,
}

impl Backend for FlakyBackend {
    async fn lease(&self, _replicas: u32) -> Result<abalone_session::Lease<'_, Self>, StoreError> {
        if self.fail_lease.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(StoreError::Timeout);
        }
        Ok(abalone_session::Lease::shared(self))
    }
    async fn put(
        &self,
        key: &StoreKey,
        value: Sealed,
        ttl: std::time::Duration,
    ) -> Result<(), StoreError> {
        self.inner.put(key, value, ttl).await
    }
    async fn put_if_absent(
        &self,
        key: &StoreKey,
        value: Sealed,
        ttl: std::time::Duration,
    ) -> Result<bool, StoreError> {
        if self
            .fail_put_if_absent
            .load(std::sync::atomic::Ordering::SeqCst)
            && key.0.windows(2).any(|w| w == b"j:")
        {
            return Err(StoreError::Timeout);
        }
        self.inner.put_if_absent(key, value, ttl).await
    }
    async fn get_many(&self, keys: &[StoreKey]) -> Result<Vec<Option<Sealed>>, StoreError> {
        if self.fail_reads.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(StoreError::Timeout);
        }
        self.inner.get_many(keys).await
    }
    async fn take_many(&self, keys: &[StoreKey]) -> Result<Vec<Option<Sealed>>, StoreError> {
        self.inner.take_many(keys).await
    }
    async fn compare_and_set(
        &self,
        key: &StoreKey,
        expected: &Sealed,
        new: Sealed,
        ttl: std::time::Duration,
    ) -> Result<bool, StoreError> {
        self.inner.compare_and_set(key, expected, new, ttl).await
    }
    async fn delete_many(&self, keys: &[StoreKey]) -> Result<(), StoreError> {
        self.inner.delete_many(keys).await
    }
    async fn wait_replicated(
        &self,
        replicas: u32,
        timeout: std::time::Duration,
    ) -> Result<(), StoreError> {
        if self.fail_wait.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(StoreError::ReplicationShort);
        }
        self.inner.wait_replicated(replicas, timeout).await
    }
    async fn scan_prefix(&self, prefix: &[u8], limit: usize) -> Result<Vec<StoreKey>, StoreError> {
        self.inner.scan_prefix(prefix, limit).await
    }
}

pub fn sessions() -> Sessions<MemoryBackend> {
    sessions_on(MemoryBackend::new())
}

pub fn sessions_on<B: Backend>(backend: B) -> Sessions<B> {
    Sessions::with_settings(
        backend,
        Sealer::new(StoreKeys::derive(&Key32::new([5; 32]), None).unwrap()),
        SessionSettings::default(),
    )
}

/// Provider `idp-a` (ES384, Logto-like) for app.test and app2.test, `idp-b` (RS256,
/// Google-like) for b.test.
pub fn world(extra_a: &str) -> World {
    world_on(extra_a, MemoryBackend::new())
}

/// [`world`] on another store backend.
pub fn world_on<B: Backend>(extra_a: &str, backend: B) -> World<B> {
    let idp_a = TestIdp::new("idp-a.test", "ES384");
    let idp_b = TestIdp::new("idp-b.test", "RS256");
    let net = Net(vec![idp_a.clone(), idp_b.clone()]);
    let mut providers = BTreeMap::new();
    for (id, idp, alg, extra) in [
        ("idp-a", &idp_a, "ES384", extra_a),
        ("idp-b", &idp_b, "RS256", ""),
    ] {
        let p = provider(id, idp, alg, extra);
        providers.insert(
            id.parse().unwrap(),
            ProviderEntry {
                rp: RelyingParty::new(p, AUTH, net.clone()),
                client_secret: SecretBytes::new(idp.client_secret.clone().into_bytes()),
            },
        );
    }
    let mut apps = BTreeMap::new();
    apps.insert(
        "app.test".to_owned(),
        (APP.to_owned(), "idp-a".parse().unwrap()),
    );
    apps.insert(
        "app2.test".to_owned(),
        (APP2.to_owned(), "idp-a".parse().unwrap()),
    );
    apps.insert(
        "b.test".to_owned(),
        (APP_B.to_owned(), "idp-b".parse().unwrap()),
    );
    let svc = AuthService::new(
        Arc::new(sessions_on(backend)),
        providers,
        Origins {
            auth_origin: AUTH.into(),
            auth_host: "auth.test".into(),
            apps,
            logout_apps: BTreeMap::new(),
        },
        Pages::default(),
        Key32::new([6; 32]),
        CookieLifetimes {
            signin_hop_ttl: 300,
            login_flow_ttl: 600,
        },
        Arc::from(Vec::new()),
    );
    World { idp_a, idp_b, svc }
}

/// A browser: a cookie jar per host, and the client address the proxy resolved for it
/// (`192.0.2.1` unless set).
#[derive(Default, Clone)]
pub struct Browser {
    pub jar: BTreeMap<String, BTreeMap<String, String>>,
    pub ip: Option<std::net::IpAddr>,
}

pub const DEFAULT_IP: &str = "192.0.2.1";

/// The `RequestMeta` and head of a request as the proxy hands them over.
pub fn request_meta(
    method: http::Method,
    url: &str,
    origin: OriginHeader,
    site: Option<&str>,
    navigate: bool,
    ip: std::net::IpAddr,
    headers: &[(&str, String)],
) -> (RequestMeta, http::request::Parts) {
    let parsed = url::Url::parse(url).unwrap();
    let host = parsed.host_str().unwrap().to_owned();
    let mut builder = http::Request::builder().method(method.clone()).uri(url);
    for (k, v) in headers {
        builder = builder.header(*k, v.as_str());
    }
    let (head, ()) = builder.body(()).unwrap().into_parts();
    let meta = RequestMeta {
        method,
        host,
        target: abalone_core::canon::CanonicalTarget {
            path: parsed.path().into(),
            matching_path: parsed.path().into(),
            has_semicolon: false,
            query: parsed.query().map(str::to_owned),
        },
        client_ip: ip,
        fetch: FetchMetadata {
            mode: Some(if navigate { "navigate" } else { "cors" }.into()),
            dest: Some(if navigate { "document" } else { "empty" }.into()),
            site: site.map(str::to_owned),
            accepts_html: navigate,
            html_errors: None,
        },
        origin,
        websocket_upgrade: false,
        cors_preflight: false,
        service_worker_script: false,
    };
    (meta, head)
}

/// A navigation to `url` from [`DEFAULT_IP`], for calling `AuthService::sign_in` the way
/// the gate does.
pub fn nav(url: &str) -> (RequestMeta, http::request::Parts) {
    request_meta(
        http::Method::GET,
        url,
        OriginHeader::Absent,
        Some("cross-site"),
        true,
        DEFAULT_IP.parse().unwrap(),
        &[],
    )
}

pub struct Req<'a> {
    pub method: http::Method,
    pub url: &'a str,
    pub origin: OriginHeader,
    pub site: Option<&'a str>,
    pub body: Bytes,
    pub content_type: Option<&'a str>,
    /// `Sec-Fetch-Mode: navigate` (default) or a script request.
    pub navigate: bool,
}

impl<'a> Req<'a> {
    pub fn get(url: &'a str) -> Self {
        Self {
            method: http::Method::GET,
            url,
            origin: OriginHeader::Absent,
            site: Some("cross-site"),
            body: Bytes::new(),
            content_type: None,
            navigate: true,
        }
    }

    /// A script (`fetch`) request rather than a navigation.
    pub fn fetch(mut self) -> Self {
        self.navigate = false;
        self
    }

    pub fn post(url: &'a str, origin: OriginHeader, body: &str) -> Self {
        Self {
            method: http::Method::POST,
            url,
            origin,
            site: Some("same-origin"),
            body: Bytes::from(body.to_owned()),
            content_type: Some("application/x-www-form-urlencoded"),
            navigate: true,
        }
    }
}

impl Browser {
    pub fn cookie(&self, host: &str, name: &str) -> Option<String> {
        self.jar.get(host)?.get(name).cloned()
    }

    pub fn set(&mut self, host: &str, name: &str, value: &str) {
        self.jar
            .entry(host.into())
            .or_default()
            .insert(name.into(), value.into());
    }

    pub async fn send<B: Backend>(
        &mut self,
        svc: &AuthService<B, Net>,
        req: Req<'_>,
        at: UnixTime,
    ) -> Handled {
        let url = url::Url::parse(req.url).unwrap();
        let host = url.host_str().unwrap().to_owned();
        let mut headers = Vec::new();
        if let Some(cookies) = self.jar.get(&host).filter(|c| !c.is_empty()) {
            let v: Vec<String> = cookies.iter().map(|(k, v)| format!("{k}={v}")).collect();
            headers.push(("cookie", v.join("; ")));
        }
        if let Some(ct) = req.content_type {
            headers.push(("content-type", ct.to_owned()));
        }
        let ip = self.ip.unwrap_or_else(|| DEFAULT_IP.parse().unwrap());
        let (meta, head) = request_meta(
            req.method,
            req.url,
            req.origin,
            req.site,
            req.navigate,
            ip,
            &headers,
        );
        let h = svc
            .handle_public(&meta, &head, &req.body, at)
            .await
            .expect("handled");
        for c in abalone_oidc::endpoints::set_cookies(h.response.headers()) {
            let (pair, attrs) = c.split_once(';').unwrap();
            let (n, v) = pair.split_once('=').unwrap();
            let jar = self.jar.entry(host.clone()).or_default();
            if attrs.contains("Max-Age=0") {
                jar.remove(n);
            } else {
                jar.insert(n.into(), v.into());
            }
        }
        h
    }
}

pub fn location(h: &Handled) -> String {
    h.response.headers()["location"]
        .to_str()
        .unwrap()
        .to_owned()
}

pub fn status(h: &Handled) -> u16 {
    h.response.status().as_u16()
}

/// `AuthService::sign_in` as the gate calls it, for a navigation on `host` from
/// [`DEFAULT_IP`].
pub async fn sign_in<B: Backend>(
    svc: &AuthService<B, Net>,
    host: &str,
    return_path: &str,
    reauth: bool,
    max_auth_age: Option<u64>,
    now: UnixTime,
) -> Result<Handled, StoreError> {
    let (meta, head) = nav(&format!("https://{host}/"));
    svc.sign_in(&meta, &head, return_path, reauth, max_auth_age, now)
        .await
}
