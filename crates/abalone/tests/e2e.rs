//! End to end: the gateway built as `abalone serve` builds it, on loopback listeners, with
//! the in-process test IdP of abalone-oidc and the example upstream (which verifies the
//! assertion with abalone-verify and calls the lookup API). A browser model follows the
//! redirects over real HTTP/1.1.
//!
//! Runs on the memory store, and again on Redis when `ABALONE_TEST_REDIS_URL` is set.
#![allow(
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::too_many_lines
)]

#[path = "../../abalone-oidc/tests/support/mod.rs"]
mod idp;

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use abalone::admin::{self, Selector};
use abalone::app::{self, Gateway};
use abalone::backend::AnyBackend;
use abalone::outbound::OutboundError;
use abalone::picture::Fetch;
use abalone::rules::JwtRules;
use abalone_core::config;
use abalone_core::validate::{Severity, ValidatedConfig, ValidationOptions, check_with};
use abalone_example_upstream::{App, LookupSettings, Settings, keys_from_jwks, parse_algorithm};
use abalone_telemetry::otlp::Otlp;
use abalone_telemetry::{Capture, LineWriter};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use idp::{Net, TestIdp};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

/// What the test OTLP collector received: (path, protobuf body).
type Received = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDRtest";

// ------------------------------------------------------------------------ fixtures

struct SharedCapture(Arc<Capture>);

impl LineWriter for SharedCapture {
    fn write_line(&self, line: &str) -> bool {
        self.0.write_line(line)
    }
}

/// Picture hosts: `pics.test` serves a PNG; everything is recorded.
#[derive(Default, Clone)]
struct Pics(Arc<Mutex<Vec<String>>>);

impl Fetch for Pics {
    async fn get(
        &self,
        hosts: &[String],
        url: &url::Url,
    ) -> Result<http::Response<Bytes>, OutboundError> {
        self.0.lock().unwrap().push(url.to_string());
        if !hosts.iter().any(|h| Some(h.as_str()) == url.host_str()) {
            return Err(OutboundError::Refused);
        }
        Ok(http::Response::builder()
            .status(200)
            .header("content-type", "image/png")
            .body(Bytes::from_static(PNG))
            .unwrap())
    }
}

fn test_dir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/test-files")
        .join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn secret_file(dir: &Path, name: &str, content: &[u8]) -> String {
    let p = dir.join(name);
    std::fs::write(&p, content).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o400)).unwrap();
    p.display().to_string()
}

/// An HTTP/1.1 server on loopback for one handler.
async fn serve_http<F, Fut>(f: F) -> SocketAddr
where
    F: Fn(http::Request<Incoming>) -> Fut + Clone + Send + Sync + 'static,
    Fut: std::future::Future<Output = http::Response<Full<Bytes>>> + Send,
{
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else { return };
            let f = f.clone();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |r| {
                    let f = f.clone();
                    async move { Ok::<_, std::convert::Infallible>(f(r).await) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    addr
}

/// A WebSocket upstream that accepts every upgrade and echoes bytes.
async fn ws_upstream() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let head = read_head(&mut s).await;
                let key = header_of(&head, "sec-websocket-key").unwrap_or_default();
                let accept = abalone_proxy::websocket_accept(key.as_bytes());
                let resp = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: upgrade\r\nsec-websocket-accept: {accept}\r\n\r\n"
                );
                if s.write_all(resp.as_bytes()).await.is_err() {
                    return;
                }
                let mut buf = vec![0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

async fn read_head(s: &mut TcpStream) -> String {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match s.read(&mut byte).await {
            Ok(1) => head.push(byte[0]),
            _ => break,
        }
    }
    String::from_utf8_lossy(&head).into_owned()
}

fn header_of(head: &str, name: &str) -> Option<String> {
    head.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case(name)
            .then(|| v.trim().to_owned())
    })
}

// ------------------------------------------------------------------------ environment

const CONFIG: &str = r#"
version = 1
[auth]
origin = "https://auth.test"
long_lived_recheck_interval = "300ms"
[session_store]
{STORE}
[telemetry]
log_level = "trace"
deployment = "e2e"
[secrets]
session_encryption_key_file = "{DIR}/session-key"
sid_key_file = "{DIR}/sid-key"
log_hash_key_file = "{DIR}/log-hash-key"

[[providers]]
id = "idp-a"
issuer = "https://idp-a.test"
endpoint_hosts = ["idp-a.test"]
client_id = "client-1"
client_secret_file = "{DIR}/client-secret"
id_token_algorithms = ["ES384"]
backchannel_logout = true
picture_hosts = ["pics.test"]

[[keys]]
alg = "EdDSA"
state = "active"
private_key_file = "{DIR}/ed25519.der"

[[applications]]
id = "app"
audience = "https://app.test"
algorithm = "EdDSA"

[[applications.claims]]
name = "email"
from = "id_token:email"
type = "string"
max_length = 254

[applications.lookup]
enabled = true
picture = true

[[applications.lookup.claims]]
name = "email"
from = "id_token:email"
type = "string"
max_length = 254

[[applications]]
id = "app2"
audience = "https://app2.test"
algorithm = "EdDSA"

[[upstreams]]
id = "app"
url = "http://{APP}"
max_request_header_bytes = "64KiB"

[[upstreams]]
id = "app2"
url = "http://{APP2}"
max_request_header_bytes = "64KiB"

[[upstreams]]
id = "ws"
url = "http://{WS}"
trust_domain = "app"
max_request_header_bytes = "64KiB"

[[routes]]
id = "app"
host = "app.test"
path = "/"
mode = "browser"
upstream = "app"
application = "app"
policy = { allow_any_authenticated = true }

[[routes]]
id = "ws"
host = "app.test"
path = "/ws"
mode = "browser"
upstream = "ws"
application = "app"
policy = { allow_any_authenticated = true }
allow_upgrade = true
recheck_interval = "300ms"

[[routes]]
id = "app2"
host = "app2.test"
path = "/"
mode = "browser"
upstream = "app2"
application = "app2"
policy = { allow_any_authenticated = true }

# The example upstream calls the lookup API over the plain internal listener, which
# serves it only in development (lookup-api.md §2).
[development]
allow_insecure = true
"#;

struct Env {
    public: SocketAddr,
    internal: SocketAddr,
    idp: Arc<TestIdp>,
    gateway: Arc<Gateway<AnyBackend, Net, Pics>>,
    audit: Arc<Capture>,
    /// The last assertion the `app` upstream received.
    assertion: Arc<Mutex<Option<String>>>,
    stop: Option<oneshot::Sender<()>>,
    served: Option<tokio::task::JoinHandle<()>>,
    dir: PathBuf,
    /// What the test OTLP collector received: (path, protobuf body).
    otlp: Received,
}

impl Env {
    async fn start(name: &str, store: &str) -> Self {
        Self::start_with_edge(name, store, "", &[]).await
    }

    async fn start_with_edge(
        name: &str,
        store: &str,
        edge: &str,
        jwks_headers: &[(&str, String)],
    ) -> Self {
        Self::start_config(name, store, edge, jwks_headers, CONFIG).await
    }

    async fn start_config(
        name: &str,
        store: &str,
        edge: &str,
        jwks_headers: &[(&str, String)],
        config_text: &str,
    ) -> Self {
        let key = idp::rand32();
        Self::start_with_key(name, store, edge, jwks_headers, config_text, &key).await
    }

    /// With this `session_encryption_key`, which the replicas of a deployment share.
    async fn start_with_key(
        name: &str,
        store: &str,
        edge: &str,
        jwks_headers: &[(&str, String)],
        config_text: &str,
        session_key: &[u8; 32],
    ) -> Self {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let dir = test_dir(name);
        let idp = TestIdp::new("idp-a.test", "ES384");
        idp.knobs().mutate = Some(Box::new(|_, c| {
            c.insert("picture".into(), "https://pics.test/alice.png".into());
        }));
        let rng = aws_lc_rs::rand::SystemRandom::new();
        for f in ["sid-key", "log-hash-key"] {
            secret_file(&dir, f, &idp::rand32());
        }
        secret_file(&dir, "session-key", session_key);
        secret_file(&dir, "client-secret", idp.client_secret.as_bytes());
        let ed = aws_lc_rs::signature::Ed25519KeyPair::generate_pkcs8v1(&rng).unwrap();
        secret_file(&dir, "ed25519.der", ed.as_ref());

        // Upstreams first: the configuration names their addresses. The example apps
        // pin the JWKS, which exists once the keys are loaded: they are created lazily.
        let apps: Arc<Mutex<HashMap<&'static str, Arc<App>>>> = Arc::default();
        let assertion: Arc<Mutex<Option<String>>> = Arc::default();
        let upstream = |id: &'static str| {
            let apps = Arc::clone(&apps);
            let assertion = Arc::clone(&assertion);
            move |r: http::Request<Incoming>| {
                let apps = Arc::clone(&apps);
                let assertion = Arc::clone(&assertion);
                async move {
                    if id == "app"
                        && let Some(v) = r.headers().get("abalone-assertion")
                    {
                        *assertion.lock().unwrap() = Some(v.to_str().unwrap().to_owned());
                    }
                    let app = apps.lock().unwrap()[id].clone();
                    app.handle(r).await
                }
            }
        };
        let app_addr = serve_http(upstream("app")).await;
        let app2_addr = serve_http(upstream("app2")).await;
        let ws_addr = ws_upstream().await;

        let text = format!("{config_text}\n{edge}")
            .replace("{STORE}", store)
            .replace("{DIR}", &dir.display().to_string())
            .replace("{APP}", &app_addr.to_string())
            .replace("{APP2}", &app2_addr.to_string())
            .replace("{WS}", &ws_addr.to_string());
        let c = config::parse(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
        // Everything validates except what a loopback test needs: loopback upstreams
        // (rule 22) and recheck intervals below the production minimum.
        let report = check_with(&c, ValidationOptions::default(), &JwtRules);
        let unexpected: Vec<String> = report
            .issues
            .iter()
            .filter(|i| i.severity == Severity::Error)
            .filter(|i| i.rule != 22 && !i.at.contains("recheck_interval"))
            .map(ToString::to_string)
            .collect();
        assert!(unexpected.is_empty(), "{unexpected:#?}");
        let validated = ValidatedConfig::assume_valid(c);

        let secrets = abalone::load::secrets(validated.config()).unwrap();
        let backend = abalone::load::backend(validated.config()).unwrap();
        let audit = Arc::new(Capture::default());
        // A test OTLP collector: everything exported is checked for forbidden content.
        let otlp: Received = Arc::default();
        let collector = {
            let otlp = Arc::clone(&otlp);
            serve_http(move |r: http::Request<Incoming>| {
                let otlp = Arc::clone(&otlp);
                async move {
                    let path = r.uri().path().to_owned();
                    let body = r.into_body().collect().await.unwrap().to_bytes();
                    otlp.lock().unwrap().push((path, body.to_vec()));
                    http::Response::builder()
                        .status(200)
                        .header("content-type", "application/x-protobuf")
                        .body(Full::new(Bytes::new()))
                        .unwrap()
                }
            })
            .await
        };
        let ctx = abalone::serve::telemetry(
            validated.config(),
            &secrets,
            None,
            Box::new(abalone_telemetry::Stdout),
            None,
        )
        .context()
        .clone();
        let exporter = Otlp::new(&ctx, Some(&format!("http://{collector}"))).unwrap();
        let telemetry = Arc::new(abalone::serve::telemetry(
            validated.config(),
            &secrets,
            None,
            Box::new(SharedCapture(Arc::clone(&audit))),
            Some(Box::new(exporter)),
        ));
        let gateway = Arc::new(
            app::build(
                validated,
                secrets,
                backend,
                Net(vec![Arc::clone(&idp)]),
                Pics::default(),
                Arc::clone(&telemetry),
            )
            .unwrap(),
        );
        app::announce(
            &telemetry,
            &gateway.shared.core,
            "0".repeat(64).as_str(),
            &gateway.keys,
        );

        let public_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let internal_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let public = public_l.local_addr().unwrap();
        let internal = internal_l.local_addr().unwrap();
        let (stop, rx) = oneshot::channel::<()>();
        let g = Arc::clone(&gateway);
        let served = tokio::spawn(async move {
            g.serve(public_l, internal_l, async {
                let _ = rx.await;
            })
            .await;
        });

        let env = Self {
            public,
            internal,
            idp,
            gateway,
            audit,
            assertion,
            stop: Some(stop),
            served: Some(served),
            dir,
            otlp,
        };
        // The JWKS as a browser would fetch it from the auth origin; the apps pin it.
        let (status, headers, body) = env
            .request(
                "GET",
                "https://auth.test/.abalone/jwks.json",
                jwks_headers,
                Bytes::new(),
            )
            .await;
        assert_eq!(status, 200);
        assert_eq!(headers["content-type"], "application/jwk-set+json");
        let jwks = String::from_utf8(body.to_vec()).unwrap();
        for (id, audience) in [("app", "https://app.test"), ("app2", "https://app2.test")] {
            let alg = parse_algorithm("EdDSA").unwrap();
            let app = App::new(Settings {
                issuer: "https://auth.test".into(),
                audience: audience.into(),
                algorithm: alg,
                keys: keys_from_jwks(&jwks, alg).unwrap(),
                lookup: Some(LookupSettings::Insecure {
                    url: format!("http://{internal}"),
                }),
            })
            .unwrap();
            apps.lock().unwrap().insert(id, Arc::new(app));
        }
        env
    }

    /// One request to `addr` with the Host of `url`.
    async fn request_to(
        &self,
        addr: SocketAddr,
        method: &str,
        url: &str,
        headers: &[(&str, String)],
        body: Bytes,
    ) -> (u16, http::HeaderMap, Bytes) {
        let u = url::Url::parse(url).unwrap();
        let s = TcpStream::connect(addr).await.unwrap();
        let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(s))
            .await
            .unwrap();
        tokio::spawn(conn);
        let path = match u.query() {
            Some(q) => format!("{}?{q}", u.path()),
            None => u.path().to_owned(),
        };
        let mut b = http::Request::builder()
            .method(method)
            .uri(path)
            .header("host", u.host_str().unwrap());
        for (k, v) in headers {
            b = b.header(*k, v);
        }
        let resp = tx
            .send_request(b.body(Full::new(body)).unwrap())
            .await
            .unwrap();
        let (parts, body) = resp.into_parts();
        let body = body.collect().await.unwrap().to_bytes();
        (parts.status.as_u16(), parts.headers, body)
    }

    async fn request(
        &self,
        method: &str,
        url: &str,
        headers: &[(&str, String)],
        body: Bytes,
    ) -> (u16, http::HeaderMap, Bytes) {
        self.request_to(self.public, method, url, headers, body)
            .await
    }

    async fn stop(mut self) {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        if let Some(h) = self.served.take() {
            tokio::time::timeout(Duration::from_secs(40), h)
                .await
                .expect("drains")
                .unwrap();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }

    fn events(&self) -> Vec<String> {
        self.audit
            .audit()
            .iter()
            .map(|v| v["event"].as_str().unwrap().to_owned())
            .collect()
    }
}

// ------------------------------------------------------------------------ browser

#[derive(Default, Clone)]
struct Browser {
    jar: BTreeMap<String, BTreeMap<String, String>>,
}

struct Page {
    status: u16,
    body: Bytes,
    /// Whether the IdP's authorization endpoint was visited.
    visited_idp: bool,
}

impl Browser {
    fn cookie_header(&self, host: &str) -> Option<String> {
        let c = self.jar.get(host).filter(|c| !c.is_empty())?;
        Some(
            c.iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; "),
        )
    }

    fn store(&mut self, host: &str, headers: &http::HeaderMap) {
        for c in headers.get_all("set-cookie") {
            let c = c.to_str().unwrap();
            let (pair, attrs) = c.split_once(';').unwrap_or((c, ""));
            let (n, v) = pair.split_once('=').unwrap();
            let jar = self.jar.entry(host.into()).or_default();
            if attrs.contains("Max-Age=0") {
                jar.remove(n);
            } else {
                jar.insert(n.into(), v.into());
            }
        }
    }

    fn values(&self) -> Vec<String> {
        self.jar
            .values()
            .flat_map(|c| c.values().cloned())
            .collect()
    }

    async fn send(
        &mut self,
        env: &Env,
        method: &str,
        url: &str,
        extra: &[(&str, String)],
        body: &str,
    ) -> (u16, http::HeaderMap, Bytes) {
        let host = url::Url::parse(url).unwrap().host_str().unwrap().to_owned();
        let mut h: Vec<(&str, String)> = extra.to_vec();
        if let Some(c) = self.cookie_header(&host) {
            h.push(("cookie", c));
        }
        let r = env
            .request(method, url, &h, Bytes::from(body.to_owned()))
            .await;
        self.store(&host, &r.1);
        r
    }

    /// A top-level navigation, following redirects through the IdP.
    async fn navigate(&mut self, env: &Env, url: &str) -> Page {
        let nav = [
            ("sec-fetch-mode", "navigate".to_owned()),
            ("sec-fetch-dest", "document".to_owned()),
            ("sec-fetch-site", "none".to_owned()),
            ("accept", "text/html".to_owned()),
        ];
        let mut url = url::Url::parse(url).unwrap();
        let mut visited_idp = false;
        for _ in 0..12 {
            let (status, headers, body) = self.send(env, "GET", url.as_str(), &nav, "").await;
            if !(300..400).contains(&status) {
                return Page {
                    status,
                    body,
                    visited_idp,
                };
            }
            let loc = headers["location"].to_str().unwrap().to_owned();
            let next = url.join(&loc).unwrap();
            if next.host_str() == Some(env.idp.host.as_str()) {
                visited_idp = true;
                let query = env.idp.authorize(next.as_str());
                let redirect: String = next
                    .query_pairs()
                    .find(|(k, _)| k == "redirect_uri")
                    .unwrap()
                    .1
                    .into_owned();
                url = url::Url::parse(&format!("{redirect}?{query}")).unwrap();
            } else {
                url = next;
            }
        }
        panic!("redirect loop at {url}");
    }

    /// `POST /.abalone/logout` on `origin` with the form's CSRF token.
    async fn logout(&mut self, env: &Env, origin: &str) -> (u16, http::HeaderMap, Bytes) {
        let url = format!("{origin}/.abalone/logout");
        let (status, _, page) = self
            .send(
                env,
                "GET",
                &url,
                &[
                    ("sec-fetch-mode", "navigate".into()),
                    ("accept", "text/html".into()),
                ],
                "",
            )
            .await;
        assert_eq!(status, 200);
        let page = String::from_utf8_lossy(&page).into_owned();
        let csrf = page
            .split("name=\"csrf\" value=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap()
            .to_owned();
        self.send(
            env,
            "POST",
            &url,
            &[
                ("origin", origin.to_owned()),
                ("sec-fetch-site", "same-origin".into()),
                ("sec-fetch-mode", "navigate".into()),
                ("content-type", "application/x-www-form-urlencoded".into()),
            ],
            &format!("csrf={csrf}"),
        )
        .await
    }
}

fn body_json(b: &Bytes) -> Value {
    serde_json::from_slice(b).unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(b)))
}

// ------------------------------------------------------------------------ scenario

async fn scenario(env: Env) {
    let mut b = Browser::default();

    // Login on app.test: through the auth origin and the IdP, back to the app, whose
    // example upstream verifies the assertion (abalone-verify) and calls the lookup API.
    let p = b.navigate(&env, "https://app.test/hello").await;
    assert_eq!(p.status, 200, "{}", String::from_utf8_lossy(&p.body));
    assert!(p.visited_idp);
    let v = body_json(&p.body);
    assert!(v["sub"].as_str().unwrap().starts_with("u1."), "{v}");
    assert_eq!(v["claims"]["email"], "alice@example.com");
    assert_eq!(v["profile"]["email"], "alice@example.com", "{v}");

    // Second origin: the central session signs it in without the IdP.
    let p2 = b.navigate(&env, "https://app2.test/").await;
    assert_eq!(p2.status, 200, "{}", String::from_utf8_lossy(&p2.body));
    assert!(!p2.visited_idp);
    let v2 = body_json(&p2.body);
    assert_eq!(v2["sub"], v["sub"], "one subject across applications");

    // Lookup API, directly, with the assertion the app received.
    let assertion = env.assertion.lock().unwrap().clone().unwrap();
    let bearer = [("authorization", format!("Bearer {assertion}"))];
    let lookup = |path: &'static str| {
        let env = &env;
        let bearer = bearer.clone();
        async move {
            env.request_to(
                env.internal,
                "GET",
                &format!("http://abalone.internal{path}"),
                &bearer,
                Bytes::new(),
            )
            .await
        }
    };
    let (s, _, body) = lookup("/v1/identity").await;
    assert_eq!(s, 200, "{}", String::from_utf8_lossy(&body));
    let id = body_json(&body);
    assert_eq!(id["claims"]["email"], "alice@example.com");
    assert_eq!(id["picture"], true, "{id}");
    let (s, h, body) = lookup("/v1/identity/picture").await;
    assert_eq!(s, 200);
    assert_eq!(h["content-type"], "image/png");
    assert_eq!(&body[..], PNG);
    // Even a cached picture requires a valid assertion.
    let paths = ["/v1/identity", "/v1/identity/picture"];
    let forged = [("authorization", format!("Bearer {assertion}x"))];
    for path in paths {
        for headers in [&[][..], &forged[..]] {
            let (s, _, body) = env
                .request_to(
                    env.internal,
                    "GET",
                    &format!("http://abalone.internal{path}"),
                    headers,
                    Bytes::new(),
                )
                .await;
            assert_eq!(s, 401, "{path}");
            assert_eq!(body_json(&body)["error"], "invalid_token", "{path}");
        }
    }

    // Health, readiness, metrics.
    for (path, want) in [("/healthz", 200), ("/readyz", 200), ("/metrics", 200)] {
        let (s, _, _) = env
            .request_to(
                env.internal,
                "GET",
                &format!("http://abalone.internal{path}"),
                &[],
                Bytes::new(),
            )
            .await;
        assert_eq!(s, want, "{path}");
    }
    let (_, _, metrics) = env
        .request_to(
            env.internal,
            "GET",
            "http://abalone.internal/metrics",
            &[],
            Bytes::new(),
        )
        .await;
    let metrics = String::from_utf8(metrics.to_vec()).unwrap();
    assert!(metrics.contains("abalone_requests_total"), "{metrics}");
    assert!(
        metrics.contains("abalone_lookup_requests_total"),
        "{metrics}"
    );

    // A WebSocket closes at the first recheck after the session is revoked.
    let cookie = b.cookie_header("app.test").unwrap();
    let mut ws = TcpStream::connect(env.public).await.unwrap();
    let req = format!(
        "GET /ws HTTP/1.1\r\nhost: app.test\r\nupgrade: websocket\r\nconnection: upgrade\r\n\
         sec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\nsec-websocket-version: 13\r\n\
         origin: https://app.test\r\ncookie: {cookie}\r\n\r\n"
    );
    ws.write_all(req.as_bytes()).await.unwrap();
    let head = read_head(&mut ws).await;
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    ws.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    ws.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping");
    // Still open across a recheck.
    tokio::time::sleep(Duration::from_millis(700)).await;
    ws.write_all(b"pong").await.unwrap();
    ws.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"pong");
    // The administrator revokes the user's sessions (as `abalone sessions revoke --user`).
    let telemetry = &env.gateway.shared.telemetry;
    let sessions = &env.gateway.shared.sessions;
    let alice = Selector::User {
        iss: "https://idp-a.test".into(),
        sub: "alice".into(),
    };
    let listed = admin::list(sessions, telemetry, &alice).await.unwrap();
    assert!(listed.contains("1 session(s)"), "{listed}");
    assert!(listed.contains("https://idp-a.test\talice"), "{listed}");
    let out = admin::revoke(
        sessions,
        telemetry,
        &Selector::User {
            iss: "https://idp-a.test".into(),
            sub: "alice".into(),
        },
    )
    .await
    .unwrap();
    assert_eq!(out, "3 session(s) revoked\n", "central + two origins");
    let closed = tokio::time::timeout(Duration::from_secs(5), async {
        let mut rest = Vec::new();
        ws.read_to_end(&mut rest).await
    })
    .await;
    assert!(closed.is_ok(), "the WebSocket stays open after revocation");
    // The revoked session no longer reaches either app; the lookup API says so.
    for path in paths {
        let (s, _, body) = lookup(path).await;
        assert_eq!(s, 401, "{path}");
        assert_eq!(body_json(&body)["error"], "session_ended", "{path}");
    }
    let p = b.navigate(&env, "https://app2.test/").await;
    assert!(p.visited_idp, "a new login was needed");
    assert_eq!(p.status, 200);

    // Logout from app2: revokes the central session and everything derived from it.
    let (s, h, _) = b.logout(&env, "https://app2.test").await;
    assert_eq!(s, 302);
    let loc = h["location"].to_str().unwrap();
    assert!(loc.starts_with("https://idp-a.test/session/end?"));
    let p = b.navigate(&env, "https://app.test/").await;
    assert!(p.visited_idp, "logged out everywhere");

    // Back-channel logout by provider session id.
    let mut b2 = Browser::default();
    env.idp.knobs().sid = Some("psid-7".into());
    let p = b2.navigate(&env, "https://app.test/").await;
    assert_eq!(p.status, 200);
    let token = env.idp.logout_token(|_, c| {
        c.insert("sid".into(), "psid-7".into());
    });
    let (s, _, body) = env
        .request(
            "POST",
            "https://auth.test/.abalone/oidc/backchannel-logout/idp-a",
            &[("content-type", "application/x-www-form-urlencoded".into())],
            Bytes::from(format!("logout_token={token}")),
        )
        .await;
    assert_eq!(s, 200, "{}", String::from_utf8_lossy(&body));
    let p = b2.navigate(&env, "https://app.test/").await;
    assert!(p.visited_idp, "the back-channel logout ended the session");

    // Audit: the expected events, and nothing secret in any line written.
    let events = env.events();
    for e in [
        "config.loaded",
        "keys.loaded",
        "auth.login.started",
        "auth.login.succeeded",
        "session.created",
        "auth.signin_hop.completed",
        "lookup.served",
        "lookup.denied",
        "admin.sessions_listed",
        "admin.sessions_revoked",
        "connection.closed",
        "session.revoked",
    ] {
        assert!(events.iter().any(|x| x == e), "missing {e} in {events:#?}");
    }
    let closed: Vec<Value> = env
        .audit
        .audit()
        .into_iter()
        .filter(|v| v["event"] == "connection.closed")
        .collect();
    assert_eq!(closed[0]["reason"], "session_revoked", "{closed:?}");
    let lines = env.audit.lines().join("\n");
    let mut secrets = b.values();
    secrets.extend(b2.values());
    secrets.push(assertion.clone());
    secrets.push(token);
    secrets.push("alice@example.com".into());
    secrets.push("psid-7".into());
    secrets.push(env.idp.client_secret.clone());
    for s in secrets.iter().filter(|s| s.len() >= 6) {
        assert!(
            !lines.contains(s.as_str()),
            "{s} written to the log:\n{lines}"
        );
    }
    let (_, _, metrics) = env
        .request_to(
            env.internal,
            "GET",
            "http://abalone.internal/metrics",
            &[],
            Bytes::new(),
        )
        .await;
    let metrics = String::from_utf8(metrics.to_vec()).unwrap();
    for s in secrets.iter().filter(|s| s.len() >= 6) {
        assert!(!metrics.contains(s.as_str()), "{s} in the metrics");
    }
    // Every line is JSON; audit lines carry the schema and a request id where tied to one.
    for l in env.audit.lines() {
        let v: Value = serde_json::from_str(&l).unwrap_or_else(|_| panic!("{l}"));
        if v["event"] == "auth.login.succeeded" {
            assert_eq!(v["request_id"].as_str().unwrap().len(), 32, "{l}");
            assert!(v["session"].as_str().unwrap().starts_with("sh1."), "{l}");
        }
        // Lookup events, on the internal listener: its request ID and TCP peer.
        if v["event"] == "lookup.served" || v["event"] == "lookup.denied" {
            assert_eq!(v["request_id"].as_str().unwrap().len(), 32, "{l}");
            assert_eq!(v["client_ip"], "127.0.0.1", "{l}");
            assert_eq!(v["client_cert"], Value::Null, "{l}");
        }
    }
    let _ = json!(null);

    // Stopping flushes the OTLP exporter: spans, audit records and metrics reached the
    // collector, with the request's trace context and nothing forbidden.
    let otlp = Arc::clone(&env.otlp);
    env.stop().await;
    let got = otlp.lock().unwrap().clone();
    assert!(
        got.iter().any(|(p, _)| p == "/v1/traces"),
        "no spans exported"
    );
    assert!(got.iter().any(|(p, _)| p == "/v1/logs"), "no logs exported");
    assert!(
        got.iter().any(|(p, _)| p == "/v1/metrics"),
        "no metrics exported"
    );
    let all: Vec<u8> = got.iter().flat_map(|(_, b)| b.clone()).collect();
    let contains = |needle: &[u8]| all.windows(needle.len()).any(|w| w == needle);
    assert!(contains(b"auth.login.succeeded"));
    assert!(contains(b"abalone.session_hash"));
    assert!(contains(b"abalone_requests_total"));
    assert!(contains(b"abalone_store_integrity_failures_total"));
    for s in secrets.iter().filter(|s| s.len() >= 6) {
        assert!(!contains(s.as_bytes()), "{s} exported over OTLP");
    }
    // No query string reaches a span: the browser's first request had `?` nowhere, but
    // the IdP callback did; its code must not appear.
    assert!(!contains(b"code="), "a query string was exported");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shared_subnet_jwks_behind_tls_terminating_proxy() {
    // Model the HTTP leg from the edge. Startup fetches and parses the actual JWKS.
    let env = Env::start_with_edge(
        "e2e-shared-subnet",
        "backend = \"memory\"",
        "[trusted_proxies]\npeer_cidrs = [\"127.0.0.0/8\"]",
        &[
            ("x-forwarded-for", "127.0.0.20".into()),
            ("x-forwarded-proto", "https".into()),
        ],
    )
    .await;
    let (status, _, _) = env
        .request(
            "GET",
            "https://auth.test/.abalone/jwks.json",
            &[("x-forwarded-for", "127.0.0.20".into())],
            Bytes::new(),
        )
        .await;
    assert_eq!(status, 400);
    env.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn logout_token_destination_is_bound_to_the_application() {
    let config = CONFIG.replace(
        "audience = \"https://app.test\"",
        r#"audience = "https://app.test"
logout_redirect_uri = "https://portal.test/default"
logout_redirect_uris = ["https://portal.test/exit"]"#,
    );
    let env = Env::start_config("logout-token", "backend = \"memory\"", "", &[], &config).await;
    let issue = [
        ("content-type", "application/json".into()),
        ("origin", "https://app.test".into()),
        ("sec-fetch-site", "same-origin".into()),
    ];
    let post = [
        ("content-type", "application/x-www-form-urlencoded".into()),
        ("origin", "https://app.test".into()),
        ("accept", "text/html".into()),
    ];
    let endpoint = "https://app.test/.abalone/logout/token";
    for (requested, expected) in [
        ("/bye?lang=fr", "https://app.test/bye?lang=fr"),
        ("https://portal.test/exit", "https://portal.test/exit"),
    ] {
        let mut b = Browser::default();
        assert!(b.navigate(&env, "https://app.test/hello").await.visited_idp);
        for (url, fields, body) in [
            (endpoint, &issue, "{}"),
            ("https://app.test/.abalone/logout", &post, ""),
        ] {
            let mut duplicated = fields.to_vec();
            if url != endpoint {
                duplicated.push(("sec-fetch-site", "same-origin".into()));
            }
            duplicated.push(("sec-fetch-site", "same-origin".into()));
            assert_eq!(b.send(&env, "POST", url, &duplicated, body).await.0, 403);
        }
        for bad in [
            "//evil.test",
            "https://evil.test/",
            "https://portal.test/exit?next=evil",
            "https://app.test.evil.test/",
            "/.abalone/logout",
        ] {
            let data = serde_json::json!({"redirect_uri":bad}).to_string();
            assert_eq!(b.send(&env, "POST", endpoint, &issue, &data).await.0, 400);
        }
        let data = serde_json::json!({"redirect_uri":requested,"expires_in":600}).to_string();
        let (status, headers, body) = b.send(&env, "POST", endpoint, &issue, &data).await;
        assert_eq!(status, 200);
        assert_eq!(headers["cache-control"], "no-store");
        let token: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(token["expires_in"], 600);
        let form = format!(
            "csrf={}&redirect_uri=https://evil.test",
            token["csrf_token"].as_str().unwrap()
        );
        let (status, headers, _) = b
            .send(
                &env,
                "POST",
                "https://app.test/.abalone/logout",
                &post,
                &form,
            )
            .await;
        assert_eq!(status, 302);
        let provider = url::Url::parse(headers["location"].to_str().unwrap()).unwrap();
        let params: BTreeMap<_, _> = provider.query_pairs().collect();
        let callback = format!(
            "{}?state={}",
            params["post_logout_redirect_uri"], params["state"]
        );
        let (status, headers, _) = b.send(&env, "GET", &callback, &[], "").await;
        assert_eq!(status, 302);
        assert_eq!(headers["location"], expected);
        assert!(headers.contains_key("set-cookie"));
    }
    env.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn logout_continuation_is_opaque_and_single_use() {
    let config = CONFIG.replace(
        "audience = \"https://app.test\"",
        r#"audience = "https://app.test"
logout_redirect_uri = "https://portal.test/signed-out""#,
    );
    let env = Env::start_config(
        "logout-state",
        "backend = \"memory\"",
        "[pages.redirects]\nsigned_out = \"https://landing.test/bye\"",
        &[],
        &config,
    )
    .await;
    let mut browser = Browser::default();
    assert!(
        browser
            .navigate(&env, "https://app.test/hello")
            .await
            .visited_idp
    );
    let (status, headers, _) = browser.logout(&env, "https://app.test").await;
    assert_eq!(status, 302);
    let provider = url::Url::parse(headers["location"].to_str().unwrap()).unwrap();
    assert!(!provider.as_str().contains("portal.test"));
    let params: BTreeMap<_, _> = provider.query_pairs().collect();
    assert_eq!(
        params["post_logout_redirect_uri"],
        "https://auth.test/.abalone/logged-out"
    );
    assert_eq!(params["state"].len(), 43);
    let callback = format!(
        "{}?state={}",
        params["post_logout_redirect_uri"], params["state"]
    );
    let (_, head, _) = browser.send(&env, "HEAD", &callback, &[], "").await;
    assert!(!head.contains_key("set-cookie"));
    for (suffix, expected) in [
        (
            "&state=duplicate",
            "https://landing.test/bye?code=signed_out",
        ),
        ("", "https://portal.test/signed-out"),
        ("", "https://landing.test/bye?code=signed_out"),
    ] {
        let (status, headers, _) = browser
            .send(&env, "GET", &format!("{callback}{suffix}"), &[], "")
            .await;
        assert_eq!(status, 302);
        assert_eq!(headers["location"], expected);
        assert_eq!(
            headers.contains_key("set-cookie"),
            expected.contains("portal.test")
        );
    }

    // A fresh login before the provider returns supersedes the old session.
    assert!(
        browser
            .navigate(&env, "https://app.test/hello")
            .await
            .visited_idp
    );
    let (_, headers, _) = browser.logout(&env, "https://app.test").await;
    let provider = url::Url::parse(headers["location"].to_str().unwrap()).unwrap();
    let params: BTreeMap<_, _> = provider.query_pairs().collect();
    let stale = format!(
        "{}?state={}",
        params["post_logout_redirect_uri"], params["state"]
    );
    assert!(
        browser
            .navigate(&env, "https://app.test/hello")
            .await
            .visited_idp
    );
    let fresh = browser.cookie_header("auth.test").unwrap();
    let (status, headers, _) = browser.send(&env, "GET", &stale, &[], "").await;
    assert_eq!(status, 403);
    assert!(!headers.contains_key("location"));
    assert!(!headers.contains_key("set-cookie"));
    assert_eq!(browser.cookie_header("auth.test").unwrap(), fresh);
    env.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn logout_form_negotiates_errors_then_ends_sso() {
    let env = Env::start_with_edge(
        "e2e-logout-form",
        "backend = \"memory\"",
        "[pages.redirects]\nsigned_out = \"https://landing.test/bye\"\naccess_denied = \"https://denied.test/denied\"",
        &[],
    ).await;
    let mut browser = Browser::default();
    let (status, headers, _) = browser
        .send(
            &env,
            "POST",
            "https://app.test/",
            &[
                ("accept", "text/html".into()),
                ("origin", "https://app.test".into()),
            ],
            "",
        )
        .await;
    assert_eq!(status, 401);
    assert_eq!(headers["content-type"], "text/html; charset=utf-8");
    assert!(headers.contains_key("www-authenticate"));
    assert!(!headers.contains_key("location"));
    assert!(
        browser
            .navigate(&env, "https://app.test/")
            .await
            .visited_idp
    );
    assert!(
        !browser
            .navigate(&env, "https://app2.test/")
            .await
            .visited_idp
    );
    let (_, headers, _) = browser
        .send(&env, "GET", "https://app.test/.abalone/logout", &[], "")
        .await;
    assert_eq!(
        headers["content-security-policy"],
        "default-src 'none'; style-src 'self'; form-action 'self' https://idp-a.test https://auth.test https://landing.test; frame-ancestors 'none'"
    );
    for (accept, html) in [
        ("text/html,application/xhtml+xml,*/*;q=0.8", true),
        ("text/html;q=0, */*", false),
        ("application/json, text/html;q=0.5", false),
        ("application/json;q=0.2, TEXT/HTML", true),
        ("*/*", false),
        ("application/json", false),
    ] {
        let (status, headers, body) = browser
            .send(
                &env,
                "POST",
                "https://app.test/.abalone/logout",
                &[
                    ("accept", accept.into()),
                    ("origin", "https://app.test".into()),
                    ("sec-fetch-mode", "navigate".into()),
                    ("sec-fetch-dest", "document".into()),
                    ("content-type", "application/x-www-form-urlencoded".into()),
                ],
                "csrf=invalid",
            )
            .await;
        assert_eq!(status, 403);
        assert!(!headers.contains_key("location"));
        if html {
            assert_eq!(headers["content-type"], "text/html; charset=utf-8");
            assert_eq!(headers["referrer-policy"], "no-referrer");
        } else {
            assert_eq!(headers["content-type"], "application/json");
            assert_eq!(body_json(&body)["error"], "access_denied");
        }
    }
    let (status, headers, _) = browser.logout(&env, "https://app.test").await;
    assert_eq!(status, 302);
    let provider = url::Url::parse(headers["location"].to_str().unwrap()).unwrap();
    assert_eq!(provider.host_str(), Some("idp-a.test"));
    assert_eq!(provider.path(), "/session/end");
    let callback = provider
        .query_pairs()
        .find(|(key, _)| key == "post_logout_redirect_uri")
        .unwrap()
        .1;
    assert_eq!(callback, "https://auth.test/.abalone/logged-out");
    let (status, headers, _) = browser.send(&env, "GET", &callback, &[], "").await;
    assert_eq!(status, 302);
    assert_eq!(
        headers["location"],
        "https://landing.test/bye?code=signed_out"
    );
    assert!(
        browser
            .navigate(&env, "https://app2.test/")
            .await
            .visited_idp
    );
    env.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn memory_store_end_to_end() {
    let env = Env::start("e2e-memory", "backend = \"memory\"").await;
    scenario(env).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redis_store_end_to_end() {
    let Ok(url) = std::env::var("ABALONE_TEST_REDIS_URL") else {
        return;
    };
    let env = Env::start(
        "e2e-redis",
        // A single test server has no replica to `WAIT` for.
        &format!("backend = \"redis\"\nredis_url = \"{url}\"\nredis_replicas_ack = 0"),
    )
    .await;
    scenario(env).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires ABALONE_TEST_REDIS_TLS_PRIMARY (host:port), ABALONE_TEST_REDIS_CA_FILE and one TLS replica"]
async fn redis_tls_replication_end_to_end() {
    let primary = std::env::var("ABALONE_TEST_REDIS_TLS_PRIMARY").unwrap();
    let ca = std::env::var("ABALONE_TEST_REDIS_CA_FILE").unwrap();
    let store = format!(
        "backend = \"redis\"\nredis_url = \"rediss://{primary}\"\nredis_ca_file = \"{ca}\"\nredis_replicas_ack = 1"
    );
    let env = Env::start("e2e-redis-tls", &store).await;
    scenario(env).await;
}

/// `redis_replicas_ack = 1` (the default) against a server with no replica: sign-in works
/// (no `WAIT`); a logout deletes the sessions but cannot confirm replication, which is
/// audited as `store.unavailable` with reason `replication` (not a timeout); a
/// back-channel logout is answered 503 so the provider retries.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redis_store_wait_shortfall_end_to_end() {
    let Ok(url) = std::env::var("ABALONE_TEST_REDIS_URL") else {
        return;
    };
    let env = Env::start(
        "e2e-redis-wait",
        &format!("backend = \"redis\"\nredis_url = \"{url}\"\nredis_replicas_ack = 1"),
    )
    .await;
    let mut b = Browser::default();
    env.idp.knobs().sid = Some("psid-wait".into());
    let p = b.navigate(&env, "https://app.test/hello").await;
    assert_eq!(p.status, 200, "{}", String::from_utf8_lossy(&p.body));
    assert!(p.visited_idp);

    let (s, _, _) = b.logout(&env, "https://app.test").await;
    assert_eq!(s, 302);
    let store: Vec<Value> = env
        .audit
        .audit()
        .into_iter()
        .filter(|v| v["event"] == "store.unavailable")
        .collect();
    assert_eq!(store.len(), 1, "{store:?}");
    assert_eq!(store[0]["reason"], "replication", "{store:?}");
    assert_eq!(store[0]["operation"], "login", "{store:?}");
    assert!(!env.events().iter().any(|e| e == "session.revoked"));
    // The deletion itself reached the primary before `WAIT`.
    let p = b.navigate(&env, "https://app.test/").await;
    assert!(p.visited_idp, "the logout ended the session");

    let token = env.idp.logout_token(|_, c| {
        c.insert("sid".into(), "psid-wait".into());
    });
    let (s, _, _) = env
        .request(
            "POST",
            "https://auth.test/.abalone/oidc/backchannel-logout/idp-a",
            &[("content-type", "application/x-www-form-urlencoded".into())],
            Bytes::from(format!("logout_token={token}")),
        )
        .await;
    assert_eq!(s, 503);
    env.stop().await;
}

// ------------------------------------------------------------------------ long-lived re-checks

/// Opens the WebSocket route with `cookie`.
async fn open_ws(env: &Env, cookie: &str) -> TcpStream {
    let mut ws = TcpStream::connect(env.public).await.unwrap();
    let req = format!(
        "GET /ws HTTP/1.1\r\nhost: app.test\r\nupgrade: websocket\r\nconnection: upgrade\r\n\
         sec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\nsec-websocket-version: 13\r\n\
         origin: https://app.test\r\ncookie: {cookie}\r\n\r\n"
    );
    ws.write_all(req.as_bytes()).await.unwrap();
    let head = read_head(&mut ws).await;
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    ws
}

/// The upstream echoes `msg` back: the connection is open.
async fn echoes(ws: &mut TcpStream, msg: &[u8; 4]) -> bool {
    if ws.write_all(msg).await.is_err() {
        return false;
    }
    let mut buf = [0u8; 4];
    matches!(
        tokio::time::timeout(Duration::from_secs(2), ws.read_exact(&mut buf)).await,
        Ok(Ok(_)) if &buf == msg
    )
}

/// Waits until the `abalone_store_up` gauge reads `up` (set by every re-check).
async fn store_gauge(env: &Env, up: bool) {
    let m = env.gateway.shared.telemetry.metrics();
    tokio::time::timeout(Duration::from_secs(5), async {
        while m.store_is_up() != up {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("abalone_store_up never read {up}"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn store_outage_closes_long_lived_after_two_failed_rechecks() {
    use abalone_session::StoreError;
    let env = Env::start("e2e-outage", "backend = \"memory\"").await;
    let AnyBackend::Memory(store) = env.gateway.shared.sessions.backend() else {
        panic!("memory store");
    };
    let mut b = Browser::default();
    let p = b.navigate(&env, "https://app.test/hello").await;
    assert_eq!(p.status, 200, "{}", String::from_utf8_lossy(&p.body));
    let cookie = b.cookie_header("app.test").unwrap();
    let mut ws = open_ws(&env, &cookie).await;
    assert!(echoes(&mut ws, b"ping").await);

    // One failed re-check is tolerated, and a valid one resets the count.
    store.set_failure(Some(StoreError::Connection));
    store_gauge(&env, false).await;
    store.set_failure(None);
    store_gauge(&env, true).await;
    assert!(echoes(&mut ws, b"pong").await, "closed after one failure");
    store.set_failure(Some(StoreError::Connection));
    store_gauge(&env, false).await;
    assert!(
        echoes(&mut ws, b"ping").await,
        "closed after one failure following a valid re-check"
    );

    // The second consecutive failure closes it (re-check every 300 ms).
    let closed = tokio::time::timeout(Duration::from_secs(3), async {
        let mut rest = Vec::new();
        ws.read_to_end(&mut rest).await
    })
    .await;
    assert!(closed.is_ok(), "open after two failed re-checks");
    let audit = env.audit.audit();
    let closed: Vec<&Value> = audit
        .iter()
        .filter(|v| v["event"] == "connection.closed")
        .collect();
    assert_eq!(closed.len(), 1, "{closed:?}");
    assert_eq!(closed[0]["reason"], "store_unavailable", "{closed:?}");
    assert_eq!(closed[0]["outcome"], "success");
    assert_eq!(closed[0]["application"], "app");
    let unavailable: Vec<&Value> = audit
        .iter()
        .filter(|v| v["event"] == "store.unavailable")
        .collect();
    assert!(!unavailable.is_empty());
    assert!(
        unavailable
            .iter()
            .all(|v| v["operation"] == "session_read" && v["reason"] == "connection"),
        "{unavailable:?}"
    );

    // With the store back, a new connection is admitted and stays open.
    store.set_failure(None);
    let mut ws = open_ws(&env, &cookie).await;
    assert!(echoes(&mut ws, b"ping").await);
    drop(ws);
    env.stop().await;
}

/// A TCP relay to `target` that forwards nothing while `stalled` is set: the store then
/// answers nothing, as behind a network partition, instead of failing at once.
async fn stalling_relay(target: String, stalled: Arc<AtomicBool>) -> SocketAddr {
    async fn pump(
        mut from: tokio::net::tcp::OwnedReadHalf,
        mut to: tokio::net::tcp::OwnedWriteHalf,
        stalled: Arc<AtomicBool>,
    ) {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = match from.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            while stalled.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            if to.write_all(&buf[..n]).await.is_err() {
                return;
            }
        }
    }
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((client, _)) = l.accept().await {
            let Ok(server) = TcpStream::connect(&target).await else {
                continue;
            };
            let (cr, cw) = client.into_split();
            let (sr, sw) = server.into_split();
            tokio::spawn(pump(cr, sw, Arc::clone(&stalled)));
            tokio::spawn(pump(sr, cw, Arc::clone(&stalled)));
        }
    });
    addr
}

/// A session store that stops answering, rather than failing at once, still closes a
/// long-lived connection within two re-check intervals of its last valid re-check,
/// however long `redis_timeout` is (configuration.md §2.4; wave C review, CX-RT-02): the
/// re-check still waiting when the next one is due is abandoned, and it and the one due
/// both count as failed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unanswering_store_closes_long_lived_within_two_intervals() {
    let Ok(url) = std::env::var("ABALONE_TEST_REDIS_URL") else {
        return;
    };
    let u = url::Url::parse(&url).unwrap();
    let target = format!("{}:{}", u.host_str().unwrap(), u.port().unwrap_or(6379));
    let stalled = Arc::new(AtomicBool::new(false));
    let relay = stalling_relay(target, Arc::clone(&stalled)).await;
    // `redis_timeout` far beyond the 300 ms interval: re-checks that each waited for it
    // would keep the connection open for over 20 s.
    let env = Env::start(
        "e2e-stalled-store",
        &format!(
            "backend = \"redis\"\nredis_url = \"redis://{relay}\"\nredis_replicas_ack = 0\nredis_timeout = \"10s\""
        ),
    )
    .await;
    let mut b = Browser::default();
    let p = b.navigate(&env, "https://app.test/hello").await;
    assert_eq!(p.status, 200, "{}", String::from_utf8_lossy(&p.body));
    let cookie = b.cookie_header("app.test").unwrap();
    let mut ws = open_ws(&env, &cookie).await;
    assert!(echoes(&mut ws, b"ping").await);
    // Let a re-check or two pass, then stop the store answering.
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(echoes(&mut ws, b"pong").await);
    stalled.store(true, Ordering::SeqCst);
    let stalled_at = std::time::Instant::now();
    let closed = tokio::time::timeout(Duration::from_secs(5), async {
        let mut rest = Vec::new();
        ws.read_to_end(&mut rest).await
    })
    .await;
    let elapsed = stalled_at.elapsed();
    assert!(closed.is_ok(), "open after the store stopped answering");
    // The last valid re-check was due at most one interval before the stall, so the
    // connection closes at most 600 ms after it; the rest is margin for slow runners.
    assert!(elapsed < Duration::from_millis(2000), "{elapsed:?}");
    let audit = env.audit.audit();
    let closed: Vec<&Value> = audit
        .iter()
        .filter(|v| v["event"] == "connection.closed")
        .collect();
    assert_eq!(closed.len(), 1, "{closed:?}");
    assert_eq!(closed[0]["reason"], "store_unavailable", "{closed:?}");
    assert!(
        audit.iter().any(|v| v["event"] == "store.unavailable"
            && v["operation"] == "session_read"
            && v["reason"] == "timeout"),
        "{audit:#?}"
    );
    stalled.store(false, Ordering::SeqCst);
    env.stop().await;
}

/// `session.expired` names the record found expired (audit-events.md §3): idle expiry is
/// the central session's, absolute expiry is found on the origin session record.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_expired_kind() {
    use abalone::gate::expired_kind;
    use abalone_core::policy::UnixTime;
    use abalone_session::{ExpiryKind, SessionId};
    use abalone_telemetry::SessionKind;

    assert_eq!(expired_kind(ExpiryKind::Idle), SessionKind::Central);
    assert_eq!(expired_kind(ExpiryKind::Absolute), SessionKind::Origin);

    let env = Env::start("e2e-expired-kind", "backend = \"memory\"").await;
    let mut b = Browser::default();
    let p = b.navigate(&env, "https://app.test/hello").await;
    assert_eq!(p.status, 200);
    let value = &b.jar["app.test"][abalone_oidc::cookies::SESSION];
    let id = abalone_oidc::cookies::decode32(value)
        .and_then(SessionId::from_bytes)
        .unwrap();
    let sessions = &env.gateway.shared.sessions;
    let settings = sessions.settings();
    let now = UnixTime::now();
    let at = |d: Duration| UnixTime(now.0 + d.as_secs() + 1);
    let origin = "https://app.test";
    let checked = sessions.check_request(&id, origin, now).await;
    assert!(checked.expired.is_none());
    let checked = sessions
        .check_request(&id, origin, at(settings.idle_timeout))
        .await;
    assert_eq!(checked.expired, Some(ExpiryKind::Idle));
    let checked = sessions
        .check_request(&id, origin, at(settings.absolute_timeout))
        .await;
    assert_eq!(checked.expired, Some(ExpiryKind::Absolute));
    env.stop().await;
}

/// See docs/logout.md for the optional, offline Chromium regression.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires Node and Playwright Chromium"]
async fn chromium_logout() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let config = CONFIG.replace(
        "audience = \"https://app2.test\"",
        r#"audience = "https://app2.test"
logout_redirect_uris = ["https://landing.test/custom"]"#,
    );
    let env = Env::start_config(
        "chromium",
        "backend = \"memory\"",
        r#"
[pages]
product_name = "Example & Co"
stylesheet_url = "https://assets.test/live.css"
[pages.redirects]
signed_out = "https://landing.test/bye"
"#,
        &[],
        &config,
    )
    .await;
    let mut jars = Vec::new();
    for _ in 0..2 {
        let mut b = Browser::default();
        assert!(b.navigate(&env, "https://app.test/hello").await.visited_idp);
        assert!(!b.navigate(&env, "https://app2.test/").await.visited_idp);
        jars.push(b.jar);
    }
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["app.test".to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    // Send synthetic cookies and test TLS material through a private pipe.
    let fixture = serde_json::json!({"port":env.public.port(),"jars":jars,
        "key":key.serialize_pem(),"cert":cert.pem()});
    let mut process = Command::new("node")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/logout.cjs"))
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    process
        .stdin
        .take()
        .unwrap()
        .write_all(fixture.to_string().as_bytes())
        .unwrap();
    let status = process.wait().unwrap();
    env.stop().await;
    assert!(status.success());
}

// ------------------------------------------------------------------ request limits (ADR 0016)

/// An upstream that answers at once, or on `/wait` once `release` is notified.
async fn waiting_upstream(release: &Arc<tokio::sync::Notify>) -> SocketAddr {
    let release = Arc::clone(release);
    serve_http(move |r: http::Request<Incoming>| {
        let release = Arc::clone(&release);
        async move {
            if r.uri().path().ends_with("/wait") {
                release.notified().await;
            }
            http::Response::new(Full::new(Bytes::from_static(b"served")))
        }
    })
    .await
}

fn limit(id: &str, key: &str, rest: &str) -> String {
    format!("[[request_limits]]\nid = \"{id}\"\nkey = \"{key}\"\n{rest}\n")
}

/// `n` tokens and no refill worth mentioning during a test.
fn tokens(n: u32) -> String {
    format!("requests = 1\nper = \"1h\"\nburst = {n}")
}

/// A `public` route on `open.test` and a `browser` route at `app.test/limited`, both in
/// front of [`waiting_upstream`].
async fn limited_env(
    name: &str,
    limits: &str,
    open: &str,
    app: &str,
) -> (Env, Arc<tokio::sync::Notify>) {
    let release = Arc::new(tokio::sync::Notify::new());
    let addr = waiting_upstream(&release).await;
    let extra = format!(
        r#"
{limits}
[[upstreams]]
id = "waiting"
url = "http://{addr}"
trust_domain = "app"
max_request_header_bytes = "64KiB"
[[routes]]
id = "open"
host = "open.test"
path = "/"
mode = "public"
upstream = "waiting"
request_limits = [{open}]
[[routes]]
id = "limited"
host = "app.test"
path = "/limited"
mode = "browser"
upstream = "waiting"
application = "app"
policy = {{ allow_any_authenticated = true }}
request_limits = [{app}]
"#
    );
    let env = Env::start_with_edge(name, "backend = \"memory\"", &extra, &[]).await;
    (env, release)
}

async fn metrics(env: &Env) -> String {
    let url = "http://abalone.internal/metrics";
    let (_, _, m) = env
        .request_to(env.internal, "GET", url, &[], Bytes::new())
        .await;
    String::from_utf8(m.to_vec()).unwrap()
}

/// A signed-in browser.
async fn signed_in(env: &Env) -> Browser {
    let mut b = Browser::default();
    assert_eq!(b.navigate(env, "https://app.test/").await.status, 200);
    b
}

const LIMITED: &str = "https://app.test/limited";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_rate_limit_refuses_with_page_or_json() {
    let limits = format!(
        "{}{}",
        limit("per-client", "client_ip", &tokens(2)),
        limit(
            "watch",
            "client_ip",
            &format!("{}\naction = \"observe\"", tokens(1))
        )
    );
    let (env, _) = limited_env(
        "limit-client",
        &limits,
        "\"watch\", \"per-client\"",
        "\"per-client\"",
    )
    .await;
    let url = "https://open.test/x";
    for _ in 0..2 {
        assert_eq!(env.request("GET", url, &[], Bytes::new()).await.0, 200);
    }
    let (status, h, body) = env.request("GET", url, &[], Bytes::new()).await;
    assert_eq!(status, 429);
    assert_eq!(body_json(&body), json!({"error": "request_limited"}));
    assert_eq!(h["cache-control"], "no-store");
    let wait: u64 = h["retry-after"].to_str().unwrap().parse().unwrap();
    assert!((3500..=3600).contains(&wait), "{wait}");
    // A page for a navigation, in the user's language, with the same header.
    let nav = [
        ("sec-fetch-mode", "navigate".to_owned()),
        ("sec-fetch-dest", "document".to_owned()),
        ("accept", "text/html".to_owned()),
        ("accept-language", "fr".to_owned()),
    ];
    let (status, h, body) = env.request("GET", url, &nav, Bytes::new()).await;
    assert_eq!(status, 429);
    assert!(h.contains_key("retry-after"));
    assert!(String::from_utf8_lossy(&body).contains("Trop de requêtes"));
    // The session cookie is not even looked at: sent twice, the answer would clear it.
    let id = "A".repeat(43);
    let twice = format!("__Host-abalone-session={id}; __Host-abalone-session={id}");
    let twice = [("cookie", twice), ("sec-fetch-mode", "cors".to_owned())];
    let (status, h, _) = env.request("GET", LIMITED, &twice, Bytes::new()).await;
    assert_eq!(status, 429);
    assert!(!h.contains_key("set-cookie"));
    let other = "https://app.test/";
    let (status, h, _) = env.request("GET", other, &twice, Bytes::new()).await;
    assert_eq!((status, h.contains_key("set-cookie")), (401, true));
    // The browser route shares the limit: refused before the session matters (no
    // redirect to sign in), while Abalone's own endpoints stay open.
    let (status, _, _) = env.request("GET", LIMITED, &nav, Bytes::new()).await;
    assert_eq!(status, 429);
    let logout = "https://app.test/.abalone/logout";
    assert_eq!(env.request("GET", logout, &nav, Bytes::new()).await.0, 200);

    let m = metrics(&env).await;
    for line in [
        "abalone_request_limited_total{limit=\"per-client\",route=\"open\",action=\"enforce\"} 2",
        "abalone_request_limited_total{limit=\"per-client\",route=\"limited\",action=\"enforce\"} 2",
        "abalone_request_limited_total{limit=\"watch\",route=\"open\",action=\"observe\"} 3",
        "abalone_requests_total{route=\"open\",outcome=\"request_limited\",status_class=\"4xx\"} 2",
    ] {
        assert!(m.contains(line), "{line}\n{m}");
    }
    let refused = env.events().into_iter().filter(|e| e.starts_with("access"));
    assert_eq!(refused.count(), 0, "no audit event");
    env.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn user_limit_follows_the_user_and_anonymous_requests_spend_no_shared_budget() {
    let limits = format!(
        "{}{}",
        limit("per-user", "user", &tokens(3)),
        limit("all", "total", &tokens(4))
    );
    let (env, _) = limited_env("limit-user", &limits, "\"all\"", "\"per-user\", \"all\"").await;
    let mut one = signed_in(&env).await;
    let mut other = signed_in(&env).await;
    assert_ne!(one.values(), other.values(), "two sessions of one user");
    // Requests without a session and preflights never reach `user` nor `total`.
    let api = [("sec-fetch-mode", "cors".to_owned())];
    let preflight = [
        ("origin", "https://app.test".to_owned()),
        ("access-control-request-method", "POST".to_owned()),
    ];
    for _ in 0..6 {
        let r = env.request("GET", LIMITED, &api, Bytes::new()).await;
        assert_eq!(r.0, 401);
        let r = env.request("OPTIONS", LIMITED, &preflight, Bytes::new());
        assert_eq!(r.await.0, 200);
    }
    assert_eq!(one.send(&env, "GET", LIMITED, &api, "").await.0, 200);
    assert_eq!(other.send(&env, "GET", LIMITED, &api, "").await.0, 200);
    assert_eq!(one.send(&env, "GET", LIMITED, &api, "").await.0, 200);
    // Over the user's limit in both sessions, without spending the shared budget.
    for _ in 0..3 {
        assert_eq!(one.send(&env, "GET", LIMITED, &api, "").await.0, 429);
        assert_eq!(other.send(&env, "GET", LIMITED, &api, "").await.0, 429);
    }
    let open = "https://open.test/x";
    assert_eq!(env.request("GET", open, &[], Bytes::new()).await.0, 200);
    let r = env.request("GET", open, &[], Bytes::new()).await;
    assert_eq!(r.0, 429, "a shared rate is still a 429");
    // A limited user can sign out.
    let (status, _, _) = one.logout(&env, "https://app.test").await;
    assert!((200..400).contains(&status), "{status}");
    env.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_limits_hold_a_slot_until_the_request_ends() {
    let limits = format!(
        "{}{}{}",
        limit("client-slots", "client_ip", "concurrent = 3"),
        limit("user-slots", "user", "concurrent = 1"),
        limit("all-slots", "total", "concurrent = 2")
    );
    let (env, release) = limited_env(
        "limit-slots",
        &limits,
        "\"client-slots\", \"all-slots\"",
        "\"client-slots\", \"user-slots\", \"all-slots\"",
    )
    .await;
    let b = signed_in(&env).await;
    let api = [("sec-fetch-mode", "cors".to_owned())];
    // Refusals by a later check give their slots back: more of them than there are slots.
    for _ in 0..5 {
        let r = env.request("GET", LIMITED, &api, Bytes::new()).await;
        assert_eq!(r.0, 401);
    }
    let (env, b) = (&env, &b);
    let wait = "https://app.test/limited/wait";
    let first = async { b.clone().send(env, "GET", wait, &api, "").await.0 };
    let second = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        // The user's only slot is taken.
        for _ in 0..5 {
            let (status, h, _) = b.clone().send(env, "GET", LIMITED, &api, "").await;
            assert_eq!((status, h["retry-after"].to_str().unwrap()), (429, "5"));
        }
        // Another slot of `all-slots`, then none is left: 503, the caller is not at fault.
        let open = env.request("GET", "https://open.test/wait", &[], Bytes::new());
        let third = async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            let url = "https://open.test/x";
            let (status, h, body) = env.request("GET", url, &[], Bytes::new()).await;
            assert_eq!((status, h["retry-after"].to_str().unwrap()), (503, "5"));
            assert_eq!(body_json(&body), json!({"error": "unavailable"}));
            let html = [("accept", "text/html".to_owned())];
            let (status, h, _) = env.request("GET", url, &html, Bytes::new()).await;
            assert_eq!((status, h["retry-after"].to_str().unwrap()), (503, "5"));
            release.notify_waiters();
        };
        tokio::join!(open, third).0.0
    };
    assert_eq!(tokio::join!(first, second), (200, 200));
    // Both have ended: every slot is free again, request after request.
    for _ in 0..10 {
        let r = b.clone().send(env, "GET", LIMITED, &api, "").await;
        assert_eq!(r.0, 200);
    }
}

/// An open WebSocket keeps no slot, since `max_concurrent_upgrades` limits those. A request
/// that only carries the headers of one, and gets an ordinary answer, does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn open_websockets_keep_no_slot() {
    let limits = format!(
        "{}{}",
        limit("rate", "user", &tokens(3)),
        limit("slots", "user", "concurrent = 1")
    );
    let config = CONFIG.replace(
        "allow_upgrade = true\n",
        "allow_upgrade = true\nrequest_limits = [\"slots\", \"rate\"]\n",
    );
    let store = "backend = \"memory\"";
    let env = Env::start_config("limit-ws", store, &limits, &[], &config).await;
    let b = signed_in(&env).await;
    let cookie = b.cookie_header("app.test").unwrap();
    let mut open = Vec::new();
    for _ in 0..3 {
        open.push(open_ws(&env, &cookie).await);
    }
    for ws in &mut open {
        assert!(echoes(ws, b"ping").await);
    }
    let mut ws = TcpStream::connect(env.public).await.unwrap();
    let req = format!(
        "GET /ws HTTP/1.1\r\nhost: app.test\r\nupgrade: websocket\r\nconnection: upgrade\r\n\
         sec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\nsec-websocket-version: 13\r\n\
         origin: https://app.test\r\ncookie: {cookie}\r\n\r\n"
    );
    ws.write_all(req.as_bytes()).await.unwrap();
    let head = read_head(&mut ws).await;
    assert!(head.starts_with("HTTP/1.1 429"), "{head}");
    drop((open, ws));
    env.stop().await;
}

/// A replica of a deployment that counts in Redis: `open.test` and `slow.test`, whose
/// requests end after a second, share `all-slots`.
async fn slots_replica(
    name: &str,
    redis_url: &str,
    prefix: &str,
    replicas: u32,
) -> (Env, Arc<tokio::sync::Notify>) {
    let release = Arc::new(tokio::sync::Notify::new());
    let addr = waiting_upstream(&release).await;
    let store = format!(
        "backend = \"redis\"\nredis_url = \"{redis_url}\"\nredis_replicas_ack = 0\n\
         key_prefix = \"{prefix}\"\nreplicas_hint = {replicas}"
    );
    let mut extra = format!(
        "{}\n[limits]\nshutdown_grace = \"1s\"\n[[upstreams]]\nid = \"waiting\"\nurl = \"http://{addr}\"\nmax_request_header_bytes = \"64KiB\"\n",
        limit("all-slots", "total", "concurrent = 2")
    );
    for (id, timeout) in [("open", "30s"), ("slow", "1s")] {
        extra.push_str(&format!(
            "[[routes]]\nid = \"{id}\"\nhost = \"{id}.test\"\npath = \"/\"\nmode = \"public\"\n\
             upstream = \"waiting\"\nrequest_timeout = \"{timeout}\"\nrequest_limits = [\"all-slots\"]\n"
        ));
    }
    let env = Env::start_with_key(name, &store, &extra, &[], CONFIG, &[9; 32]).await;
    (env, release)
}

/// Keys of slots in the replica's Redis.
async fn slot_keys(env: &Env, prefix: &str) -> usize {
    use abalone_session::Backend;
    let store = env.gateway.shared.sessions.backend();
    let prefix = format!("{prefix}r:");
    let keys = store.scan_prefix(prefix.as_bytes(), 100).await.unwrap();
    keys.len()
}

async fn open_status(env: &Env, path: &str) -> u16 {
    let url = format!("https://{path}");
    env.request("GET", &url, &[], Bytes::new()).await.0
}

/// Waits until `env` admits requests on `open.test` again; how long that took.
async fn admitted_again(env: &Env) -> Duration {
    let start = std::time::Instant::now();
    while open_status(env, "open.test/x").await != 200 {
        assert!(start.elapsed() < Duration::from_secs(20), "still refused");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    start.elapsed()
}

/// A request that waits at the upstream, on a connection of its own.
async fn waiting_request(env: &Env, host: &str) -> TcpStream {
    let mut s = TcpStream::connect(env.public).await.unwrap();
    let req = format!("GET /wait HTTP/1.1\r\nhost: {host}\r\n\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    s
}

fn unique_prefix(name: &str) -> String {
    format!("abalone-test:{name}-{}:", std::process::id())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replicas_share_a_concurrent_limit_however_requests_end() {
    let Ok(url) = std::env::var("ABALONE_TEST_REDIS_URL") else {
        return;
    };
    let prefix = unique_prefix("slots");
    let (a, release_a) = slots_replica("slots-a", &url, &prefix, 2).await;
    let (b, release_b) = slots_replica("slots-b", &url, &prefix, 2).await;
    let settle = || tokio::time::sleep(Duration::from_millis(300));
    // Far below the 30 s after which a lost slot would expire.
    let prompt = Duration::from_secs(5);

    // One open request on each replica: both are full until those complete.
    let held = async {
        tokio::join!(
            open_status(&a, "open.test/wait"),
            open_status(&b, "open.test/wait")
        )
    };
    let refused = async {
        settle().await;
        for env in [&a, &b] {
            assert_eq!(open_status(env, "open.test/x").await, 503);
        }
        assert_eq!(slot_keys(&a, &prefix).await, 1);
        release_a.notify_waiters();
        release_b.notify_waiters();
    };
    assert_eq!(tokio::join!(held, refused).0, (200, 200));
    assert!(admitted_again(&a).await < prompt);
    assert!(admitted_again(&b).await < prompt);

    // The clients go away.
    let clients = [
        waiting_request(&a, "open.test").await,
        waiting_request(&a, "open.test").await,
    ];
    settle().await;
    assert_eq!(open_status(&b, "open.test/x").await, 503);
    drop(clients);
    assert!(admitted_again(&b).await < prompt);

    // The requests time out.
    let slow = async {
        tokio::join!(
            open_status(&a, "slow.test/wait"),
            open_status(&a, "slow.test/wait")
        )
    };
    let refused = async {
        settle().await;
        assert_eq!(open_status(&b, "open.test/x").await, 503);
    };
    assert_eq!(tokio::join!(slow, refused).0, (504, 504));
    assert!(admitted_again(&b).await < prompt);

    // The replica stops with requests still open: they are cut and their slots freed.
    let clients = [
        waiting_request(&a, "open.test").await,
        waiting_request(&a, "open.test").await,
    ];
    settle().await;
    assert_eq!(open_status(&b, "open.test/x").await, 503);
    a.stop().await;
    assert!(admitted_again(&b).await < prompt);
    drop(clients);
    b.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_replica_counts_open_requests_in_memory() {
    let Ok(url) = std::env::var("ABALONE_TEST_REDIS_URL") else {
        return;
    };
    let prefix = unique_prefix("alone");
    let (env, _) = slots_replica("slots-alone", &url, &prefix, 1).await;
    assert!(env.gateway.shared_slots.is_none());
    let clients = [
        waiting_request(&env, "open.test").await,
        waiting_request(&env, "open.test").await,
    ];
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(open_status(&env, "open.test/x").await, 503);
    assert_eq!(slot_keys(&env, &prefix).await, 0);
    drop(clients);
    admitted_again(&env).await;
    env.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_redis_outage_refuses_no_public_request() {
    let Ok(url) = std::env::var("ABALONE_TEST_REDIS_URL") else {
        return;
    };
    let u = url::Url::parse(&url).unwrap();
    let target = format!("{}:{}", u.host_str().unwrap(), u.port().unwrap_or(6379));
    let stalled = Arc::new(AtomicBool::new(false));
    let relay = stalling_relay(target, Arc::clone(&stalled)).await;
    let prefix = unique_prefix("outage");
    let (env, _) = slots_replica("slots-outage", &format!("redis://{relay}"), &prefix, 2).await;
    assert_eq!(open_status(&env, "open.test/x").await, 200);
    stalled.store(true, Ordering::SeqCst);
    for _ in 0..20 {
        assert_eq!(open_status(&env, "open.test/x").await, 200);
    }
    // The limit still holds, in memory.
    let clients = [
        waiting_request(&env, "open.test").await,
        waiting_request(&env, "open.test").await,
    ];
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(open_status(&env, "open.test/x").await, 503);
    let said = |what: &str| {
        let lines = env.audit.lines();
        lines.iter().filter(|l| l.contains(what)).count()
    };
    assert_eq!(said("limits are counted per replica"), 1, "not per request");
    // Only the session store decides this gauge and its audit event.
    assert!(env.gateway.shared.telemetry.metrics().store_is_up());
    assert!(!env.events().iter().any(|e| e == "store.unavailable"));
    stalled.store(false, Ordering::SeqCst);
    let start = std::time::Instant::now();
    while slot_keys(&env, &prefix).await == 0 || said("counted across replicas again") == 0 {
        assert!(start.elapsed() < Duration::from_secs(10), "not put back");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    drop(clients);
    admitted_again(&env).await;
    env.stop().await;
}

/// Requests per second over 32 persistent connections of one signed-in user, with and
/// without the limits ADR 0016 names, in alternating runs. Client, gateway and upstream
/// share the process, so only the comparison means something, not the absolute figures.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "benchmark: run with --release and --nocapture"]
async fn request_limits_throughput() {
    const CONNECTIONS: usize = 32;
    const RUN: Duration = Duration::from_secs(2);
    let rate = "requests = 1000000\nper = \"1s\"";
    let limits = format!(
        "{}{}{}",
        limit("client-rate", "client_ip", rate),
        limit("user-rate", "user", rate),
        limit("user-slots", "user", "concurrent = 10000")
    );
    let free = r#"
[[routes]]
id = "free"
host = "app.test"
path = "/free"
mode = "browser"
upstream = "waiting"
application = "app"
policy = { allow_any_authenticated = true }
[[routes]]
id = "same"
host = "app.test"
path = "/same"
mode = "browser"
upstream = "waiting"
application = "app"
policy = { allow_any_authenticated = true }
"#;
    let ids = "\"client-rate\", \"user-rate\", \"user-slots\"";
    let (env, _) = limited_env("limit-bench", &format!("{limits}{free}"), "", ids).await;
    let cookie = signed_in(&env).await.cookie_header("app.test").unwrap();
    let run = async |path: &'static str| {
        let end = std::time::Instant::now() + RUN;
        let mut tasks = Vec::new();
        for _ in 0..CONNECTIONS {
            let io = TokioIo::new(TcpStream::connect(env.public).await.unwrap());
            let (mut tx, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
            tokio::spawn(conn);
            let cookie = cookie.clone();
            tasks.push(tokio::spawn(async move {
                let mut done = 0u32;
                while std::time::Instant::now() < end {
                    let req = http::Request::get(path)
                        .header("host", "app.test")
                        .header("cookie", &cookie)
                        .body(Full::new(Bytes::new()))
                        .unwrap();
                    tx.ready().await.unwrap();
                    let resp = tx.send_request(req).await.unwrap();
                    assert_eq!(resp.status(), 200);
                    resp.into_body().collect().await.unwrap();
                    done += 1;
                }
                done
            }));
        }
        let mut total = 0;
        for t in tasks {
            total += t.await.unwrap();
        }
        f64::from(total) / RUN.as_secs_f64()
    };
    run("/free").await;
    run("/limited").await;
    // Each round compares neighbours in time, since the machine's speed drifts. `/same` has
    // no limit either: what it differs from `/free` is the noise of the measurement.
    let paths = ["/free", "/same", "/limited"];
    let (mut same, mut limited) = (Vec::new(), Vec::new());
    for i in 0..9 {
        let mut rps = [0.0; 3];
        for k in 0..3 {
            let side = (i + k) % 3;
            rps[side] = run(paths[side]).await;
        }
        eprintln!("{rps:.0?}");
        same.push((rps[1] / rps[0] - 1.0) * 100.0);
        limited.push((rps[2] / rps[0] - 1.0) * 100.0);
    }
    for (what, v) in [("noise", &mut same), ("limits", &mut limited)] {
        v.sort_by(f64::total_cmp);
        eprintln!("{what}: median {:+.1} %, all {v:+.1?}", v[4]);
    }
    env.stop().await;
}
