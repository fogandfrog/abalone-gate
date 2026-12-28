//! Test harness: the proxy with a test gate and endpoints, in-process upstreams on
//! 127.0.0.1, and clients (hyper connection-level, raw sockets, raw HTTP/2 frames).

use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use abalone_core::config;
use abalone_core::policy::{
    ClaimData, Core, Decision, Principal, PrincipalKind, ProviderIdentity, Refusal, RequestMeta,
    SessionDigest, SessionState, SessionView, Subject, UnixTime,
};
use abalone_core::route::RouteIndex;
use abalone_core::validate::ValidatedConfig;
use abalone_proxy::observe::{LongLivedSummary, Observer, RequestId, RequestSummary};
use abalone_proxy::{
    Admission, AssertionHeader, Endpoints, Gate, Proxy, ProxyError, RecheckToken, RequestHold,
    SessionLimitKey, plain_response,
};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Request, Response, StatusCode};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type TBody = UnsyncBoxBody<Bytes, BoxError>;

pub fn empty() -> TBody {
    Empty::<Bytes>::new()
        .map_err(|e: Infallible| -> BoxError { match e {} })
        .boxed_unsync()
}

pub fn full(b: impl Into<Bytes>) -> TBody {
    Full::new(b.into())
        .map_err(|e: Infallible| -> BoxError { match e {} })
        .boxed_unsync()
}

pub async fn text(resp: Response<Incoming>) -> String {
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8_lossy(&b).into_owned()
}

/// Canary planted in requests to check that no Abalone-generated body echoes request data.
pub const CANARY: &str = "c4n4ry7e57";

// ---------------------------------------------------------------- configuration

pub const BASE: &str = r#"
version = 1
[listeners]
external_port = 443
[auth]
origin = "https://auth.example.com"
long_lived_recheck_interval = "200ms"
[session_store]
backend = "memory"
[secrets]
session_encryption_key_file = "/s/a"
sid_key_file = "/s/b"
log_hash_key_file = "/s/c"

[[providers]]
id = "idp"
issuer = "https://idp.example.com"
endpoint_hosts = ["idp.example.com"]
client_id = "abalone"
client_secret_file = "/s/d"
id_token_algorithms = ["EdDSA"]

[[applications]]
id = "app"
audience = "https://app.example.com"

[[upstreams]]
id = "app"
url = "http://{APP}"
response_header_timeout = "2s"
connect_timeout = "1s"

[[upstreams]]
id = "ws"
url = "http://{WS}"

[[upstreams]]
id = "h2"
url = "http://{H2}"
http2 = true

[[upstreams]]
id = "dead"
url = "http://{DEAD}"
connect_timeout = "500ms"

# routing.md §8 host.
[[routes]]
id = "root"
host = "app.example.com"
path = "/"
mode = "browser"
upstream = "app"
application = "app"
policy = { allow_any_authenticated = true }

[[routes]]
id = "static"
host = "app.example.com"
path = "/static"
mode = "public"
upstream = "app"

[[routes]]
id = "health"
host = "app.example.com"
path = "=/health"
mode = "public"
upstream = "app"

[[routes]]
id = "api"
host = "app.example.com"
path = "/api"
mode = "browser"
upstream = "app"
application = "app"
policy = { allow_any_authenticated = true }

[[routes]]
id = "hook"
host = "app.example.com"
path = "/api/v2/webhook"
mode = "upstream-auth"
upstream = "app"

[[routes]]
id = "admin"
host = "app.example.com"
path = "=/admin"
mode = "browser"
upstream = "app"
application = "app"
policy = { allow_groups = ["admins"] }

[[routes]]
id = "ws"
host = "ws.example.com"
path = "/"
mode = "browser"
upstream = "ws"
application = "app"
policy = { allow_any_authenticated = true }
allow_upgrade = true
max_concurrent_upgrades = 10
recheck_interval = "200ms"

[[routes]]
id = "wspub"
host = "wspub.example.com"
path = "/"
mode = "public"
upstream = "ws"
allow_upgrade = true
max_concurrent_upgrades = 2

[[routes]]
id = "wsoff"
host = "wsoff.example.com"
path = "/"
mode = "public"
upstream = "app"

[[routes]]
id = "small"
host = "small.example.com"
path = "/"
mode = "public"
upstream = "app"
max_body = "1KiB"
body_read_timeout = "300ms"
request_timeout = "1s"
stream_max_duration = "1500ms"

[[routes]]
id = "stream"
host = "stream.example.com"
path = "/"
mode = "browser"
upstream = "app"
application = "app"
policy = { allow_any_authenticated = true }
streaming = true
response_headers = { X-Content-Type-Options = "nosniff" }
recheck_interval = "200ms"
request_timeout = "500ms"

[[routes]]
id = "cfg"
host = "cfg.example.com"
path = "/"
mode = "upstream-auth"
upstream = "app"
preserve_host = false
forward_authorization = false
strip_request_headers = ["X-Tenant-*", "x-debug"]

[[routes]]
id = "cacheup"
host = "cacheup.example.com"
path = "/"
mode = "browser"
upstream = "app"
application = "app"
policy = { allow_any_authenticated = true }
cache_control = "upstream"

[[routes]]
id = "pub"
host = "public.example.com"
path = "/"
mode = "public"
upstream = "app"

[[routes]]
id = "h2"
host = "h2.example.com"
path = "/"
mode = "public"
upstream = "h2"

[[routes]]
id = "dead"
host = "dead.example.com"
path = "/"
mode = "public"
upstream = "dead"
"#;

/// Options for one environment.
pub struct Options {
    /// Extra TOML appended to [`BASE`] (more `[limits]`, `[trusted_proxies]`, routes).
    pub extra: String,
    pub app: Handler,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            extra: String::new(),
            app: echo_handler(),
        }
    }
}

impl Options {
    pub fn extra(mut self, toml: &str) -> Self {
        self.extra.push_str(toml);
        self
    }

    pub fn app(mut self, h: Handler) -> Self {
        self.app = h;
        self
    }
}

// ---------------------------------------------------------------- gate

pub struct TestGate {
    core: Arc<Core>,
    pub revoked: Arc<AtomicBool>,
    pub rechecks: AtomicUsize,
    /// How long each re-check takes to answer.
    pub recheck_delay: Mutex<Duration>,
    /// When each re-check started.
    pub recheck_starts: Mutex<Vec<Instant>>,
    /// Re-checks abandoned because the next one was due.
    pub overdue: AtomicUsize,
    /// Holds given to admitted requests and not dropped yet.
    pub held: Arc<AtomicUsize>,
    /// Holds given in all.
    pub holds: AtomicUsize,
}

/// What the test gate gives every request it admits.
struct Hold(Arc<AtomicUsize>);

impl Drop for Hold {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

pub const SESSION_COOKIE: &str = "__Host-abalone-session=valid";

fn view() -> SessionView {
    let now = UnixTime::now();
    SessionView {
        central: SessionDigest([1; 32]),
        provider: "idp".parse().unwrap(),
        principal: Principal {
            sub: Subject("u1.test".to_owned()),
            idp: ProviderIdentity {
                iss: "https://idp.example.com".to_owned(),
                sub: "alice".to_owned(),
            },
            kind: PrincipalKind::User,
        },
        auth_time: now,
        auth_time_asserted: true,
        groups: vec!["staff".to_owned()],
        claims: ClaimData::default(),
        absolute_expiry: UnixTime(now.0 + 3600),
    }
}

fn json(status: StatusCode, body: &str) -> Response<Bytes> {
    let mut r = Response::new(Bytes::from(body.to_owned()));
    *r.status_mut() = status;
    r.headers_mut()
        .insert("content-type", HeaderValue::from_static("application/json"));
    r.headers_mut()
        .insert("cache-control", HeaderValue::from_static("no-store"));
    r
}

impl Gate for TestGate {
    async fn admit(
        &self,
        route: RouteIndex,
        meta: &RequestMeta,
        head: &http::request::Parts,
    ) -> Admission {
        if head.uri.path() == "/denied" {
            return Admission::Respond(json(StatusCode::FORBIDDEN, r#"{"error":"access_denied"}"#));
        }
        if head.uri.path() == "/current-request" {
            let id = abalone_proxy::current_request().map(|r| r.hex());
            return Admission::Respond(json(StatusCode::OK, &id.unwrap_or_default()));
        }
        if head.uri.path() == "/misplaced-assertion" {
            return Admission::Forward {
                assertion: Some(AssertionHeader(HeaderValue::from_static("x"))),
                recheck: None,
                session_key: None,
                extra_response_headers: HeaderMap::new(),
                hold: None,
            };
        }
        if head.uri.path() == "/limited" {
            return Admission::Limited(json(
                StatusCode::TOO_MANY_REQUESTS,
                r#"{"error":"request_limited"}"#,
            ));
        }
        let cookies: Vec<&str> = head
            .headers
            .get_all("cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(';'))
            .map(str::trim)
            .filter(|c| c.starts_with("__Host-abalone-session="))
            .collect();
        let mut extra = HeaderMap::new();
        let session = match cookies.as_slice() {
            [one] if *one == SESSION_COOKIE => SessionState::Valid(Box::new(view())),
            [] | [_] => SessionState::Absent,
            _ => {
                extra.append(
                    "set-cookie",
                    HeaderValue::from_static("__Host-abalone-session=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Lax"),
                );
                SessionState::Absent
            }
        };
        let resp = |r: Response<Bytes>, extra: HeaderMap| {
            let mut r = r;
            for (k, v) in &extra {
                r.headers_mut().append(k.clone(), v.clone());
            }
            Admission::Respond(r)
        };
        match self.core.decide(route, meta, &session, UnixTime::now()) {
            Decision::Forward { assert_for, .. } => {
                let browser = assert_for.is_some();
                self.held.fetch_add(1, Ordering::SeqCst);
                self.holds.fetch_add(1, Ordering::SeqCst);
                Admission::Forward {
                    assertion: assert_for.map(|app| {
                        AssertionHeader(
                            HeaderValue::from_str(&format!("test-assertion-{app}")).unwrap(),
                        )
                    }),
                    recheck: browser.then(|| RecheckToken(Arc::new(()))),
                    session_key: browser.then_some(SessionLimitKey([7; 32])),
                    extra_response_headers: extra,
                    hold: Some(RequestHold(Box::new(Hold(Arc::clone(&self.held))))),
                }
            }
            Decision::SignIn { .. } => {
                let mut r = Response::new(Bytes::new());
                *r.status_mut() = StatusCode::FOUND;
                r.headers_mut().insert(
                    "location",
                    HeaderValue::from_static("https://auth.example.com/.abalone/hop?h=x"),
                );
                resp(r, extra)
            }
            Decision::Unauthenticated => resp(
                json(
                    StatusCode::UNAUTHORIZED,
                    r#"{"error":"authentication_required"}"#,
                ),
                extra,
            ),
            Decision::Forbidden(Refusal::OriginRefused) => resp(
                json(StatusCode::FORBIDDEN, r#"{"error":"origin_refused"}"#),
                extra,
            ),
            Decision::Forbidden(_) => resp(
                json(StatusCode::FORBIDDEN, r#"{"error":"access_denied"}"#),
                extra,
            ),
            Decision::Unavailable => resp(
                json(
                    StatusCode::SERVICE_UNAVAILABLE,
                    r#"{"error":"unavailable"}"#,
                ),
                extra,
            ),
            Decision::Internal => resp(
                json(StatusCode::INTERNAL_SERVER_ERROR, r#"{"error":"internal"}"#),
                extra,
            ),
        }
    }

    async fn recheck(&self, _token: &RecheckToken) -> bool {
        self.rechecks.fetch_add(1, Ordering::SeqCst);
        self.recheck_starts.lock().unwrap().push(Instant::now());
        let delay = *self.recheck_delay.lock().unwrap();
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        !self.revoked.load(Ordering::SeqCst)
    }

    fn recheck_overdue(&self, _token: &RecheckToken) -> bool {
        self.overdue.fetch_add(1, Ordering::SeqCst);
        false
    }

    fn render(&self, error: ProxyError, meta: Option<&RequestMeta>) -> Response<Bytes> {
        let mut r = plain_response(error);
        if meta.is_some_and(RequestMeta::is_navigation) {
            *r.body_mut() =
                Bytes::from_static(b"<!doctype html><title>Abalone</title><p>Error page");
            r.headers_mut()
                .insert("content-type", HeaderValue::from_static("text/html"));
        }
        r
    }
}

pub struct TestEndpoints;

impl Endpoints for TestEndpoints {
    async fn public(
        &self,
        meta: &RequestMeta,
        head: http::request::Parts,
        body: Bytes,
    ) -> Response<Bytes> {
        Response::new(Bytes::from(format!(
            "endpoint {} {} {}",
            meta.host,
            head.uri.path(),
            body.len()
        )))
    }

    async fn internal(&self, head: http::request::Parts, _body: Bytes) -> Response<Bytes> {
        Response::new(Bytes::from(format!("internal {}", head.uri.path())))
    }
}

#[derive(Default)]
pub struct RecObserver {
    pub requests: Mutex<Vec<RequestSummary>>,
    pub long_lived: Mutex<Vec<LongLivedSummary>>,
    /// Internal errors: request, code, source file.
    pub internal: Mutex<Vec<(Option<RequestId>, &'static str, &'static str)>>,
    /// Refused addresses of plaintext upstreams.
    pub refused: Mutex<Vec<(abalone_core::units::Id, std::net::IpAddr)>>,
}

impl Observer for RecObserver {
    fn internal_error(
        &self,
        request_id: Option<&RequestId>,
        code: &'static str,
        at: &'static std::panic::Location<'static>,
    ) {
        let e = (request_id.copied(), code, at.file());
        self.internal.lock().unwrap().push(e);
    }

    fn request_finished(&self, summary: &RequestSummary) {
        self.requests.lock().unwrap().push(summary.clone());
    }

    fn long_lived_closed(&self, summary: &LongLivedSummary) {
        self.long_lived.lock().unwrap().push(summary.clone());
    }

    fn upstream_address_refused(
        &self,
        upstream: &abalone_core::units::Id,
        address: std::net::IpAddr,
    ) {
        self.refused
            .lock()
            .unwrap()
            .push((upstream.clone(), address));
    }
}

// ---------------------------------------------------------------- upstreams

pub type Handler = Arc<
    dyn Fn(Request<Incoming>) -> Pin<Box<dyn Future<Output = Response<TBody>> + Send>>
        + Send
        + Sync,
>;

pub fn handler<F, Fut>(f: F) -> Handler
where
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response<TBody>> + Send + 'static,
{
    Arc::new(move |req| Box::pin(f(req)))
}

/// Answers with the request line and headers it received, one per line.
pub fn echo_handler() -> Handler {
    handler(|req: Request<Incoming>| async move {
        let mut out = format!("{} {} {:?}\n", req.method(), req.uri(), req.version());
        for (k, v) in req.headers() {
            out.push_str(&format!(
                "{}: {}\n",
                k,
                String::from_utf8_lossy(v.as_bytes())
            ));
        }
        let body = req.into_body().collect().await.map(|b| b.to_bytes().len());
        out.push_str(&format!("body-len: {}\n", body.map_or(-1, |n| n as i64)));
        Response::new(full(out))
    })
}

/// An HTTP/1.1 + h2c upstream; counts accepted connections.
pub struct UpstreamServer {
    pub addr: SocketAddr,
    pub connections: Arc<AtomicUsize>,
}

pub async fn spawn_upstream(h: Handler) -> UpstreamServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let connections = Arc::new(AtomicUsize::new(0));
    let count = connections.clone();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = listener.accept().await else {
                return;
            };
            count.fetch_add(1, Ordering::SeqCst);
            let h = h.clone();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req| {
                    let h = h.clone();
                    async move { Ok::<_, Infallible>(h(req).await) }
                });
                let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                    .serve_connection_with_upgrades(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    UpstreamServer { addr, connections }
}

/// A raw WebSocket upstream: reads the head, answers 101 (with a correct accept unless the
/// path is `/bad-accept`; 200 for `/no-101`; 101 with a correct accept but `Upgrade: h2c`
/// for `/wrong-upgrade`), then echoes bytes. Records each request head.
pub struct WsServer {
    pub addr: SocketAddr,
    pub heads: Arc<Mutex<Vec<String>>>,
    pub connections: Arc<AtomicUsize>,
    /// Set when an upstream connection was closed by the proxy.
    pub closed: Arc<AtomicUsize>,
}

pub async fn spawn_ws_upstream() -> WsServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let heads = Arc::new(Mutex::new(Vec::new()));
    let connections = Arc::new(AtomicUsize::new(0));
    let closed = Arc::new(AtomicUsize::new(0));
    let (h, c, cl) = (heads.clone(), connections.clone(), closed.clone());
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            c.fetch_add(1, Ordering::SeqCst);
            let h = h.clone();
            let cl = cl.clone();
            tokio::spawn(async move {
                let head = read_head(&mut s).await;
                h.lock().unwrap().push(head.clone());
                let path = head.split(' ').nth(1).unwrap_or("/").to_owned();
                let key = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("sec-websocket-key")
                            .then(|| v.trim().to_owned())
                    })
                    .unwrap_or_default();
                let accept = abalone_proxy::websocket_accept(key.as_bytes());
                let resp = match path.as_str() {
                    "/no-101" => "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nno".to_owned(),
                    // The body never completes.
                    "/no-101-open" => "HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\nno".to_owned(),
                    "/bad-accept" => "HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: upgrade\r\nsec-websocket-accept: AAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n\r\n".to_owned(),
                    "/wrong-upgrade" => format!("HTTP/1.1 101 Switching Protocols\r\nupgrade: h2c\r\nconnection: upgrade\r\nsec-websocket-accept: {accept}\r\n\r\n"),
                    _ => format!("HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: upgrade\r\nsec-websocket-accept: {accept}\r\nabalone-leak: x\r\nset-cookie: __Host-abalone-session=evil\r\n\r\n"),
                };
                if s.write_all(resp.as_bytes()).await.is_err() {
                    return;
                }
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => {
                            cl.fetch_add(1, Ordering::SeqCst);
                            return;
                        }
                        Ok(n) => {
                            if s.write_all(&buf[..n]).await.is_err() {
                                cl.fetch_add(1, Ordering::SeqCst);
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    WsServer {
        addr,
        heads,
        connections,
        closed,
    }
}

/// Reads an HTTP head up to the blank line.
pub async fn read_head(s: &mut TcpStream) -> String {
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

// ---------------------------------------------------------------- environment

pub struct Env {
    pub addr: SocketAddr,
    pub internal: SocketAddr,
    pub gate: Arc<TestGate>,
    pub observer: Arc<RecObserver>,
    pub app: UpstreamServer,
    pub ws: WsServer,
    shutdown: Option<oneshot::Sender<()>>,
    /// Holds the dead upstream's port (bound, not listening).
    _dead: tokio::net::TcpSocket,
    pub served: Option<tokio::task::JoinHandle<()>>,
}

impl Env {
    pub async fn start(opts: Options) -> Self {
        let app = spawn_upstream(opts.app).await;
        let ws = spawn_ws_upstream().await;
        // Kept alive by its task; nothing to observe on it.
        let h2 = spawn_upstream(echo_handler()).await;
        // A port nobody listens on: connection refused. The socket stays bound (never
        // listening) for the life of the environment, so no other test's listener can take
        // the port meanwhile and turn "refused" into a hang.
        let dead_socket = tokio::net::TcpSocket::new_v4().unwrap();
        dead_socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let dead = dead_socket.local_addr().unwrap();
        let text = format!("{BASE}\n{}", opts.extra)
            .replace("{APP}", &app.addr.to_string())
            .replace("{WS}", &ws.addr.to_string())
            .replace("{H2}", &h2.addr.to_string())
            .replace("{DEAD}", &dead.to_string());
        let core = Arc::new(Core::new(ValidatedConfig::assume_valid(
            config::parse(&text).unwrap_or_else(|e| panic!("{e}\n{text}")),
        )));
        let gate = Arc::new(TestGate {
            core: Arc::clone(&core),
            revoked: Arc::new(AtomicBool::new(false)),
            rechecks: AtomicUsize::new(0),
            recheck_delay: Mutex::new(Duration::ZERO),
            recheck_starts: Mutex::new(Vec::new()),
            overdue: AtomicUsize::new(0),
            held: Arc::default(),
            holds: AtomicUsize::new(0),
        });
        let observer = Arc::new(RecObserver::default());
        let proxy = Proxy::new(
            core.clone(),
            gate.clone(),
            Arc::new(TestEndpoints),
            observer.clone(),
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ilistener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let internal = ilistener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let p = proxy.clone();
        let served = tokio::spawn(async move {
            p.serve_public(listener, async {
                let _ = rx.await;
            })
            .await;
        });
        tokio::spawn(async move {
            proxy
                .serve_internal(ilistener, std::future::pending())
                .await
        });
        Self {
            addr,
            internal,
            gate,
            observer,
            app,
            ws,
            shutdown: Some(tx),
            _dead: dead_socket,
            served: Some(served),
        }
    }

    pub async fn default() -> Self {
        Self::start(Options::default()).await
    }

    /// Starts the graceful shutdown.
    pub fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
    }

    /// A GET over HTTP/1.1 with the given Host and extra headers.
    pub async fn get(
        &self,
        host: &str,
        path: &str,
        headers: &[(&str, &str)],
    ) -> Response<Incoming> {
        let mut b = Request::get(path).header("host", host);
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        h1(self.addr, b.body(empty()).unwrap()).await
    }

    /// GET and return status and body.
    pub async fn get_text(
        &self,
        host: &str,
        path: &str,
        headers: &[(&str, &str)],
    ) -> (StatusCode, String) {
        let resp = self.get(host, path, headers).await;
        let status = resp.status();
        (status, text(resp).await)
    }
}

/// One request on a fresh HTTP/1.1 connection.
pub async fn h1(addr: SocketAddr, req: Request<TBody>) -> Response<Incoming> {
    let s = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(s))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });
    sender.send_request(req).await.unwrap()
}

/// An HTTP/2 (prior knowledge) connection.
pub async fn h2_conn(addr: SocketAddr) -> hyper::client::conn::http2::SendRequest<TBody> {
    let s = TcpStream::connect(addr).await.unwrap();
    let (sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(s))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    sender
}

/// Raw bytes in, whatever comes back before EOF or `wait`. `closed` tells whether the
/// server closed the connection within `wait`.
pub struct Raw {
    pub text: String,
    pub closed: bool,
}

pub async fn raw(addr: SocketAddr, bytes: &[u8], wait: Duration) -> Raw {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(bytes).await.unwrap();
    let mut out = Vec::new();
    let closed = tokio::time::timeout(wait, s.read_to_end(&mut out))
        .await
        .is_ok();
    Raw {
        text: String::from_utf8_lossy(&out).into_owned(),
        closed,
    }
}

/// Status code of the first response in a raw HTTP/1.1 exchange, or 0.
pub fn status_of(raw: &str) -> u16 {
    raw.split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

/// Lines of an echoed upstream request.
pub fn echoed_header<'a>(echo: &'a str, name: &str) -> Vec<&'a str> {
    echo.lines()
        .filter_map(|l| {
            let (k, v) = l.split_once(": ")?;
            k.eq_ignore_ascii_case(name).then_some(v)
        })
        .collect()
}

// ---------------------------------------------------------------- raw HTTP/2

pub mod h2raw {
    use super::*;

    pub const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    pub const DATA: u8 = 0;
    pub const HEADERS: u8 = 1;
    pub const RST_STREAM: u8 = 3;
    pub const SETTINGS: u8 = 4;
    pub const PING: u8 = 6;
    pub const GOAWAY: u8 = 7;
    pub const CONTINUATION: u8 = 9;
    pub const END_STREAM: u8 = 1;
    pub const END_HEADERS: u8 = 4;

    pub fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
        let len = payload.len() as u32;
        let mut f = vec![(len >> 16) as u8, (len >> 8) as u8, len as u8, kind, flags];
        f.extend_from_slice(&stream.to_be_bytes());
        f.extend_from_slice(payload);
        f
    }

    fn int(out: &mut Vec<u8>, prefix_bits: u8, first: u8, mut n: usize) {
        let max = (1usize << prefix_bits) - 1;
        if n < max {
            out.push(first | n as u8);
            return;
        }
        out.push(first | max as u8);
        n -= max;
        while n >= 128 {
            out.push((n % 128 + 128) as u8);
            n /= 128;
        }
        out.push(n as u8);
    }

    /// HPACK literal without indexing, new name, no Huffman.
    pub fn literal(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
        out.push(0);
        int(out, 7, 0, name.len());
        out.extend_from_slice(name);
        int(out, 7, 0, value.len());
        out.extend_from_slice(value);
    }

    pub fn request_block(path: &str, authority: &str, extra: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut b = Vec::new();
        literal(&mut b, b":method", b"GET");
        literal(&mut b, b":scheme", b"http");
        literal(&mut b, b":path", path.as_bytes());
        literal(&mut b, b":authority", authority.as_bytes());
        for (k, v) in extra {
            literal(&mut b, k, v);
        }
        b
    }

    /// Connects and sends the preface and an empty SETTINGS.
    pub async fn connect(addr: SocketAddr) -> TcpStream {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(PREFACE).await.unwrap();
        s.write_all(&frame(SETTINGS, 0, 0, &[])).await.unwrap();
        s
    }

    /// Reads frames until EOF or `wait`; returns (type, flags, stream, payload) tuples and
    /// whether the server closed the connection.
    pub async fn read_frames(
        s: &mut TcpStream,
        wait: Duration,
    ) -> (Vec<(u8, u8, u32, Vec<u8>)>, bool) {
        let mut buf = Vec::new();
        let closed = tokio::time::timeout(wait, async {
            let mut chunk = vec![0u8; 65536];
            loop {
                match s.read(&mut chunk).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            }
        })
        .await
        .is_ok();
        let mut frames = Vec::new();
        let mut rest = &buf[..];
        while rest.len() >= 9 {
            let len = ((rest[0] as usize) << 16) | ((rest[1] as usize) << 8) | rest[2] as usize;
            if rest.len() < 9 + len {
                break;
            }
            let stream = u32::from_be_bytes([rest[5], rest[6], rest[7], rest[8]]) & 0x7fff_ffff;
            frames.push((rest[3], rest[4], stream, rest[9..9 + len].to_vec()));
            rest = &rest[9 + len..];
        }
        (frames, closed)
    }
}

// ---------------------------------------------------------------- streaming bodies

/// A response body that yields `chunk` every `every`, forever, and sets `dropped` when
/// the upstream connection stops polling it (the proxy closed it).
pub struct TickBody {
    pub interval: tokio::time::Interval,
    pub chunk: Bytes,
    pub dropped: Arc<AtomicBool>,
}

impl TickBody {
    pub fn new(every: Duration, chunk: &'static str, dropped: Arc<AtomicBool>) -> Self {
        let mut interval = tokio::time::interval(every);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        Self {
            interval,
            chunk: Bytes::from_static(chunk.as_bytes()),
            dropped,
        }
    }
}

impl Drop for TickBody {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::SeqCst);
    }
}

impl http_body::Body for TickBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, BoxError>>> {
        match self.interval.poll_tick(cx) {
            std::task::Poll::Ready(_) => {
                std::task::Poll::Ready(Some(Ok(http_body::Frame::data(self.chunk.clone()))))
            }
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

/// A response body whose frames are always ready: 64 KiB at a time, forever. Sets
/// `dropped` when the upstream connection stops polling it (the proxy closed it).
pub struct FloodBody {
    chunk: Bytes,
    dropped: Arc<AtomicBool>,
}

impl FloodBody {
    pub fn new(dropped: Arc<AtomicBool>) -> Self {
        Self {
            chunk: Bytes::from(vec![b'x'; 64 * 1024]),
            dropped,
        }
    }
}

impl Drop for FloodBody {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::SeqCst);
    }
}

impl http_body::Body for FloodBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, BoxError>>> {
        std::task::Poll::Ready(Some(Ok(http_body::Frame::data(self.chunk.clone()))))
    }
}

/// An upstream for long-lived and slow responses:
/// - `/sse`: `text/event-stream`, an event every 100 ms;
/// - `/sse-flood`: `text/event-stream`, 64 KiB chunks as fast as they are read;
/// - `/late-sse/<ms>`: as `/sse`, with the response head after `<ms>`;
/// - `/tick`: no content type, no length, a chunk every 100 ms;
/// - `/flood`: no content type, no length, 64 KiB chunks as fast as they are read;
/// - `/slow/<ms>`: answers after `<ms>`;
/// - `/silent`: response head, then nothing;
/// - `/upload`: reads the body and records `ok <len>` or `err` in `log`;
/// - anything else: echo.
pub struct Probe {
    pub dropped: Arc<AtomicBool>,
    pub log: Arc<Mutex<Vec<String>>>,
}

pub fn probe() -> (Handler, Probe) {
    let dropped = Arc::new(AtomicBool::new(false));
    let log = Arc::new(Mutex::new(Vec::new()));
    let (d, l) = (dropped.clone(), log.clone());
    let echo = echo_handler();
    let h = handler(move |req: Request<Incoming>| {
        let d = d.clone();
        let l = l.clone();
        let echo = echo.clone();
        async move {
            let path = req.uri().path().to_owned();
            if path == "/flood" || path == "/sse-flood" {
                let mut r = Response::new(FloodBody::new(d).boxed_unsync());
                if path == "/sse-flood" {
                    r.headers_mut().insert(
                        "content-type",
                        HeaderValue::from_static("text/event-stream"),
                    );
                }
                return r;
            }
            if let Some(ms) = path.strip_prefix("/late-sse/") {
                tokio::time::sleep(Duration::from_millis(ms.parse().unwrap())).await;
                let mut r = Response::new(
                    TickBody::new(Duration::from_millis(100), "data: x\n\n", d).boxed_unsync(),
                );
                r.headers_mut().insert(
                    "content-type",
                    HeaderValue::from_static("text/event-stream"),
                );
                return r;
            }
            if path == "/sse" {
                let mut r = Response::new(
                    TickBody::new(Duration::from_millis(100), "data: x\n\n", d).boxed_unsync(),
                );
                r.headers_mut().insert(
                    "content-type",
                    HeaderValue::from_static("text/event-stream"),
                );
                return r;
            }
            if path == "/tick" {
                return Response::new(
                    TickBody::new(Duration::from_millis(100), "x", d).boxed_unsync(),
                );
            }
            if path == "/silent" {
                return Response::new(
                    TickBody::new(Duration::from_secs(3600), "x", d).boxed_unsync(),
                );
            }
            if let Some(ms) = path.strip_prefix("/slow/") {
                tokio::time::sleep(Duration::from_millis(ms.parse().unwrap())).await;
                return Response::new(full("slow"));
            }
            if path == "/upload" {
                let entry = match req.into_body().collect().await {
                    Ok(b) => format!("ok {}", b.to_bytes().len()),
                    Err(_) => "err".to_owned(),
                };
                l.lock().unwrap().push(entry);
                return Response::new(full("uploaded"));
            }
            echo(req).await
        }
    });
    (h, Probe { dropped, log })
}

/// Polls `cond` every 20 ms for up to `max`.
pub async fn eventually(max: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let start = Instant::now();
    while start.elapsed() < max {
        if cond() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    cond()
}
