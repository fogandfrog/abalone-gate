//! Connection-task cleanup (Codex review CX-P4-01): an upgrade is accepted and its tunnel
//! registered, but the `101` cannot be written in full because the client does not read,
//! so hyper never hands the socket over. When the connection task ends first (idle
//! watchdog, shutdown), the tunnel must be dropped: its upgrade slot released and its
//! request reported once.
//!
//! The client is an in-memory duplex stream with a 64-byte buffer, so the blocked write is
//! deterministic (a TCP socket's buffers are too large and variable for that).

use std::net::SocketAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use abalone_core::config;
use abalone_core::policy::RequestMeta;
use abalone_core::route::RouteIndex;
use abalone_core::validate::ValidatedConfig;
use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

use super::*;
use crate::observe::{Completion, RequestSummary};
use crate::{Admission, RecheckToken};

struct OpenGate;

impl Gate for OpenGate {
    async fn admit(
        &self,
        _route: RouteIndex,
        _meta: &RequestMeta,
        _head: &http::request::Parts,
    ) -> Admission {
        Admission::forward()
    }

    async fn recheck(&self, _token: &RecheckToken) -> bool {
        true
    }

    fn recheck_overdue(&self, _token: &RecheckToken) -> bool {
        false
    }

    fn render(&self, error: ProxyError, _meta: Option<&RequestMeta>) -> Response<Bytes> {
        plain_response(error)
    }
}

struct NoEndpoints;

impl Endpoints for NoEndpoints {
    async fn public(
        &self,
        _meta: &RequestMeta,
        _head: http::request::Parts,
        _body: Bytes,
    ) -> Response<Bytes> {
        plain_response(ProxyError::NotFound)
    }

    async fn internal(&self, _head: http::request::Parts, _body: Bytes) -> Response<Bytes> {
        plain_response(ProxyError::NotFound)
    }
}

#[derive(Default)]
struct Recorder(Mutex<Vec<RequestSummary>>);

impl Observer for Recorder {
    fn request_finished(&self, summary: &RequestSummary) {
        self.0.lock().unwrap().push(summary.clone());
    }
}

const CONFIG: &str = r#"
version = 1
[listeners]
external_port = 443
[auth]
origin = "https://auth.example.com"
[session_store]
backend = "memory"
[secrets]
session_encryption_key_file = "/s/a"
sid_key_file = "/s/b"
log_hash_key_file = "/s/c"
[limits]
header_read_timeout = "{IDLE}"
idle_timeout = "{IDLE}"

[[upstreams]]
id = "ws"
url = "http://{WS}"

[[routes]]
id = "ws"
host = "ws.example.com"
path = "/"
mode = "public"
upstream = "ws"
allow_upgrade = true
max_concurrent_upgrades = 1
"#;

/// A WebSocket upstream that accepts one upgrade, then holds the connection; `closed` is
/// set when the proxy closes it.
async fn ws_upstream() -> (SocketAddr, Arc<AtomicBool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let closed = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&closed);
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            s.read_exact(&mut byte).await.unwrap();
            head.push(byte[0]);
        }
        s.write_all(b"HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: upgrade\r\nsec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n")
            .await
            .unwrap();
        let mut buf = [0u8; 1024];
        while let Ok(n) = s.read(&mut buf).await {
            if n == 0 {
                break;
            }
        }
        flag.store(true, Ordering::SeqCst);
    });
    (addr, closed)
}

struct Setup {
    inner: Arc<Inner<OpenGate, NoEndpoints>>,
    observer: Arc<Recorder>,
    client: DuplexStream,
    task: tokio::task::JoinHandle<()>,
    upstream_closed: Arc<AtomicBool>,
}

/// Serves one connection whose client sends a WebSocket upgrade and never reads; returns
/// once the client has seen the start of the `101`, that is once the tunnel is registered
/// and holds the route's only upgrade slot.
async fn upgrade_blocked_in_101(idle: &str) -> Setup {
    let (ws, upstream_closed) = ws_upstream().await;
    let text = CONFIG
        .replace("{IDLE}", idle)
        .replace("{WS}", &ws.to_string());
    let core = Arc::new(Core::new(ValidatedConfig::assume_valid(
        config::parse(&text).unwrap(),
    )));
    let observer = Arc::new(Recorder::default());
    let shared = Arc::clone(&observer);
    let shared: Arc<dyn Observer> = shared;
    let proxy = Proxy::new(core, Arc::new(OpenGate), Arc::new(NoEndpoints), shared).unwrap();
    let inner = Arc::clone(&proxy.inner);
    let (mut client, server) = tokio::io::duplex(64);
    let peer: SocketAddr = "192.0.2.1:40000".parse().unwrap();
    let task = tokio::spawn(serve_connection(
        Arc::clone(&inner),
        server,
        peer,
        Listener::Public,
        None::<()>,
    ));
    client
        .write_all(b"GET / HTTP/1.1\r\nhost: ws.example.com\r\nconnection: upgrade\r\nupgrade: websocket\r\nsec-websocket-version: 13\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
        .await
        .unwrap();
    // The handler registers the tunnel before hyper writes the response head.
    let mut status = [0u8; 12];
    tokio::time::timeout(Duration::from_secs(3), client.read_exact(&mut status))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&status, b"HTTP/1.1 101");
    let slot = inner.routes[0].as_ref().unwrap().upgrades.acquire(None);
    assert_eq!(
        slot.err(),
        Some(ProxyError::UpgradeLimit),
        "held by the tunnel"
    );
    Setup {
        inner,
        observer,
        client,
        task,
        upstream_closed,
    }
}

/// After the connection task ended: the slot is free, the upstream connection closed,
/// and the request reported once with `completion`.
async fn assert_released(setup: Setup, completion: Completion) {
    tokio::time::timeout(Duration::from_secs(3), setup.task)
        .await
        .expect("the connection task ends")
        .unwrap();
    let rt = setup.inner.routes[0].as_ref().unwrap();
    assert!(rt.upgrades.acquire(None).is_ok(), "slot released");
    let summaries = setup.observer.0.lock().unwrap().clone();
    assert_eq!(summaries.len(), 1, "{summaries:?}");
    let s = &summaries[0];
    assert_eq!(s.completion, completion, "{s:?}");
    assert_eq!(s.status, 101, "{s:?}");
    assert_eq!(s.route.as_ref().map(|r| r.as_str()), Some("ws"));
    assert_eq!((s.request_bytes, s.response_bytes), (0, 0), "{s:?}");
    let closed = tokio::time::timeout(Duration::from_secs(3), async {
        while !setup.upstream_closed.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(closed.is_ok(), "upstream connection closed");
    drop(setup.client);
}

#[tokio::test]
async fn idle_watchdog_before_the_handover_releases_the_tunnel() {
    let setup = upgrade_blocked_in_101("300ms").await;
    // Nothing moves: the idle watchdog closes the connection.
    assert_released(setup, Completion::Timeout).await;
}

#[tokio::test]
async fn shutdown_before_the_handover_releases_the_tunnel() {
    let setup = upgrade_blocked_in_101("30s").await;
    setup.inner.phase.send_replace(Phase::Closing);
    assert_released(setup, Completion::Shutdown).await;
}
