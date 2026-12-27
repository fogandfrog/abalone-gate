//! WebSocket upgrades: handshake checks, dedicated upstream connections, limits and
//! re-checks.

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use abalone_proxy::observe::CloseReason;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::harness::*;

const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";

/// Opens a WebSocket handshake; returns the stream and the response head.
async fn open(addr: SocketAddr, host: &str, path: &str, extra: &str) -> (TcpStream, String) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "GET {path} HTTP/1.1\r\nhost: {host}\r\nconnection: Upgrade\r\nupgrade: websocket\r\nsec-websocket-version: 13\r\nsec-websocket-key: {KEY}\r\ncookie: {SESSION_COOKIE}\r\n{extra}\r\n"
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let head = tokio::time::timeout(Duration::from_secs(3), read_head(&mut s))
        .await
        .unwrap();
    (s, head)
}

async fn closes_within(s: &mut TcpStream, max: Duration) -> bool {
    let mut buf = [0u8; 1024];
    tokio::time::timeout(max, async {
        loop {
            match s.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    })
    .await
    .is_ok()
}

#[tokio::test]
async fn round_trip() {
    let env = Env::default().await;
    let (mut s, head) = open(env.addr, "ws.example.com", "/chat", "").await;
    assert_eq!(status_of(&head), 101, "{head}");
    let lower = head.to_ascii_lowercase();
    assert!(lower.contains("\r\nvia: 1.1 abalone\r\n"), "{head}");
    assert!(
        lower.contains("sec-websocket-accept: s3pplmbitxaq9kygzzhzrbk+xoo="),
        "{head}"
    );
    assert!(!lower.contains("abalone-leak"), "{head}");
    assert!(!lower.contains("set-cookie"), "{head}");
    s.write_all(b"hello frames").await.unwrap();
    let mut buf = [0u8; 12];
    tokio::time::timeout(Duration::from_secs(2), s.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"hello frames");
    let up = env.ws.heads.lock().unwrap()[0].to_ascii_lowercase();
    assert!(up.starts_with("get /chat http/1.1\r\n"), "{up}");
    assert!(up.contains("abalone-assertion: test-assertion-app"), "{up}");
    assert!(up.contains("upgrade: websocket"), "{up}");
    assert!(up.contains("connection: upgrade"), "{up}");
    assert!(
        up.contains(&format!("sec-websocket-key: {}", KEY.to_ascii_lowercase())),
        "{up}"
    );
    assert!(!up.contains("__host-abalone"), "{up}");
    // A second upgrade opens a second, dedicated upstream connection.
    let (_s2, head) = open(env.addr, "ws.example.com", "/chat", "").await;
    assert_eq!(status_of(&head), 101);
    assert_eq!(env.ws.connections.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn origin_refused() {
    // Vector 79.
    let env = Env::default().await;
    let (_, head) = open(
        env.addr,
        "ws.example.com",
        "/",
        "origin: https://other.example.com\r\n",
    )
    .await;
    assert_eq!(status_of(&head), 403, "{head}");
    assert_eq!(env.ws.connections.load(Ordering::SeqCst), 0);
}

/// A refused upgrade closes the HTTP/1.1 connection (routing.md §6.4): bytes sent after it in
/// expectation of a tunnel are never read as a request.
#[tokio::test]
async fn refused_upgrade_closes_the_connection() {
    let env = Env::default().await;
    let (mut s, head) = open(
        env.addr,
        "ws.example.com",
        "/",
        "origin: https://other.example.com\r\n",
    )
    .await;
    assert_eq!(status_of(&head), 403, "{head}");
    assert!(
        head.to_ascii_lowercase().contains("connection: close"),
        "{head}"
    );
    assert!(closes_within(&mut s, Duration::from_secs(2)).await);
}

#[tokio::test]
async fn bad_handshakes_are_502_and_close_both_sides() {
    // Vector 80.
    let env = Env::default().await;
    for path in ["/bad-accept", "/wrong-upgrade"] {
        let before = env.ws.closed.load(Ordering::SeqCst);
        let (mut s, head) = open(env.addr, "ws.example.com", path, "").await;
        assert_eq!(status_of(&head), 502, "{path}: {head}");
        assert!(
            head.to_ascii_lowercase().contains("connection: close"),
            "{head}"
        );
        assert!(
            closes_within(&mut s, Duration::from_secs(2)).await,
            "{path}: client side"
        );
        assert!(
            eventually(Duration::from_secs(2), || env
                .ws
                .closed
                .load(Ordering::SeqCst)
                > before)
            .await,
            "{path}: upstream side"
        );
    }
    // The upstream declines the upgrade: its answer is forwarded.
    let (_, head) = open(env.addr, "ws.example.com", "/no-101", "").await;
    assert_eq!(status_of(&head), 200, "{head}");
}

#[tokio::test]
async fn unrequested_101_is_502() {
    let env = Env::start(Options::default().extra(
        "[[routes]]\nid = \"wsplain\"\nhost = \"wsplain.example.com\"\npath = \"/\"\nmode = \"public\"\nupstream = \"ws\"\n",
    ))
    .await;
    let r = raw(
        env.addr,
        b"GET / HTTP/1.1\r\nhost: wsplain.example.com\r\n\r\n",
        Duration::from_secs(3),
    )
    .await;
    assert_eq!(status_of(&r.text), 502, "{}", r.text);
    assert!(r.closed);
    // Also when the client asked for an upgrade the route does not allow.
    let (_, head) = open(env.addr, "wsplain.example.com", "/", "").await;
    assert_eq!(status_of(&head), 502, "{head}");
}

#[tokio::test]
async fn recheck_closes_the_tunnel() {
    let env = Env::default().await;
    let (mut s, head) = open(env.addr, "ws.example.com", "/", "").await;
    assert_eq!(status_of(&head), 101);
    tokio::time::sleep(Duration::from_millis(500)).await;
    s.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    s.read_exact(&mut buf).await.unwrap();
    let start = Instant::now();
    env.gate.revoked.store(true, Ordering::SeqCst);
    assert!(closes_within(&mut s, Duration::from_secs(2)).await);
    assert!(
        start.elapsed() < Duration::from_millis(600),
        "{:?}",
        start.elapsed()
    );
    assert!(
        eventually(Duration::from_secs(1), || env
            .ws
            .closed
            .load(Ordering::SeqCst)
            == 1)
        .await
    );
    assert!(
        eventually(Duration::from_secs(1), || env
            .observer
            .long_lived
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.reason == CloseReason::Recheck))
        .await
    );
}

/// Re-checks are due at fixed times from admission (configuration.md §2.4; wave C
/// review, CX-RT-02): a slow store does not push the next one back. With a 200 ms
/// interval and re-checks that take 60 ms, the sixth starts about 1 s after the first;
/// one interval after the previous answered, it would start 300 ms later.
#[tokio::test]
async fn recheck_schedule_is_fixed() {
    let env = Env::default().await;
    *env.gate.recheck_delay.lock().unwrap() = Duration::from_millis(60);
    let (mut s, head) = open(env.addr, "ws.example.com", "/", "").await;
    assert_eq!(status_of(&head), 101);
    assert!(
        eventually(Duration::from_secs(5), || env
            .gate
            .recheck_starts
            .lock()
            .unwrap()
            .len()
            >= 6)
        .await
    );
    let starts = env.gate.recheck_starts.lock().unwrap().clone();
    let span = starts[5] - starts[0];
    // Timer lateness does not accumulate on a fixed schedule; 120 ms is half the drift
    // the old schedule would show.
    assert!(
        span.abs_diff(Duration::from_millis(1000)) < Duration::from_millis(120),
        "{span:?}"
    );
    assert_eq!(env.gate.overdue.load(Ordering::SeqCst), 0);
    s.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    s.read_exact(&mut buf).await.unwrap();
}

/// A re-check still waiting for the store when the next is due is abandoned and the gate
/// decides (configuration.md §2.4; wave C review, CX-RT-02): a store that never answers
/// cannot keep the connection open past the second due time.
#[tokio::test]
async fn overdue_recheck_closes_the_tunnel() {
    let env = Env::default().await;
    *env.gate.recheck_delay.lock().unwrap() = Duration::from_secs(30);
    let (mut s, head) = open(env.addr, "ws.example.com", "/", "").await;
    assert_eq!(status_of(&head), 101);
    let opened = Instant::now();
    // Due 200 ms after admission, overdue 200 ms later; the margin is for slow runners.
    assert!(closes_within(&mut s, Duration::from_secs(5)).await);
    let e = opened.elapsed();
    assert!(e < Duration::from_millis(1500), "{e:?}");
    assert_eq!(env.gate.overdue.load(Ordering::SeqCst), 1);
    assert_eq!(env.gate.rechecks.load(Ordering::SeqCst), 1);
    assert!(
        eventually(Duration::from_secs(1), || env
            .observer
            .long_lived
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.reason == CloseReason::Recheck))
        .await
    );
}

#[tokio::test]
async fn upgrade_limits() {
    let env = Env::default().await;
    // Per route: wspub allows 2.
    let (_a, h) = open(env.addr, "wspub.example.com", "/", "").await;
    assert_eq!(status_of(&h), 101);
    let (b, h) = open(env.addr, "wspub.example.com", "/", "").await;
    assert_eq!(status_of(&h), 101);
    let (_, h) = open(env.addr, "wspub.example.com", "/", "").await;
    assert_eq!(status_of(&h), 503, "{h}");
    // A slot frees when a tunnel ends.
    drop(b);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (_c, h) = open(env.addr, "wspub.example.com", "/", "").await;
    assert_eq!(status_of(&h), 101, "{h}");
    // Per session: ws allows 10 per route, max(10 / 10, 4) = 4 per session.
    let mut held = Vec::new();
    for _ in 0..4 {
        let (s, h) = open(env.addr, "ws.example.com", "/", "").await;
        assert_eq!(status_of(&h), 101);
        held.push(s);
    }
    let (_, h) = open(env.addr, "ws.example.com", "/", "").await;
    assert_eq!(status_of(&h), 429, "{h}");
}

#[tokio::test]
async fn idle_tunnel_closed() {
    let env = Env::start(Options::default().extra("[limits]\nidle_timeout = \"500ms\"\n")).await;
    let (mut s, h) = open(env.addr, "wspub.example.com", "/", "").await;
    assert_eq!(status_of(&h), 101);
    let start = Instant::now();
    assert!(closes_within(&mut s, Duration::from_secs(2)).await);
    let e = start.elapsed();
    assert!(e >= Duration::from_millis(400), "{e:?}");
    assert!(
        eventually(Duration::from_secs(1), || env
            .observer
            .long_lived
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.reason == CloseReason::Idle))
        .await
    );
}

/// A WebSocket to an `http2 = true` upstream is still forwarded over HTTP/1.1, so it must
/// carry a `Host` line (routing.md §6.2): the upstream's own authority, or the client's
/// host with `preserve_host`.
#[tokio::test]
async fn upgrade_to_http2_upstream_sends_host() {
    for (preserve, expected) in [(false, None), (true, Some("ws2.example.com"))] {
        let env = Env::start(Options::default().extra(&format!(
            r#"
[[upstreams]]
id = "ws2"
url = "http://{{WS}}"
http2 = true

[[routes]]
id = "ws2"
host = "ws2.example.com"
path = "/"
mode = "browser"
upstream = "ws2"
application = "app"
policy = {{ allow_any_authenticated = true }}
allow_upgrade = true
preserve_host = {preserve}
"#
        )))
        .await;
        let (_s, head) = open(env.addr, "ws2.example.com", "/chat", "").await;
        assert_eq!(status_of(&head), 101, "{head}");
        let up = env.ws.heads.lock().unwrap()[0].to_ascii_lowercase();
        assert!(up.starts_with("get /chat http/1.1\r\n"), "{up}");
        let host = up
            .lines()
            .find_map(|l| l.strip_prefix("host: "))
            .map(str::to_owned);
        let host = host.unwrap_or_else(|| panic!("no host line: {up}"));
        match expected {
            Some(h) => assert_eq!(host, h),
            None => assert_ne!(host, "ws2.example.com"),
        }
    }
}
