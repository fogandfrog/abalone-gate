//! What the gate holds for a request ([`abalone_proxy::RequestHold`]) lives exactly as
//! long as the request, however it ends (ADR 0016): a concurrent limit's slot that leaked
//! would refuse its caller until the process restarts.

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use abalone_proxy::observe::{Completion, Outcome};
use http::{Request, StatusCode};
use http_body_util::BodyExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::harness::h2raw::{HEADERS, RST_STREAM, connect, frame, read_frames, request_block};
use crate::harness::*;
use crate::summary::Broken;

async fn env(extra: &str) -> Env {
    let (h, _) = probe();
    Env::start(Options::default().app(h).extra(extra)).await
}

fn held(env: &Env) -> usize {
    env.gate.held.load(Ordering::SeqCst)
}

/// Waits until `n` holds were given and all are gone, with the last request reported as
/// `completion`.
async fn released(env: &Env, n: usize, completion: Completion) {
    let gone = eventually(Duration::from_secs(4), || {
        env.gate.holds.load(Ordering::SeqCst) == n
            && held(env) == 0
            && env.observer.requests.lock().unwrap().len() >= n
    })
    .await;
    let requests = env.observer.requests.lock().unwrap().clone();
    assert!(gone, "{} held, {requests:?}", held(env));
    let last = requests.last().unwrap();
    assert_eq!(last.completion, completion, "{last:?}");
}

async fn send(env: &Env, bytes: &[u8]) -> TcpStream {
    let mut s = TcpStream::connect(env.addr).await.unwrap();
    s.write_all(bytes).await.unwrap();
    s
}

async fn is_held(env: &Env) {
    assert!(eventually(Duration::from_secs(2), || held(env) == 1).await);
}

#[tokio::test]
async fn complete() {
    let env = env("").await;
    // On one connection, so that nothing but the request's end can release: the next
    // request already finds the hold of the one before it gone.
    let s = TcpStream::connect(env.addr).await.unwrap();
    let io = hyper_util::rt::TokioIo::new(s);
    let (mut tx, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(conn);
    for i in 0..50 {
        let req = Request::get("/x").header("host", "public.example.com");
        let resp = tx.send_request(req.body(empty()).unwrap()).await.unwrap();
        resp.into_body().collect().await.unwrap();
        assert_eq!(held(&env), 0, "request {i}");
    }
    released(&env, 50, Completion::Complete).await;
    let mut h2 = h2_conn(env.addr).await;
    let req = Request::get("http://public.example.com/x");
    let resp = h2.send_request(req.body(empty()).unwrap()).await.unwrap();
    resp.into_body().collect().await.unwrap();
    released(&env, 51, Completion::Complete).await;
    let r = raw(
        env.addr,
        b"HEAD /x HTTP/1.1\r\nhost: public.example.com\r\nconnection: close\r\n\r\n",
        Duration::from_secs(2),
    )
    .await;
    assert_eq!(status_of(&r.text), 200);
    released(&env, 52, Completion::Complete).await;
}

#[tokio::test]
async fn client_abort_before_and_during_the_response() {
    let env = env("").await;
    let s = send(
        &env,
        b"GET /slow/60000 HTTP/1.1\r\nhost: h2.example.com\r\n\r\n",
    )
    .await;
    drop(s);
    let mut s = send(
        &env,
        b"GET /tick HTTP/1.1\r\nhost: public.example.com\r\n\r\n",
    )
    .await;
    assert_eq!(status_of(&read_head(&mut s).await), 200);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(held(&env), 1, "while the response is open");
    drop(s);
    released(&env, 2, Completion::ClientAbort).await;
    // Waiting for the head: hyper drops the request when the client leaves.
    let s = send(
        &env,
        b"GET /slow/1900 HTTP/1.1\r\nhost: public.example.com\r\n\r\n",
    )
    .await;
    is_held(&env).await;
    drop(s);
    let start = Instant::now();
    released(&env, 3, Completion::ClientAbort).await;
    assert!(start.elapsed() < Duration::from_millis(1500), "at once");
}

#[tokio::test]
async fn http2_stream_reset() {
    let env = env("").await;
    let mut s = connect(env.addr).await;
    let block = request_block("/tick", "public.example.com", &[]);
    s.write_all(&frame(HEADERS, 5, 1, &block)).await.unwrap();
    is_held(&env).await;
    let _ = read_frames(&mut s, Duration::from_millis(200)).await;
    assert_eq!(held(&env), 1);
    s.write_all(&frame(RST_STREAM, 0, 1, &8u32.to_be_bytes()))
        .await
        .unwrap();
    // The connection stays open: the stream's end is enough.
    released(&env, 1, Completion::ClientAbort).await;
}

#[tokio::test]
async fn upstream_abort_and_refused_connection() {
    let h = handler(|_req: Request<hyper::body::Incoming>| async move {
        http::Response::new(Broken::new().boxed_unsync())
    });
    let env = Env::start(Options::default().app(h)).await;
    let req = b"GET /x HTTP/1.1\r\nhost: public.example.com\r\n\r\n";
    assert!(raw(env.addr, req, Duration::from_secs(3)).await.closed);
    released(&env, 1, Completion::UpstreamAbort).await;
    let (s, _) = env.get_text("dead.example.com", "/", &[]).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY);
    released(&env, 2, Completion::Complete).await;
}

#[tokio::test]
async fn timeouts() {
    let env = env("").await;
    // `small`: request_timeout 1 s. No head in time: 504, and the 504 is a response.
    let (s, _) = env.get_text("small.example.com", "/slow/3000", &[]).await;
    assert_eq!(s, StatusCode::GATEWAY_TIMEOUT);
    released(&env, 1, Completion::Complete).await;
    // Head, then nothing.
    let req = b"GET /silent HTTP/1.1\r\nhost: small.example.com\r\n\r\n";
    assert!(raw(env.addr, req, Duration::from_secs(3)).await.closed);
    released(&env, 2, Completion::Timeout).await;
    // A client that stops reading cannot keep its slot past the response's bound.
    let s = send(
        &env,
        b"GET /flood HTTP/1.1\r\nhost: small.example.com\r\n\r\n",
    )
    .await;
    is_held(&env).await;
    released(&env, 3, Completion::Timeout).await;
    drop(s);
}

#[tokio::test]
async fn body_over_the_limit() {
    let env = env("").await;
    // Known before forwarding: 413.
    let r = raw(
        env.addr,
        b"POST /upload HTTP/1.1\r\nhost: small.example.com\r\ncontent-length: 2000\r\nconnection: close\r\n\r\n",
        Duration::from_secs(2),
    )
    .await;
    assert_eq!(status_of(&r.text), 413);
    assert!(eventually(Duration::from_secs(2), || held(&env) == 0).await);
    // Found while forwarding: both streams are reset.
    let mut req =
        b"POST /upload HTTP/1.1\r\nhost: small.example.com\r\ntransfer-encoding: chunked\r\n\r\n"
            .to_vec();
    for _ in 0..4 {
        req.extend_from_slice(b"200\r\n");
        req.extend_from_slice(&[b'a'; 0x200]);
        req.extend_from_slice(b"\r\n");
    }
    assert!(raw(env.addr, &req, Duration::from_secs(3)).await.closed);
    released(&env, 2, Completion::TooLarge).await;
    // The body stops arriving.
    let r = raw(
        env.addr,
        b"POST /upload HTTP/1.1\r\nhost: small.example.com\r\ncontent-length: 100\r\n\r\nabc",
        Duration::from_secs(3),
    )
    .await;
    assert!(r.closed);
    released(&env, 3, Completion::Timeout).await;
}

#[tokio::test]
async fn recheck() {
    let env = env("").await;
    let cookie = [("cookie", SESSION_COOKIE)];
    let resp = env.get("stream.example.com", "/sse", &cookie).await;
    assert_eq!(resp.status(), StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(held(&env), 1, "across re-checks that pass");
    env.gate.revoked.store(true, Ordering::SeqCst);
    released(&env, 1, Completion::Recheck).await;
    drop(resp);
    // A re-check that closes while the head is still awaited.
    let s = send(
        &env,
        format!("GET /late-sse/1900 HTTP/1.1\r\nhost: app.example.com\r\ncookie: {SESSION_COOKIE}\r\n\r\n")
            .as_bytes(),
    )
    .await;
    released(&env, 2, Completion::Recheck).await;
    drop(s);
}

#[tokio::test]
async fn shutdown() {
    let mut env = env("[limits]\nshutdown_grace = \"300ms\"\n").await;
    let mut s = send(
        &env,
        b"GET /tick HTTP/1.1\r\nhost: public.example.com\r\n\r\n",
    )
    .await;
    assert_eq!(status_of(&read_head(&mut s).await), 200);
    assert_eq!(held(&env), 1);
    env.shutdown();
    released(&env, 1, Completion::Shutdown).await;
}

#[tokio::test]
async fn websocket() {
    let env = env("").await;
    let upgrade = |path: &str| {
        format!("GET {path} HTTP/1.1\r\nhost: wspub.example.com\r\nconnection: upgrade\r\nupgrade: websocket\r\nsec-websocket-version: 13\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").into_bytes()
    };
    // An open tunnel holds nothing: `max_concurrent_upgrades` counts it.
    let mut s = send(&env, &upgrade("/")).await;
    assert_eq!(status_of(&read_head(&mut s).await), 101);
    s.write_all(b"hi").await.unwrap();
    s.read_exact(&mut [0u8; 2]).await.unwrap();
    assert_eq!(env.gate.holds.load(Ordering::SeqCst), 1);
    assert_eq!(held(&env), 0);
    drop(s);
    released(&env, 1, Completion::Complete).await;
    // Upgrade headers answered by an ordinary response do not end the hold early.
    let mut s = send(&env, &upgrade("/no-101-open")).await;
    assert_eq!(status_of(&read_head(&mut s).await), 200);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(held(&env), 1, "while the response is open");
    drop(s);
    released(&env, 2, Completion::ClientAbort).await;
}

#[tokio::test]
async fn a_limited_request_has_its_own_outcome() {
    let env = env("").await;
    let (s, t) = env.get_text("public.example.com", "/limited", &[]).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    assert!(t.contains("request_limited"), "{t}");
    assert!(
        eventually(Duration::from_secs(2), || {
            let requests = env.observer.requests.lock().unwrap();
            requests
                .first()
                .is_some_and(|r| r.outcome == Outcome::RequestLimited && r.status == 429)
        })
        .await
    );
    assert_eq!(env.app.connections.load(Ordering::SeqCst), 0);
}
