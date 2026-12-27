//! Body, time and connection limits; long-lived streaming responses.

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use http::{Request, StatusCode, Version};
use http_body_util::BodyExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use abalone_proxy::observe::CloseReason;

use crate::harness::*;

async fn probe_env(extra: &str) -> (Env, Probe) {
    let (h, p) = probe();
    (Env::start(Options::default().app(h).extra(extra)).await, p)
}

#[tokio::test]
async fn content_length_over_max_body_is_413() {
    let (env, _) = probe_env("").await;
    let r = raw(
        env.addr,
        b"POST /upload HTTP/1.1\r\nhost: small.example.com\r\ncontent-length: 2000\r\n\r\n",
        Duration::from_secs(2),
    )
    .await;
    assert_eq!(status_of(&r.text), 413, "{}", r.text);
    assert_eq!(env.app.connections.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn chunked_over_max_body_resets_and_upstream_sees_error() {
    let (env, p) = probe_env("").await;
    let mut req =
        b"POST /upload HTTP/1.1\r\nhost: small.example.com\r\ntransfer-encoding: chunked\r\n\r\n"
            .to_vec();
    for _ in 0..4 {
        req.extend_from_slice(b"200\r\n");
        req.extend_from_slice(&[b'a'; 0x200]);
        req.extend_from_slice(b"\r\n");
    }
    req.extend_from_slice(b"0\r\n\r\n");
    let r = raw(env.addr, &req, Duration::from_secs(3)).await;
    assert!(r.closed);
    assert!(!r.text.contains("uploaded"), "{}", r.text);
    assert!(
        eventually(Duration::from_secs(2), || p.log.lock().unwrap().as_slice()
            == ["err"])
        .await,
        "{:?}",
        p.log.lock().unwrap()
    );
    // Within the limit: forwarded whole.
    let r = raw(
        env.addr,
        b"POST /upload HTTP/1.1\r\nhost: small.example.com\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n10\r\naaaaaaaaaaaaaaaa\r\n0\r\n\r\n",
        Duration::from_secs(3),
    )
    .await;
    assert!(r.text.contains("uploaded"), "{}", r.text);
    assert_eq!(
        p.log.lock().unwrap().last().map(String::as_str),
        Some("ok 16")
    );
}

#[tokio::test]
async fn body_read_timeout() {
    let (env, p) = probe_env("").await;
    let start = Instant::now();
    let r = raw(
        env.addr,
        b"POST /upload HTTP/1.1\r\nhost: small.example.com\r\ncontent-length: 100\r\n\r\nabc",
        Duration::from_secs(3),
    )
    .await;
    assert!(r.closed, "{}", r.text);
    assert!(!r.text.contains("uploaded"));
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "{:?}",
        start.elapsed()
    );
    assert!(
        eventually(Duration::from_secs(2), || p.log.lock().unwrap().as_slice()
            == ["err"])
        .await
    );
}

#[tokio::test]
async fn response_header_and_request_timeouts() {
    let (env, _) = probe_env("").await;
    // request_timeout (1 s) below response_header_timeout (2 s).
    let start = Instant::now();
    let (s, _) = env.get_text("small.example.com", "/slow/3000", &[]).await;
    assert_eq!(s, StatusCode::GATEWAY_TIMEOUT);
    let e = start.elapsed();
    assert!(
        e >= Duration::from_millis(900) && e < Duration::from_millis(1800),
        "{e:?}"
    );
    // response_header_timeout (2 s) below request_timeout (default).
    let start = Instant::now();
    let (s, _) = env.get_text("public.example.com", "/slow/4000", &[]).await;
    assert_eq!(s, StatusCode::GATEWAY_TIMEOUT);
    let e = start.elapsed();
    assert!(
        e >= Duration::from_millis(1900) && e < Duration::from_millis(3000),
        "{e:?}"
    );
    let (s, t) = env.get_text("public.example.com", "/slow/10", &[]).await;
    assert_eq!((s, t.as_str()), (StatusCode::OK, "slow"));
}

#[tokio::test]
async fn connection_refused_is_502() {
    let env = Env::default().await;
    let (s, t) = env.get_text("dead.example.com", "/", &[]).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY);
    assert!(t.is_empty());
}

/// Reads the body until it ends; returns how long that took and whether it ended with
/// an error.
async fn drain(resp: http::Response<hyper::body::Incoming>) -> (Duration, bool, usize) {
    let start = Instant::now();
    let mut body = resp.into_body();
    let mut n = 0;
    loop {
        match body.frame().await {
            None => return (start.elapsed(), false, n),
            Some(Err(_)) => return (start.elapsed(), true, n),
            Some(Ok(f)) => n += f.data_ref().map_or(0, bytes::Bytes::len),
        }
    }
}

#[tokio::test]
async fn request_timeout_bounds_plain_bodies() {
    let (env, p) = probe_env("").await;
    let r = env.get("small.example.com", "/tick", &[]).await;
    assert_eq!(r.status(), StatusCode::OK);
    let (e, err, n) = drain(r).await;
    assert!(err, "cut short");
    assert!(n > 3);
    assert!(e < Duration::from_millis(1500), "{e:?}");
    assert!(eventually(Duration::from_secs(1), || p.dropped.load(Ordering::SeqCst)).await);
}

#[tokio::test]
async fn sse_outlives_request_timeout_until_stream_max_duration() {
    let (env, p) = probe_env("").await;
    let r = env.get("small.example.com", "/sse", &[]).await;
    assert_eq!(
        r.headers().get("content-type").unwrap(),
        "text/event-stream"
    );
    let (e, _, n) = drain(r).await;
    assert!(n > 10, "{n}");
    assert!(
        e >= Duration::from_millis(1300) && e < Duration::from_millis(2500),
        "{e:?}"
    );
    assert!(eventually(Duration::from_secs(1), || p.dropped.load(Ordering::SeqCst)).await);
    assert!(
        eventually(Duration::from_secs(1), || env
            .observer
            .long_lived
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.reason == CloseReason::MaxDuration))
        .await
    );
}

#[tokio::test]
async fn streaming_route_rechecked_h1() {
    let (env, p) = probe_env("").await;
    let r = env
        .get("stream.example.com", "/tick", &[("cookie", SESSION_COOKIE)])
        .await;
    assert_eq!(r.status(), StatusCode::OK);
    let revoked = env.gate.revoked.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(700)).await;
        revoked.store(true, Ordering::SeqCst);
    });
    let (e, _, _) = drain(r).await;
    // Outlived request_timeout (500 ms): streaming. Closed by the recheck within one interval.
    assert!(
        e >= Duration::from_millis(650) && e < Duration::from_millis(1200),
        "{e:?}"
    );
    assert!(env.gate.rechecks.load(Ordering::SeqCst) >= 3);
    assert!(eventually(Duration::from_secs(1), || p.dropped.load(Ordering::SeqCst)).await);
    assert!(
        eventually(Duration::from_secs(1), || env
            .observer
            .long_lived
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.reason == CloseReason::Recheck))
        .await
    );
}

#[tokio::test]
async fn sse_rechecked_h2() {
    let (env, _) = probe_env("").await;
    let mut c = h2_conn(env.addr).await;
    let r = c
        .send_request(
            Request::get("http://stream.example.com/sse")
                .version(Version::HTTP_2)
                .header("cookie", SESSION_COOKIE)
                .body(empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let revoked = env.gate.revoked.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(500)).await;
        revoked.store(true, Ordering::SeqCst);
    });
    let (e, err, _) = drain(r).await;
    assert!(err, "stream reset");
    assert!(e < Duration::from_millis(1000), "{e:?}");
    // The connection survives: other streams still work.
    env.gate.revoked.store(false, Ordering::SeqCst);
    let r = c
        .send_request(
            Request::get("http://public.example.com/x")
                .version(Version::HTTP_2)
                .body(empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
}

#[tokio::test]
async fn streaming_idle_timeout() {
    let (env, _) = probe_env("[limits]\nidle_timeout = \"500ms\"\n").await;
    let r = env
        .get(
            "stream.example.com",
            "/silent",
            &[("cookie", SESSION_COOKIE)],
        )
        .await;
    let (e, _, _) = drain(r).await;
    assert!(
        e >= Duration::from_millis(400) && e < Duration::from_millis(1200),
        "{e:?}"
    );
}

#[tokio::test]
async fn slow_head_is_closed() {
    let env =
        Env::start(Options::default().extra("[limits]\nheader_read_timeout = \"300ms\"\n")).await;
    let start = Instant::now();
    let mut s = TcpStream::connect(env.addr).await.unwrap();
    s.write_all(b"GET /static/x HTTP/1.1\r\nhost: app")
        .await
        .unwrap();
    // Trickle a byte every 100 ms: activity does not extend the head deadline.
    let mut out = Vec::new();
    let closed = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if s.write_all(b"x").await.is_err() {
                break;
            }
            let mut b = [0u8; 64];
            match tokio::time::timeout(Duration::from_millis(1), s.read(&mut b)).await {
                Ok(Ok(0) | Err(_)) => break,
                Ok(Ok(n)) => out.extend_from_slice(&b[..n]),
                Err(_) => {}
            }
        }
    })
    .await
    .is_ok();
    assert!(closed);
    let e = start.elapsed();
    assert!(
        e >= Duration::from_millis(250) && e < Duration::from_millis(1000),
        "{e:?}"
    );
    assert_eq!(env.app.connections.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn idle_keep_alive_outlives_header_read_timeout() {
    let env = Env::start(
        Options::default()
            .extra("[limits]\nheader_read_timeout = \"300ms\"\nidle_timeout = \"1500ms\"\n"),
    )
    .await;
    let mut s = TcpStream::connect(env.addr).await.unwrap();
    let req = b"GET /static/x HTTP/1.1\r\nhost: app.example.com\r\n\r\n";
    async fn one(s: &mut TcpStream, req: &[u8]) -> String {
        s.write_all(req).await.unwrap();
        let mut buf = vec![0u8; 8192];
        let n = tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        String::from_utf8_lossy(&buf[..n]).into_owned()
    }
    assert_eq!(status_of(&one(&mut s, req).await), 200);
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(status_of(&one(&mut s, req).await), 200);
    // Then idle_timeout closes it.
    let start = Instant::now();
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(3), s.read(&mut buf))
        .await
        .unwrap();
    assert!(matches!(n, Ok(0) | Err(_)));
    let e = start.elapsed();
    assert!(e >= Duration::from_millis(1200), "{e:?}");
}

#[tokio::test]
async fn max_connections() {
    let env = Env::start(Options::default().extra("[limits]\nmax_connections = 2\n")).await;
    let a = TcpStream::connect(env.addr).await.unwrap();
    let b = TcpStream::connect(env.addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let addr = env.addr;
    let third = tokio::spawn(async move {
        raw(
            addr,
            b"GET /static/x HTTP/1.1\r\nhost: app.example.com\r\nconnection: close\r\n\r\n",
            Duration::from_secs(3),
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!third.is_finished(), "third connection waits");
    drop(a);
    let r = third.await.unwrap();
    assert_eq!(status_of(&r.text), 200);
    drop(b);
}
