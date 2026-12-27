//! Malformed HTTP/1.1 framing over raw sockets.

use std::time::Duration;

use crate::harness::*;

const WAIT: Duration = Duration::from_secs(3);

#[tokio::test]
async fn cl_te_neutralised_and_connection_closed() {
    // Vector 55 and spike follow-up F1: one request handled with chunked framing, no
    // Content-Length forwarded, the connection closed, the smuggled request never parsed.
    let env = Env::default().await;
    let req = b"POST /static/x HTTP/1.1\r\nhost: app.example.com\r\ncontent-length: 5\r\ntransfer-encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\nGET /static/smuggled HTTP/1.1\r\nhost: app.example.com\r\n\r\n";
    let r = raw(env.addr, req, WAIT).await;
    assert!(r.closed, "connection closed: {}", r.text);
    let status = status_of(&r.text);
    assert!(status == 200 || status == 400, "{}", r.text);
    assert!(!r.text.contains("smuggled"), "{}", r.text);
    assert_eq!(r.text.matches("HTTP/1.1 ").count(), 1, "{}", r.text);
    if status == 200 {
        assert!(r.text.contains("body-len: 3"), "{}", r.text);
        assert!(
            !r.text.to_ascii_lowercase().contains("\ncontent-length: 5"),
            "{}",
            r.text
        );
    }
}

#[tokio::test]
async fn malformed_heads_refused() {
    let env = Env::default().await;
    for (name, req) in [
        (
            "duplicate content-length",
            &b"POST /static/x HTTP/1.1\r\nhost: app.example.com\r\ncontent-length: 1\r\ncontent-length: 2\r\n\r\nab"[..],
        ),
        (
            "obs-fold",
            b"GET /static/x HTTP/1.1\r\nhost: app.example.com\r\nx-a: 1\r\n  folded\r\n\r\n",
        ),
        (
            "space before colon",
            b"GET /static/x HTTP/1.1\r\nhost: app.example.com\r\nx-a : 1\r\n\r\n",
        ),
        (
            "unknown transfer-encoding",
            b"POST /static/x HTTP/1.1\r\nhost: app.example.com\r\ntransfer-encoding: gzip\r\n\r\n",
        ),
        (
            "invalid header name",
            b"GET /static/x HTTP/1.1\r\nhost: app.example.com\r\nx(a): 1\r\n\r\n",
        ),
        ("NUL in value", b"GET /static/x HTTP/1.1\r\nhost: app.example.com\r\nx-a: a\0b\r\n\r\n"),
        ("HTTP/2.0 line", b"GET /static/x HTTP/2.0\r\nhost: app.example.com\r\n\r\n"),
        ("HTTP/0.9", b"GET /static/x\r\n\r\n"),
    ] {
        let r = raw(env.addr, req, WAIT).await;
        let s = status_of(&r.text);
        assert!((400..=505).contains(&s), "{name}: {}", r.text);
        assert!(r.closed, "{name}: closed");
    }
    // Not a framing error: answered, the connection stays usable.
    let r = raw(
        env.addr,
        b"GET /static/x HTTP/1.1\r\n\r\n",
        Duration::from_millis(500),
    )
    .await;
    assert_eq!(status_of(&r.text), 400, "missing host: {}", r.text);
    assert_eq!(
        env.app
            .connections
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );
}

#[tokio::test]
async fn bare_lf_is_pinned() {
    // hyper (httparse) accepts bare LF line endings in the head. Pinned: the request is
    // parsed as the client meant it, so no smuggling ambiguity reaches the upstream,
    // which receives a re-serialised CRLF head.
    let env = Env::default().await;
    let r = raw(
        env.addr,
        b"GET /static/x HTTP/1.1\nhost: app.example.com\nconnection: close\n\n",
        WAIT,
    )
    .await;
    assert_eq!(status_of(&r.text), 200, "{}", r.text);
    assert!(r.text.contains("GET /static/x HTTP/1.1"), "{}", r.text);
}

#[tokio::test]
async fn header_size_and_count_limits() {
    let env = Env::start(
        Options::default().extra("[limits]\nmax_header_bytes = \"8KiB\"\nmax_headers = 20\n"),
    )
    .await;
    let big = format!(
        "GET /static/x HTTP/1.1\r\nhost: app.example.com\r\nx-big: {}\r\n\r\n",
        "a".repeat(10 * 1024)
    );
    let r = raw(env.addr, big.as_bytes(), WAIT).await;
    assert_eq!(status_of(&r.text), 431, "{}", r.text);
    let mut many = String::from("GET /static/x HTTP/1.1\r\nhost: app.example.com\r\n");
    for i in 0..30 {
        many.push_str(&format!("x-{i}: 1\r\n"));
    }
    many.push_str("\r\n");
    let r = raw(env.addr, many.as_bytes(), WAIT).await;
    assert_eq!(status_of(&r.text), 431, "{}", r.text);
    // Under both limits: fine.
    let ok =
        "GET /static/x HTTP/1.1\r\nhost: app.example.com\r\nconnection: close\r\nx-a: 1\r\n\r\n";
    let r = raw(env.addr, ok.as_bytes(), WAIT).await;
    assert_eq!(status_of(&r.text), 200, "{}", r.text);
    assert_eq!(
        env.app
            .connections
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );
}

#[tokio::test]
async fn long_uri_is_414() {
    let env = Env::start(Options::default().extra("[limits]\nmax_uri_bytes = \"1KiB\"\n")).await;
    let req = format!(
        "GET /static/{} HTTP/1.1\r\nhost: app.example.com\r\nconnection: close\r\n\r\n",
        "a".repeat(2000)
    );
    let r = raw(env.addr, req.as_bytes(), WAIT).await;
    assert_eq!(status_of(&r.text), 414, "{}", r.text);
}

#[tokio::test]
async fn keep_alive_and_pipelining() {
    let env = Env::default().await;
    let req = b"GET /static/a HTTP/1.1\r\nhost: app.example.com\r\n\r\nGET /static/b HTTP/1.1\r\nhost: app.example.com\r\nconnection: close\r\n\r\n";
    let r = raw(env.addr, req, WAIT).await;
    assert!(r.text.contains("GET /static/a HTTP/1.1"), "{}", r.text);
    assert!(r.text.contains("GET /static/b HTTP/1.1"), "{}", r.text);
    assert!(r.closed);
}
