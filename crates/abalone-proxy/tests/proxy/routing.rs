//! routing.md §8 vectors through the transport.

use std::time::Duration;

use http::{Request, StatusCode, Version};

use crate::harness::*;

const WAIT: Duration = Duration::from_secs(3);

/// Sends one raw HTTP/1.1 request (with a session cookie and `Connection: close`) and
/// returns the raw response.
async fn send(env: &Env, line: &str, host_lines: &str) -> Raw {
    let req =
        format!("{line}\r\n{host_lines}cookie: {SESSION_COOKIE}\r\nconnection: close\r\n\r\n");
    raw(env.addr, req.as_bytes(), WAIT).await
}

async fn on_app(env: &Env, line: &str) -> Raw {
    send(env, line, "host: app.example.com\r\n").await
}

fn last_route(env: &Env) -> Option<String> {
    let r = env.observer.requests.lock().unwrap();
    r.last()
        .and_then(|s| s.route.as_ref().map(ToString::to_string))
}

/// The request line the upstream echoed.
fn upstream_line(r: &Raw) -> &str {
    let body = r.text.split("\r\n\r\n").nth(1).unwrap_or("");
    body.lines().next().unwrap_or("")
}

#[tokio::test]
async fn vectors_routed() {
    let env = Env::default().await;
    for (n, line, route, forwarded) in [
        (1, "GET / HTTP/1.1", "root", "/"),
        (2, "GET /static/app.js HTTP/1.1", "static", "/static/app.js"),
        (3, "GET /staticx HTTP/1.1", "root", "/staticx"),
        (4, "GET /static HTTP/1.1", "static", "/static"),
        (5, "GET /health HTTP/1.1", "health", "/health"),
        (
            7,
            "POST /api/v2/webhook HTTP/1.1",
            "hook",
            "/api/v2/webhook",
        ),
        (11, "GET /%61pi/x HTTP/1.1", "api", "/api/x"),
        (12, "GET /api/%7euser HTTP/1.1", "api", "/api/~user"),
        (17, "GET /api/x/ HTTP/1.1", "api", "/api/x/"),
        (23, "GET /.abalonex HTTP/1.1", "root", "/.abalonex"),
        (57, "GET /api/%C3%A9 HTTP/1.1", "api", "/api/%C3%A9"),
        (58, "GET /api?x=%2F..%2F HTTP/1.1", "api", "/api?x=%2F..%2F"),
        (63, "GET /admin HTTP/1.1", "admin", ""),
        (69, "GET /api/%E2%82%AC HTTP/1.1", "api", "/api/%E2%82%AC"),
    ] {
        let r = on_app(&env, line).await;
        assert_eq!(
            last_route(&env).as_deref(),
            Some(route),
            "vector {n}: {}",
            r.text
        );
        if forwarded.is_empty() {
            // `=/admin` needs the admins group: 403, never forwarded.
            assert_eq!(status_of(&r.text), 403, "vector {n}");
        } else {
            assert_eq!(status_of(&r.text), 200, "vector {n}: {}", r.text);
            let method = line.split(' ').next().unwrap();
            assert_eq!(
                upstream_line(&r),
                format!("{method} {forwarded} HTTP/1.1"),
                "vector {n}"
            );
        }
    }
}

#[tokio::test]
async fn vectors_refused() {
    let env = Env::default().await;
    let before = env
        .app
        .connections
        .load(std::sync::atomic::Ordering::SeqCst);
    for (n, line, status) in [
        (6, "GET /health/ HTTP/1.1", 400),
        (8, "POST /api/v2/webhook/../../admin HTTP/1.1", 400),
        (9, "GET /static/%2e%2e/api HTTP/1.1", 400),
        (10, "GET /static%2F..%2Fapi HTTP/1.1", 400),
        (13, "GET /api/a%2fb HTTP/1.1", 400),
        (14, "GET /api/a%252e%252e/ HTTP/1.1", 400),
        (15, "GET /api/a%zz HTTP/1.1", 400),
        (16, "GET //api/x HTTP/1.1", 400),
        (18, "GET /api;jsessionid=1/x HTTP/1.1", 400),
        (19, "GET /api\\x HTTP/1.1", 400),
        (20, "GET /API/x HTTP/1.1", 400),
        (22, "GET /%2Eabalone/callback HTTP/1.1", 400),
        (24, "GET /.abalone/unknown HTTP/1.1", 0),
        (51, "OPTIONS * HTTP/1.1", 400),
        (52, "PROPFIND / HTTP/1.1", 405),
        (61, "GET /ADMIN HTTP/1.1", 400),
        (62, "GET /admin/ HTTP/1.1", 400),
        (66, "GET /api/%25%32%65%25%32%65/ HTTP/1.1", 400),
        (67, "GET /api/%C0%AE%C0%AE/ HTTP/1.1", 400),
        (68, "GET /api/%3B HTTP/1.1", 400),
    ] {
        let r = on_app(&env, line).await;
        if status == 0 {
            // Vector 24 goes to the endpoints, which answer on their own.
            assert!(
                r.text
                    .contains("endpoint app.example.com /.abalone/unknown"),
                "{}",
                r.text
            );
        } else {
            assert_eq!(status_of(&r.text), status, "vector {n}: {}", r.text);
        }
    }
    // Raw UTF-8 (vector 56).
    let mut s = b"GET /api/\xc3\xa9 HTTP/1.1\r\nhost: app.example.com\r\nconnection: close\r\n\r\n"
        .to_vec();
    let r = raw(env.addr, &s, WAIT).await;
    assert_eq!(status_of(&r.text), 400, "vector 56: {}", r.text);
    s.clear();
    // CONNECT (vector 50): 400, and the connection closes, so bytes a client sends
    // optimistically after `CONNECT` are never read as a request (vector 104).
    let r = raw(
        env.addr,
        b"CONNECT app.example.com:443 HTTP/1.1\r\nhost: app.example.com:443\r\n\r\nGET /api/x HTTP/1.1\r\nhost: app.example.com\r\n\r\n",
        WAIT,
    )
    .await;
    assert_eq!(status_of(&r.text), 400, "vector 50: {}", r.text);
    assert!(r.closed, "vector 104");
    assert!(
        r.text.to_ascii_lowercase().contains("connection: close"),
        "{}",
        r.text
    );
    assert_eq!(r.text.matches("HTTP/1.1 ").count(), 1, "{}", r.text);
    assert_eq!(
        env.app
            .connections
            .load(std::sync::atomic::Ordering::SeqCst),
        before,
        "no refused request reaches the upstream"
    );
}

#[tokio::test]
async fn vectors_host() {
    let env = Env::default().await;
    for (n, host, status) in [
        (25, "host: APP.Example.COM\r\n", 200),
        (26, "host: app.example.com.\r\n", 400),
        (27, "host: app.example.com:443\r\n", 200),
        (28, "host: app.example.com:8443\r\n", 404),
        (29, "host: 10.0.0.5\r\n", 404),
        (
            30,
            "host: app.example.com\r\nhost: app.example.com\r\n",
            400,
        ),
        (31, "host: user@app.example.com\r\n", 400),
        (70, "host: app.example.com:\r\n", 400),
        (71, "host: app.example.com:0443\r\n", 400),
        (72, "host: app.example.com:70000\r\n", 400),
        (60, "host: nothing.example.com\r\n", 404),
    ] {
        let r = send(&env, "GET /static/x HTTP/1.1", host).await;
        assert_eq!(status_of(&r.text), status, "vector {n}: {}", r.text);
        if status == 200 {
            assert!(upstream_line(&r).starts_with("GET /static/x"), "vector {n}");
        }
    }
    // 33: absolute-form naming another host.
    let r = raw(
        env.addr,
        b"GET http://evil.example.com/ HTTP/1.1\r\nhost: app.example.com\r\nconnection: close\r\n\r\n",
        WAIT,
    )
    .await;
    assert_eq!(status_of(&r.text), 400, "vector 33: {}", r.text);
    // Absolute-form with a non-HTTP scheme.
    let r = raw(
        env.addr,
        b"GET ftp://app.example.com/ HTTP/1.1\r\nhost: app.example.com\r\nconnection: close\r\n\r\n",
        WAIT,
    )
    .await;
    assert_eq!(status_of(&r.text), 400, "{}", r.text);
    // A 404 for an unknown host and for an unknown path are the same response (60).
    let a = send(&env, "GET /x HTTP/1.1", "host: nothing.example.com\r\n").await;
    let b = send(&env, "GET /x HTTP/1.1", "host: public.example.com\r\n").await;
    assert_eq!(status_of(&b.text), 200);
    let c = send(
        &env,
        "GET /.abalone/signin HTTP/1.1",
        "host: public.example.com\r\n",
    )
    .await;
    assert_eq!(status_of(&c.text), 404, "vector 92: {}", c.text);
    let strip_date = |t: &str| {
        t.lines()
            .filter(|l| !l.to_ascii_lowercase().starts_with("date:"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    assert_eq!(strip_date(&a.text), strip_date(&c.text));
}

#[tokio::test]
async fn vector_75_http10_is_505_and_closes() {
    let env = Env::default().await;
    // Without `Connection: close`: the proxy closes on its own.
    let r = raw(
        env.addr,
        b"GET / HTTP/1.0\r\nhost: app.example.com\r\n\r\n",
        WAIT,
    )
    .await;
    assert_eq!(status_of(&r.text), 505, "{}", r.text);
    assert!(r.closed, "connection closed after the 505");
}

#[tokio::test]
async fn vectors_endpoints() {
    let env = Env::default().await;
    // 21: endpoint on an app origin, nothing reaches the upstream.
    let r = on_app(&env, "GET /.abalone/callback?code=x HTTP/1.1").await;
    assert!(
        r.text
            .contains("endpoint app.example.com /.abalone/callback 0"),
        "{}",
        r.text
    );
    // The auth origin's host.
    let r = send(
        &env,
        "GET /.abalone/signin HTTP/1.1",
        "host: auth.example.com\r\n",
    )
    .await;
    assert!(
        r.text
            .contains("endpoint auth.example.com /.abalone/signin"),
        "{}",
        r.text
    );
    // Any other path on the auth host is 404.
    let r = send(&env, "GET /x HTTP/1.1", "host: auth.example.com\r\n").await;
    assert_eq!(status_of(&r.text), 404, "{}", r.text);
    // Body read up to 64 KiB.
    let body = "a".repeat(100);
    let req = format!(
        "POST /.abalone/logout HTTP/1.1\r\nhost: app.example.com\r\ncontent-length: 100\r\nconnection: close\r\n\r\n{body}"
    );
    let r = raw(env.addr, req.as_bytes(), WAIT).await;
    assert!(r.text.contains("/.abalone/logout 100"), "{}", r.text);
    let req = format!(
        "POST /.abalone/logout HTTP/1.1\r\nhost: app.example.com\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        64 * 1024 + 1
    );
    let r = raw(env.addr, req.as_bytes(), WAIT).await;
    assert_eq!(status_of(&r.text), 413, "{}", r.text);
    assert_eq!(
        env.app
            .connections
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );
}

#[tokio::test]
async fn vectors_sessions_and_gate() {
    let env = Env::default().await;
    let get = |headers: &'static [(&'static str, &'static str)]| {
        env.get("app.example.com", "/api/x", headers)
    };
    // 45, 48: navigation without a session.
    let r = get(&[
        ("sec-fetch-mode", "navigate"),
        ("sec-fetch-dest", "document"),
    ])
    .await;
    assert_eq!(r.status(), StatusCode::FOUND);
    let r = get(&[("accept", "text/html")]).await;
    assert_eq!(r.status(), StatusCode::FOUND);
    // 46, 47.
    let r = get(&[("sec-fetch-mode", "cors")]).await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let r = get(&[("sec-fetch-mode", "navigate"), ("sec-fetch-dest", "iframe")]).await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    // A repeated mode must not activate the Accept fallback, and a repeated
    // destination must not count as a navigation without a destination.
    let r = get(&[
        ("accept", "text/html"),
        ("sec-fetch-mode", "navigate"),
        ("sec-fetch-mode", "cors"),
    ])
    .await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let r = get(&[
        ("sec-fetch-mode", "navigate"),
        ("sec-fetch-dest", "document"),
        ("sec-fetch-dest", "iframe"),
    ])
    .await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let r = get(&[("sec-fetch-mode", "navigate")]).await;
    assert_eq!(r.status(), StatusCode::FOUND);
    // 87: duplicate session cookies: sign-in, cookie cleared.
    let r = get(&[
        (
            "cookie",
            "__Host-abalone-session=a; __Host-abalone-session=b",
        ),
        ("accept", "text/html"),
    ])
    .await;
    assert_eq!(r.status(), StatusCode::FOUND);
    assert!(
        r.headers()
            .get("set-cookie")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
    // 76, 77, 78.
    let post = |origin: Option<&'static str>, site: Option<&'static str>| {
        let mut b = Request::post("/api/x")
            .header("host", "app.example.com")
            .header("cookie", SESSION_COOKIE);
        if let Some(o) = origin {
            b = b.header("origin", o);
        }
        if let Some(s) = site {
            b = b.header("sec-fetch-site", s);
        }
        h1(env.addr, b.body(full("x")).unwrap())
    };
    let r = post(Some("https://evil.example.com"), None).await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert!(text(r).await.contains("origin_refused"));
    let r = post(None, Some("same-site")).await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    for value in [b"cross-site".as_slice(), b"\xff"] {
        let mut req = Request::post("/api/x")
            .header("host", "app.example.com")
            .header("cookie", SESSION_COOKIE)
            .header("sec-fetch-site", value);
        if value == b"cross-site" {
            req = req.header("sec-fetch-site", "same-origin");
        }
        let r = h1(env.addr, req.body(full("x")).unwrap()).await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        assert!(text(r).await.contains("origin_refused"));
    }
    let r = post(None, None).await;
    assert_eq!(r.status(), StatusCode::OK);
    let t = text(r).await;
    assert_eq!(
        echoed_header(&t, "abalone-assertion"),
        ["test-assertion-app"]
    );
    // 81: preflight without a session is forwarded without an assertion.
    let r = h1(
        env.addr,
        Request::options("/api/x")
            .header("host", "app.example.com")
            .header("origin", "https://app.example.com")
            .header("access-control-request-method", "POST")
            .body(empty())
            .unwrap(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    assert!(echoed_header(&text(r).await, "abalone-assertion").is_empty());
    // 82: service worker script.
    let r = get(&[("cookie", SESSION_COOKIE), ("service-worker", "script")]).await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    // A gate `Respond` is never forwarded.
    let before = env
        .app
        .connections
        .load(std::sync::atomic::Ordering::SeqCst);
    let r = env
        .get("app.example.com", "/denied", &[("cookie", SESSION_COOKIE)])
        .await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        env.app
            .connections
            .load(std::sync::atomic::Ordering::SeqCst),
        before
    );
}

#[tokio::test]
async fn h2_vectors() {
    let env = Env::default().await;
    let mut c = h2_conn(env.addr).await;
    let mut send = |uri: &str, host: Option<&str>| {
        let mut b = Request::get(uri).version(Version::HTTP_2);
        if let Some(h) = host {
            b = b.header("host", h);
        }
        c.send_request(b.header("cookie", SESSION_COOKIE).body(empty()).unwrap())
    };
    // Through h2c to the h1 upstream.
    let r = send("http://app.example.com/api/x", None).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let t = text(r).await;
    assert!(t.starts_with("GET /api/x HTTP/1.1"), "{t}");
    assert_eq!(echoed_header(&t, "host"), ["app.example.com"]);
    // 32.
    let r = send("http://app.example.com/api/x", Some("evil.example.com"))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    // 73.
    let r = send("http://APP.example.com/api/x", Some("app.example.com:443"))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
}

#[tokio::test]
async fn h2_without_authority_is_400() {
    use crate::harness::h2raw::*;
    let env = Env::default().await;
    let mut s = connect(env.addr).await;
    // 74: Host and no :authority.
    let mut b = Vec::new();
    literal(&mut b, b":method", b"GET");
    literal(&mut b, b":scheme", b"http");
    literal(&mut b, b":path", b"/static/x");
    literal(&mut b, b"host", b"app.example.com");
    use tokio::io::AsyncWriteExt;
    s.write_all(&frame(HEADERS, END_HEADERS | END_STREAM, 1, &b))
        .await
        .unwrap();
    let (frames, _) = read_frames(&mut s, Duration::from_millis(500)).await;
    let headers = frames
        .iter()
        .find(|f| f.0 == HEADERS && f.2 == 1)
        .expect("response");
    // HPACK static index 13 is `:status 404`, 12 `:status 400` (indexed field 0x80 | idx).
    assert_eq!(headers.3.first(), Some(&(0x80 | 12)), "{frames:?}");
}

#[tokio::test]
async fn h2_upstream_gets_canonical_authority() {
    let env = Env::default().await;
    let r = env.get("H2.example.com:443", "/x?q=1", &[]).await;
    assert_eq!(r.status(), StatusCode::OK);
    let t = text(r).await;
    // The h2 upstream sees an absolute URI built from `:authority` = canonical host.
    assert!(
        t.starts_with("GET http://h2.example.com/x?q=1 HTTP/2.0"),
        "{t}"
    );
    assert!(echoed_header(&t, "host").is_empty(), "{t}");
}

#[tokio::test]
async fn fragment_is_dropped_before_routing() {
    // The `http` crate discards a fragment while parsing the target, on HTTP/1.1 and
    // HTTP/2 alike, so Abalone never sees it: routing, policy and the upstream all get
    // the target without it (routing.md §1.3, note on `#`).
    let env = Env::default().await;
    let r = on_app(&env, "GET /api/x#/../../admin HTTP/1.1").await;
    assert_eq!(status_of(&r.text), 200, "{}", r.text);
    assert_eq!(upstream_line(&r), "GET /api/x HTTP/1.1");
    assert_eq!(last_route(&env).as_deref(), Some("api"));
    let r = on_app(&env, "GET /api?q=1#x HTTP/1.1").await;
    assert_eq!(upstream_line(&r), "GET /api?q=1 HTTP/1.1");
    let mut s = crate::harness::h2raw::connect(env.addr).await;
    {
        use crate::harness::h2raw::*;
        use tokio::io::AsyncWriteExt;
        let block = request_block(
            "/api/x#frag",
            "app.example.com",
            &[(b"cookie", SESSION_COOKIE.as_bytes())],
        );
        s.write_all(&frame(HEADERS, END_HEADERS | END_STREAM, 1, &block))
            .await
            .unwrap();
        let (frames, _) = read_frames(&mut s, Duration::from_millis(500)).await;
        let body: Vec<u8> = frames
            .iter()
            .filter(|f| f.0 == DATA)
            .flat_map(|f| f.3.clone())
            .collect();
        let body = String::from_utf8_lossy(&body);
        assert!(body.starts_with("GET /api/x HTTP/1.1"), "{body}");
    }
}

#[tokio::test]
async fn internal_listener() {
    let env = Env::default().await;
    let r = h1(
        env.internal,
        Request::get("/healthz")
            .header("host", "x")
            .body(empty())
            .unwrap(),
    )
    .await;
    assert_eq!(text(r).await, "internal /healthz");
}

/// Reads from `s` until `needle` appears, EOF, or `wait`.
async fn read_until(s: &mut tokio::net::TcpStream, needle: &str, wait: Duration) -> String {
    use tokio::io::AsyncReadExt;
    let mut out = Vec::new();
    let _ = tokio::time::timeout(wait, async {
        let mut buf = [0u8; 4096];
        while !String::from_utf8_lossy(&out).contains(needle) {
            match s.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => out.extend_from_slice(&buf[..n]),
            }
        }
    })
    .await;
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test]
async fn expect_100_continue_follows_the_decisions() {
    use tokio::io::AsyncWriteExt;
    let env = Env::default().await;
    // Vector 105: no session on a browser route. The final 401 comes without a
    // `100 Continue`: the client never sends the body.
    let r = raw(
        env.addr,
        b"POST /api/x HTTP/1.1\r\nhost: app.example.com\r\nexpect: 100-continue\r\ncontent-length: 5\r\n\r\n",
        WAIT,
    )
    .await;
    assert_eq!(status_of(&r.text), 401, "{}", r.text);
    assert!(!r.text.contains("100 Continue"), "{}", r.text);
    assert_eq!(
        env.app
            .connections
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );
    // Vector 106: admitted. `100 Continue` first, then the body is forwarded, without
    // `Expect`.
    let mut s = tokio::net::TcpStream::connect(env.addr).await.unwrap();
    s.write_all(
        format!(
            "POST /api/x HTTP/1.1\r\nhost: app.example.com\r\ncookie: {SESSION_COOKIE}\r\nexpect: 100-continue\r\ncontent-length: 5\r\nconnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let interim = read_until(&mut s, "\r\n\r\n", WAIT).await;
    assert!(
        interim.starts_with("HTTP/1.1 100 Continue\r\n"),
        "{interim}"
    );
    s.write_all(b"hello").await.unwrap();
    let rest = read_until(&mut s, "body-len: 5", WAIT).await;
    assert_eq!(status_of(&rest), 200, "{rest}");
    assert!(echoed_header(&rest, "expect").is_empty(), "{rest}");
}

#[tokio::test]
async fn other_expectations_are_417() {
    let env = Env::default().await;
    // Vectors 107–109.
    for expect in [
        "expect: 100-continue-please\r\n",
        "expect: 100-continue, foo\r\n",
        "expect: 100-continue\r\nexpect: 100-continue\r\n",
    ] {
        let req = format!(
            "POST /api/x HTTP/1.1\r\nhost: app.example.com\r\ncookie: {SESSION_COOKIE}\r\n{expect}content-length: 0\r\nconnection: close\r\n\r\n"
        );
        let r = raw(env.addr, req.as_bytes(), WAIT).await;
        assert_eq!(status_of(&r.text), 417, "{expect}: {}", r.text);
    }
    assert_eq!(
        env.app
            .connections
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );
}
