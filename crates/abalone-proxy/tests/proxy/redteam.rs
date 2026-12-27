//! Wave B red-team findings on the transport (docs/reviews/waveb-transport.md).
//!
//! The `rt*` tests demonstrated the findings and now pin their fixes; the `held_*` tests
//! pin behaviour that held up under attack.

use std::time::Duration;

use http::{HeaderMap, HeaderValue, Request, Response, StatusCode};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use crate::harness::*;

const WAIT: Duration = Duration::from_secs(3);

/// The deny-lists of routing.md §6.1 and §6.2 step 3, plus the hop-by-hop names, as
/// lowercase names or prefixes (`*`).
const DENIED: &[&str] = &[
    "abalone-*",
    "x-pomerium-*",
    "x-forwarded-*",
    "x-auth-request-*",
    "x-authenticated-*",
    "x-webauth-*",
    "remote-user",
    "x-remote-*",
    "x-user",
    "x-email",
    "x-user-id",
    "x-goog-authenticated-user-*",
    "x-goog-iap-jwt-assertion",
    "x-appengine-*",
    "x-ms-client-principal*",
    "x-amzn-oidc-*",
    "cf-access-*",
    "tailscale-user-*",
    "forwarded",
    "x-original-*",
    "x-envoy-*",
    "cf-connecting-*",
    "x-real-ip",
    "true-client-ip",
    "x-client-ip",
    "x-http-method-override",
];

fn denied(name: &str) -> bool {
    DENIED.iter().any(|r| match r.strip_suffix('*') {
        Some(p) => name.starts_with(p),
        None => name == *r,
    })
}

/// Names of the echoed upstream request headers.
fn echoed_names(echo: &str) -> Vec<String> {
    echo.lines()
        .skip(1)
        .filter_map(|l| l.split_once(": ").map(|(k, _)| k.to_ascii_lowercase()))
        .collect()
}

/// RT-01. A header whose name differs from a denied one only by `_` for `-` reaches the
/// upstream. CGI, WSGI, Rack and PHP-FPM map both spellings to the same variable
/// (`HTTP_X_FORWARDED_USER`), so on those upstreams the client sets the identity or
/// forwarding header Abalone claims to strip, or races Abalone's own `X-Forwarded-For`.
#[tokio::test]
async fn rt01_underscore_spellings_of_denied_headers_are_stripped() {
    let env = Env::default().await;
    for (path, cookie) in [("/static/x", ""), ("/api/x", SESSION_COOKIE)] {
        let mut headers = vec![
            ("abalone_assertion", "forged"),
            ("x_forwarded_user", "admin"),
            ("x_forwarded_for", "6.6.6.6"),
            ("remote_user", "admin"),
            ("x_webauth_user", "admin"),
            ("cf_access_authenticated_user_email", "admin@example.com"),
            ("x-forwarded_email", "admin@example.com"),
        ];
        if !cookie.is_empty() {
            headers.push(("cookie", cookie));
        }
        let (s, t) = env.get_text("app.example.com", path, &headers).await;
        assert_eq!(s, StatusCode::OK, "{t}");
        let leaked: Vec<_> = echoed_names(&t)
            .into_iter()
            .filter(|n| n.contains('_') && denied(&n.replace('_', "-")))
            .collect();
        assert!(leaked.is_empty(), "{path}: forwarded {leaked:?}\n{t}");
    }
}

/// Upstream that answers with the names and values of the request trailers it received.
fn trailer_echo() -> Handler {
    handler(|req: Request<Incoming>| async move {
        let collected = req.into_body().collect().await;
        let mut out = String::from("trailers\n");
        if let Ok(c) = collected
            && let Some(t) = c.trailers()
        {
            for (k, v) in t {
                out.push_str(&format!("{k}: {}\n", String::from_utf8_lossy(v.as_bytes())));
            }
        }
        Response::new(full(out))
    })
}

/// RT-02. Request trailers are forwarded without header hygiene: a client declares
/// `Trailer: x-forwarded-user, abalone-assertion` and sends those fields after the last
/// chunk; hyper's client re-emits every declared trailer to the upstream. Upstreams that
/// merge trailers into the header set (Tomcat `allowedTrailerHeaders`, Apache httpd
/// `MergeTrailers On`, frameworks reading "the last value" of a field) then see the forged
/// identity headers.
#[tokio::test]
async fn rt02_request_trailers_do_not_carry_denied_fields_h1() {
    let env = Env::start(Options::default().app(trailer_echo())).await;
    let req = b"POST /static/x HTTP/1.1\r\nhost: app.example.com\r\ntransfer-encoding: chunked\r\ntrailer: x-forwarded-user, abalone-assertion, x-forwarded-for\r\nconnection: close\r\n\r\n3\r\nabc\r\n0\r\nx-forwarded-user: admin\r\nabalone-assertion: forged\r\nx-forwarded-for: 6.6.6.6\r\n\r\n";
    let r = raw(env.addr, req, WAIT).await;
    assert_eq!(status_of(&r.text), 200, "{}", r.text);
    let body = r.text.split("\r\n\r\n").nth(1).unwrap_or_default();
    let leaked: Vec<_> = echoed_names(body)
        .into_iter()
        .filter(|n| denied(n))
        .collect();
    assert!(leaked.is_empty(), "trailers forwarded: {leaked:?}\n{body}");
}

/// A body of unknown length: one data frame, then trailers. An unknown length makes the
/// upstream hop chunked, which is what carries trailers on HTTP/1.1.
struct DataThenTrailers(Option<bytes::Bytes>, Option<HeaderMap>);

impl http_body::Body for DataThenTrailers {
    type Data = bytes::Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<bytes::Bytes>, BoxError>>> {
        if let Some(d) = self.0.take() {
            return std::task::Poll::Ready(Some(Ok(http_body::Frame::data(d))));
        }
        std::task::Poll::Ready(self.1.take().map(|t| Ok(http_body::Frame::trailers(t))))
    }
}

/// RT-02, HTTP/2 client side: trailers arrive as a final HEADERS frame; the client's own
/// `Trailer` header, which survives hygiene, makes the HTTP/1.1 upstream hop emit them.
#[tokio::test]
async fn rt02_request_trailers_do_not_carry_denied_fields_h2() {
    let env = Env::start(Options::default().app(trailer_echo())).await;
    let mut sender = h2_conn(env.addr).await;
    let mut trailers = HeaderMap::new();
    trailers.insert("x-forwarded-user", HeaderValue::from_static("admin"));
    trailers.insert("abalone-assertion", HeaderValue::from_static("forged"));
    let body =
        DataThenTrailers(Some(bytes::Bytes::from_static(b"abc")), Some(trailers)).boxed_unsync();
    let req = Request::post("http://app.example.com/static/x")
        .version(http::Version::HTTP_2)
        .header("trailer", "x-forwarded-user, abalone-assertion")
        .body(body)
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let t = text(resp).await;
    let leaked: Vec<_> = echoed_names(&t).into_iter().filter(|n| denied(n)).collect();
    assert!(leaked.is_empty(), "trailers forwarded: {leaked:?}\n{t}");
}

fn responder(headers: &'static [(&'static str, &'static str)]) -> Handler {
    handler(move |_req| async move {
        let mut r = Response::builder().status(200);
        for (k, v) in headers {
            r = r.header(*k, *v);
        }
        r.body(full("ok")).unwrap()
    })
}

/// Whether a `Cache-Control` value forbids shared caches from storing the whole response:
/// an unqualified `private` or `no-store` (RFC 9111 §5.2.2.5, §5.2.2.7).
fn shared_cache_forbidden(cc: &str) -> bool {
    cc.split(',')
        .map(str::trim)
        .any(|d| d.eq_ignore_ascii_case("private") || d.eq_ignore_ascii_case("no-store"))
}

/// RT-03. `private="set-cookie"` is the qualified form: it only withholds the named field
/// from shared caches and lets them store the rest (RFC 9111 §5.2.2.7). The rewrite counts
/// it as protective and adds nothing, so an authenticated `browser` response stays
/// shared-cacheable for an hour.
#[tokio::test]
async fn rt03_qualified_private_does_not_count_as_private() {
    for cc in [
        "max-age=3600, private=\"set-cookie\"",
        "private=set-cookie, max-age=3600",
    ] {
        let env = Env::start(
            Options::default().app(responder(Box::leak(Box::new([("cache-control", cc)])))),
        )
        .await;
        let r = env
            .get("app.example.com", "/api/x", &[("cookie", SESSION_COOKIE)])
            .await;
        let got = r
            .headers()
            .get("cache-control")
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        assert!(
            shared_cache_forbidden(&got),
            "upstream {cc:?} forwarded as {got:?}"
        );
    }
}

/// RT-04. Identity and client-address headers of widely deployed forward-auth proxies and
/// frameworks are not in the built-in lists: Authelia (`Remote-Groups`, `Remote-Email`,
/// `Remote-Name`), Keycloak Gatekeeper / Louketo (`X-Auth-*`), authentik (`X-Authentik-*`),
/// Vouch (`X-Vouch-*`), and the client-address headers `Client-IP`, `X-Forwarded`,
/// `Forwarded-For`, `X-Scheme` (Tornado), read by common "real IP" helpers. An application
/// migrated from one of those proxies trusts them.
#[tokio::test]
async fn rt04_common_auth_proxy_headers_are_stripped() {
    let env = Env::default().await;
    let planted = [
        ("remote-groups", "admins"),
        ("remote-email", "admin@example.com"),
        ("remote-name", "Admin"),
        ("x-auth-username", "admin"),
        ("x-auth-email", "admin@example.com"),
        ("x-auth-roles", "admin"),
        ("x-authentik-username", "admin"),
        ("x-authentik-groups", "admins"),
        ("x-vouch-user", "admin"),
        ("client-ip", "6.6.6.6"),
        ("x-forwarded", "for=6.6.6.6"),
        ("forwarded-for", "6.6.6.6"),
        ("x-scheme", "http"),
    ];
    let (s, t) = env.get_text("app.example.com", "/static/x", &planted).await;
    assert_eq!(s, StatusCode::OK);
    let leaked: Vec<_> = planted
        .iter()
        .filter(|(n, _)| !echoed_header(&t, n).is_empty())
        .map(|(n, _)| *n)
        .collect();
    assert!(leaked.is_empty(), "forwarded: {leaked:?}\n{t}");
}

/// RT-05. An upgraded connection leaves the connection semaphore: hyper's connection
/// future completes when it hands the socket to the upgrade, `serve_connection` returns and
/// drops the `max_connections` permit, while the tunnel lives on in a detached task. With
/// `max_connections = 1`, a second client is served while a WebSocket is open.
#[tokio::test]
async fn rt05_upgraded_connections_count_against_max_connections() {
    let env = Env::start(Options::default().extra("[limits]\nmax_connections = 1\n")).await;
    let mut ws = TcpStream::connect(env.addr).await.unwrap();
    ws.write_all(b"GET /chat HTTP/1.1\r\nhost: wspub.example.com\r\nconnection: Upgrade\r\nupgrade: websocket\r\nsec-websocket-version: 13\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
        .await
        .unwrap();
    let head = tokio::time::timeout(WAIT, read_head(&mut ws))
        .await
        .unwrap();
    assert_eq!(status_of(&head), 101, "{head}");
    tokio::time::sleep(Duration::from_millis(100)).await;
    let addr = env.addr;
    let second = tokio::spawn(async move {
        raw(
            addr,
            b"GET /static/x HTTP/1.1\r\nhost: app.example.com\r\nconnection: close\r\n\r\n",
            Duration::from_secs(2),
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    let served = second.is_finished();
    drop(ws);
    let r = second.await.unwrap();
    assert!(
        !served,
        "second connection served while the only connection slot holds a WebSocket: {}",
        r.text
    );
    // The slot is released when the tunnel closes.
    assert_eq!(status_of(&r.text), 200, "{}", r.text);
}

/// Held up: framing variants are refused, or decoded once with the connection closed, and
/// the upstream never sees the client's framing headers.
#[tokio::test]
async fn held_framing_variants() {
    let env = Env::default().await;
    let refused: &[&[u8]] = &[
        // Coding list not ending in chunked.
        b"POST /static/x HTTP/1.1\r\nhost: app.example.com\r\ntransfer-encoding: chunked, identity\r\nconnection: close\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
        b"POST /static/x HTTP/1.1\r\nhost: app.example.com\r\ntransfer-encoding: xchunked\r\ncontent-length: 3\r\nconnection: close\r\n\r\nabc",
        b"POST /static/x HTTP/1.1\r\nhost: app.example.com\r\ncontent-length: 3, 3\r\nconnection: close\r\n\r\nabc",
        b"POST /static/x HTTP/1.1\r\nhost: app.example.com\r\ncontent-length: +3\r\nconnection: close\r\n\r\nabc",
        // Control byte in a header name.
        b"GET /static/x HTTP/1.1\r\nhost: app.example.com\r\nx-a\x01: 1\r\n\r\n",
        // Repeated or layered transfer codings (RT-I2): refused rather than decoded once.
        b"POST /static/x HTTP/1.1\r\nhost: app.example.com\r\ntransfer-encoding: identity, chunked\r\nconnection: close\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
        b"POST /static/x HTTP/1.1\r\nhost: app.example.com\r\ntransfer-encoding: chunked\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
        b"POST /static/x HTTP/1.1\r\nhost: app.example.com\r\ntransfer-encoding: chunked, chunked\r\nconnection: close\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
        // Absolute form: userinfo, non-HTTP scheme; authority form.
        b"GET http://user@app.example.com/static/x HTTP/1.1\r\nhost: app.example.com\r\n\r\n",
        b"GET ws://app.example.com/static/x HTTP/1.1\r\nhost: app.example.com\r\n\r\n",
        b"GET app.example.com:443 HTTP/1.1\r\nhost: app.example.com\r\n\r\n",
    ];
    for req in refused {
        let r = raw(env.addr, req, WAIT).await;
        assert_eq!(
            status_of(&r.text),
            400,
            "{}\n{}",
            String::from_utf8_lossy(req),
            r.text
        );
    }
    // Case and whitespace variants of a valid chunked coding are decoded as chunked; the
    // upstream gets Abalone's own framing.
    for te in ["CHUNKED", "\tchunked"] {
        let req = format!(
            "POST /static/x HTTP/1.1\r\nhost: app.example.com\r\ntransfer-encoding: {te}\r\nconnection: close\r\n\r\n3\r\nabc\r\n0\r\n\r\n"
        );
        let r = raw(env.addr, req.as_bytes(), WAIT).await;
        assert_eq!(status_of(&r.text), 200, "{te:?}: {}", r.text);
        let body = r.text.split("\r\n\r\n").nth(1).unwrap_or_default();
        assert_eq!(
            echoed_header(body, "transfer-encoding"),
            ["chunked"],
            "{body}"
        );
        assert_eq!(echoed_header(body, "body-len"), ["3"], "{body}");
        assert!(r.closed, "connection closed after a request with TE");
    }
}

/// Held up: absolute-form targets are reduced to origin form; the forwarded line never
/// carries the client's scheme or authority.
#[tokio::test]
async fn held_absolute_form_reduced() {
    let env = Env::default().await;
    for line in [
        "GET http://app.example.com/static/x HTTP/1.1",
        "GET https://APP.example.com:443/static/x HTTP/1.1",
    ] {
        let req = format!("{line}\r\nhost: app.example.com\r\nconnection: close\r\n\r\n");
        let r = raw(env.addr, req.as_bytes(), WAIT).await;
        assert_eq!(status_of(&r.text), 200, "{line}: {}", r.text);
        let body = r.text.split("\r\n\r\n").nth(1).unwrap_or_default();
        assert!(body.starts_with("GET /static/x HTTP/1.1"), "{body}");
    }
}

/// Held up: `Upgrade: h2c` (with `HTTP2-Settings`) on a keep-alive connection is a plain
/// request; the next request on the connection is parsed as HTTP/1.1 and routed again.
#[tokio::test]
async fn held_h2c_upgrade_is_plain_http11() {
    let env = Env::default().await;
    let mut s = TcpStream::connect(env.addr).await.unwrap();
    s.write_all(b"GET /static/x HTTP/1.1\r\nhost: app.example.com\r\nupgrade: h2c\r\nhttp2-settings: AAMAAABkAAQAoAAAAAIAAAAA\r\nconnection: upgrade, http2-settings\r\n\r\nGET /admin HTTP/1.1\r\nhost: app.example.com\r\nconnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut out = Vec::new();
    let _ =
        tokio::time::timeout(WAIT, tokio::io::AsyncReadExt::read_to_end(&mut s, &mut out)).await;
    let text = String::from_utf8_lossy(&out);
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    // A status line, not a bare "101": random request and trace IDs can contain it.
    assert!(!text.contains("HTTP/1.1 101"), "{text}");
    // The second request went through the gate (no session: 401), not to the upstream.
    assert!(text.contains("HTTP/1.1 401"), "{text}");
    assert!(
        !text.to_ascii_lowercase().contains("upgrade: h2c"),
        "{text}"
    );
}

/// RT-10. An upstream's `Clear-Site-Data: "cookies"` (or `"*"`) is forwarded.
/// Browsers then delete every cookie of the response's registrable domain, which includes
/// `__Host-abalone-session` on this origin, the session cookies of every sibling app
/// origin and, when it shares the site, the auth origin's central-session cookies: one
/// upstream signs the user out of every application, which routing.md §6.3 step 3 rules out
/// ("an upstream can never set or clear Abalone's cookies through headers").
#[tokio::test]
async fn rt10_upstream_clear_site_data_cannot_clear_abalone_cookies() {
    for value in ["\"cookies\"", "\"*\"", "\"cache\", \"cookies\""] {
        let env = Env::start(
            Options::default().app(responder(Box::leak(Box::new([("clear-site-data", value)])))),
        )
        .await;
        let r = env
            .get("app.example.com", "/api/x", &[("cookie", SESSION_COOKIE)])
            .await;
        let leaked: Vec<_> = r
            .headers()
            .get_all("clear-site-data")
            .iter()
            .map(|v| v.to_str().unwrap().to_ascii_lowercase())
            .filter(|v| v.contains("cookies") || v.contains("\"*\""))
            .collect();
        assert!(leaked.is_empty(), "forwarded: {leaked:?}");
    }
}

/// Routes and upstreams for the fixes' own tests: an upstream that accepts `_` names, and
/// public routes with `trailers` and `allow_clear_site_data`, over HTTP/1.1 and HTTP/2.
const FIX_ROUTES: &str = r#"
[[upstreams]]
id = "under"
url = "http://{APP}"
allow_underscore_headers = true

[[upstreams]]
id = "apph2"
url = "http://{APP}"
http2 = true

[[routes]]
id = "under"
host = "under.example.com"
path = "/"
mode = "public"
upstream = "under"
strip_request_headers = ["x-tenant"]

[[routes]]
id = "grpc"
host = "grpc.example.com"
path = "/"
mode = "public"
upstream = "apph2"
trailers = true

[[routes]]
id = "notrailers"
host = "notrailers.example.com"
path = "/"
mode = "public"
upstream = "apph2"

[[routes]]
id = "csd"
host = "csd.example.com"
path = "/"
mode = "public"
upstream = "app"
allow_clear_site_data = true
"#;

/// RT-01: the drop is recorded as `header.dropped`; with `allow_underscore_headers` the
/// upstream gets `_` names back, except the denied names in their `_` spelling (built-in
/// lists, the route's `strip_request_headers`, hop-by-hop, framing).
#[tokio::test]
async fn underscore_headers_dropped_and_opt_in() {
    use abalone_proxy::observe::Reason;
    let env = Env::start(Options::default().extra(FIX_ROUTES)).await;
    let sent = [
        ("x_custom", "1"),
        ("abalone_assertion", "forged"),
        ("x_forwarded_for", "6.6.6.6"),
        ("remote_user", "admin"),
        ("x_tenant", "other"),
        ("transfer_encoding", "chunked"),
        ("connection", "x_nominated"),
        ("x_nominated", "1"),
    ];
    let (s, t) = env.get_text("app.example.com", "/static/x", &sent).await;
    assert_eq!(s, StatusCode::OK);
    assert!(!echoed_names(&t).iter().any(|n| n.contains('_')), "{t}");
    let (s, t) = env.get_text("under.example.com", "/x", &sent).await;
    assert_eq!(s, StatusCode::OK);
    let names: Vec<_> = echoed_names(&t)
        .into_iter()
        .filter(|n| n.contains('_'))
        .collect();
    assert_eq!(names, ["x_custom"], "{t}");
    assert_eq!(echoed_header(&t, "x-forwarded-for"), ["127.0.0.1"], "{t}");
    let (s, _) = env
        .get_text("under.example.com", "/x", &[("x_custom", "1")])
        .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = env.get_text("app.example.com", "/static/y", &[]).await;
    assert_eq!(s, StatusCode::OK);
    let requests = env.observer.requests.lock().unwrap().clone();
    let reasons: Vec<_> = requests.iter().map(|r| r.reasons.clone()).collect();
    assert_eq!(
        reasons,
        [
            vec![Reason::HeaderDropped],
            vec![Reason::HeaderDropped],
            vec![],
            vec![]
        ]
    );
    assert_eq!(Reason::HeaderDropped.code(), "header.dropped");
}

/// An HTTP/2 upstream answering a body and trailers, including ones hygiene removes.
fn trailer_responder() -> Handler {
    handler(|req: Request<Incoming>| async move {
        let collected = req.into_body().collect().await;
        let mut seen = String::from("trailers\n");
        if let Ok(c) = collected
            && let Some(t) = c.trailers()
        {
            for (k, v) in t {
                seen.push_str(&format!("{k}: {}\n", String::from_utf8_lossy(v.as_bytes())));
            }
        }
        let mut trailers = HeaderMap::new();
        trailers.insert("grpc-status", HeaderValue::from_static("0"));
        trailers.insert(
            "set-cookie",
            HeaderValue::from_static("__Host-abalone-session=x"),
        );
        trailers.insert("abalone-assertion", HeaderValue::from_static("leak"));
        trailers.insert("clear-site-data", HeaderValue::from_static("\"cookies\""));
        trailers.insert("cdn-cache-control", HeaderValue::from_static("public"));
        for &name in abalone_core::config::ROUTE_RESPONSE_HEADERS {
            trailers.insert(name, HeaderValue::from_static("late"));
        }
        let body = DataThenTrailers(Some(bytes::Bytes::from(seen)), Some(trailers)).boxed_unsync();
        Response::builder()
            .header("trailer", "grpc-status, set-cookie, abalone-assertion")
            .header("trailer", "referrer-policy, cdn-cache-control")
            .body(body)
            .unwrap()
    })
}

/// RT-02, RT-I4: with `trailers = true`, trailers pass in both directions after header
/// hygiene (gRPC's `grpc-status` arrives, identity and cookie fields do not); without it,
/// none pass and the `Trailer` header is removed.
#[tokio::test]
async fn trailers_opt_in_filters_and_default_drops() {
    let env = Env::start(
        Options::default()
            .extra(FIX_ROUTES)
            .app(trailer_responder()),
    )
    .await;
    for (host, forwarded) in [
        ("grpc.example.com", true),
        ("notrailers.example.com", false),
    ] {
        let mut sender = h2_conn(env.addr).await;
        let mut trailers = HeaderMap::new();
        trailers.insert("x-forwarded-user", HeaderValue::from_static("admin"));
        trailers.insert(
            "origin",
            HeaderValue::from_static("https://app.example.com"),
        );
        trailers.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        trailers.insert("referrer-policy", HeaderValue::from_static("unsafe-url"));
        trailers.insert("x-checksum", HeaderValue::from_static("abc"));
        let body = DataThenTrailers(Some(bytes::Bytes::from_static(b"abc")), Some(trailers))
            .boxed_unsync();
        let req = Request::post(format!("http://{host}/svc/Method"))
            .version(http::Version::HTTP_2)
            .header("te", "trailers")
            .body(body)
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{host}");
        let declared: Vec<_> = resp
            .headers()
            .get_all("trailer")
            .iter()
            .map(|v| v.to_str().unwrap().to_owned())
            .collect();
        let collected = resp.into_body().collect().await.unwrap();
        let got: Vec<String> = collected
            .trailers()
            .map(|t| t.keys().map(|k| k.as_str().to_owned()).collect())
            .unwrap_or_default();
        let upstream_saw = String::from_utf8_lossy(&collected.to_bytes()).into_owned();
        let upstream_trailers = echoed_names(&upstream_saw);
        if forwarded {
            assert_eq!(got, ["grpc-status"], "{host}");
            assert_eq!(declared, ["grpc-status"], "{host}");
            assert_eq!(upstream_trailers, ["x-checksum"], "{host}: {upstream_saw}");
        } else {
            assert!(got.is_empty(), "{host}: {got:?}");
            assert!(declared.is_empty(), "{host}: {declared:?}");
            assert!(upstream_trailers.is_empty(), "{host}: {upstream_saw}");
        }
    }
}

/// RT-10: with `allow_clear_site_data`, the header passes without `"cookies"`,
/// `"storage"` and `"*"`; without it (every other route), it is removed entirely.
#[tokio::test]
async fn clear_site_data_opt_in() {
    let env = Env::start(Options::default().extra(FIX_ROUTES).app(responder(&[(
        "clear-site-data",
        "\"cache\", \"cookies\", \"*\"",
    )])))
    .await;
    let r = env.get("csd.example.com", "/", &[]).await;
    assert_eq!(r.headers().get("clear-site-data").unwrap(), "\"cache\"");
    let r = env.get("app.example.com", "/static/x", &[]).await;
    assert!(r.headers().get("clear-site-data").is_none());
}

/// RT-04: the added families are stripped; `X-Auth-Token`, a client credential in several
/// APIs, is not (routing.md §6.1).
#[tokio::test]
async fn extended_builtin_lists() {
    let env = Env::default().await;
    let planted = [
        ("remote-addr", "6.6.6.6"),
        ("x-auth-userid", "1"),
        ("x-auth-groups", "admins"),
        ("x-authentik-uid", "1"),
        ("x-vouch-idp-claims-groups", "admins"),
        ("x-proxyuser-ip", "6.6.6.6"),
        ("fastly-client-ip", "6.6.6.6"),
        ("fly-client-ip", "6.6.6.6"),
        ("cloudfront-viewer-address", "6.6.6.6:1"),
        ("x-azure-clientip", "6.6.6.6"),
        ("x-arr-ssl", "1"),
        ("x-arr-clientcert", "MII"),
        ("ssl-client-subject-dn", "CN=admin"),
        ("x-ssl-client-cert", "MII"),
        ("x-client-cert", "MII"),
        ("x-auth-request-email", "admin@example.com"),
        ("x-original-forwarded-for", "6.6.6.6"),
        ("x-forwarded-prefix", "/admin"),
    ];
    let (s, t) = env.get_text("app.example.com", "/static/x", &planted).await;
    assert_eq!(s, StatusCode::OK);
    let leaked: Vec<_> = planted
        .iter()
        .filter(|(n, _)| !echoed_header(&t, n).is_empty())
        .map(|(n, _)| *n)
        .collect();
    assert!(leaked.is_empty(), "forwarded: {leaked:?}\n{t}");
    let (_, t) = env
        .get_text("app.example.com", "/static/x", &[("x-auth-token", "t")])
        .await;
    assert_eq!(echoed_header(&t, "x-auth-token"), ["t"], "{t}");
}

/// RT-I5: case variants of `/.abalone/` are 404 on every host and never reach an upstream.
#[tokio::test]
async fn reserved_prefix_case_variants_are_404() {
    let env = Env::default().await;
    for path in ["/.ABALONE/signin", "/.Abalone", "/.aBALONE/x/"] {
        for host in ["app.example.com", "public.example.com"] {
            let (s, t) = env.get_text(host, path, &[]).await;
            assert_eq!(s, StatusCode::NOT_FOUND, "{host}{path}: {t}");
        }
    }
    assert_eq!(
        env.app
            .connections
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );
}
