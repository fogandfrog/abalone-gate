//! Request and response header hygiene end to end (routing.md §6).

use http::{Request, Response, StatusCode, Version};

use crate::harness::*;

#[tokio::test]
async fn response_via_preserves_chain_and_uses_upstream_protocol() {
    let extra = r#"
[[upstreams]]
id = "via-h2"
url = "http://{APP}"
http2 = true

[[routes]]
id = "via-h2"
host = "via.example.com"
path = "/"
mode = "public"
upstream = "via-h2"
"#;
    for (config, enabled) in [
        ("", true),
        ("[proxy]\n", true),
        ("[proxy]\nresponse_via = true\n", true),
        ("[proxy]\nresponse_via = false\n", false),
    ] {
        let app = handler(|req| async move {
            assert!(!req.headers().contains_key("via"));
            Response::builder()
                .status(503)
                .header("Via", "1.0 first")
                .header("via", "1.1 second")
                .body(full("unavailable"))
                .unwrap()
        });
        let env = Env::start(
            Options::default()
                .extra(&format!("{config}{extra}"))
                .app(app),
        )
        .await;
        for (host, via) in [
            ("public.example.com", "1.1 Abalone"),
            ("via.example.com", "2 Abalone"),
        ] {
            let response = env.get(host, "/", &[]).await;
            assert_eq!(response.status(), 503);
            let mut expected = vec!["1.0 first", "1.1 second"];
            if enabled {
                expected.push(via);
            }
            assert_eq!(
                response.headers().get_all("via").iter().collect::<Vec<_>>(),
                expected
            );
        }
        let local = env.get("unknown.example.com", "/", &[]).await;
        assert!(!local.headers().contains_key("via"));
    }
}

#[tokio::test]
async fn identity_headers_removed_and_assertion_injected() {
    let env = Env::default().await;
    let (s, t) = env
        .get_text(
            "app.example.com",
            "/api/x",
            &[
                ("cookie", SESSION_COOKIE),
                ("abalone-assertion", "forged"),      // 34
                ("x-forwarded-user", "admin"),        // 36
                ("x-http-method-override", "DELETE"), // 59
                ("x-forwarded-ssl", "off"),           // 85
                ("x-original-uri", "/admin"),
                ("x-envoy-original-path", "/admin"),
                ("cf-access-client-secret", "s"),
                ("x-webauth-user", "admin"), // 86
                ("tailscale-user-login", "a@b"),
                ("x-request-id", "client-chosen"),
                (
                    "traceparent",
                    "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01",
                ),
                ("forwarded", "for=1.2.3.4"),
                ("x-forwarded-for", "1.2.3.4"), // 39
                ("x-forwarded-host", "evil.example.com"),
                ("x-forwarded-proto", "http"),
                ("x-real-ip", "1.2.3.4"),
                ("keep", "me"),
            ],
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        echoed_header(&t, "abalone-assertion"),
        ["test-assertion-app"]
    );
    for gone in [
        "x-forwarded-user",
        "x-http-method-override",
        "x-forwarded-ssl",
        "x-original-uri",
        "x-envoy-original-path",
        "cf-access-client-secret",
        "x-webauth-user",
        "tailscale-user-login",
        "forwarded",
        "x-real-ip",
    ] {
        assert!(echoed_header(&t, gone).is_empty(), "{gone} kept:\n{t}");
    }
    assert_eq!(echoed_header(&t, "x-forwarded-for"), ["127.0.0.1"]);
    assert_eq!(echoed_header(&t, "x-forwarded-proto"), ["https"]);
    assert_eq!(echoed_header(&t, "x-forwarded-host"), ["app.example.com"]);
    assert_eq!(echoed_header(&t, "keep"), ["me"]);
    let id = echoed_header(&t, "x-request-id");
    assert_eq!(id.len(), 1);
    assert_eq!(id[0].len(), 32, "{t}");
    let tp = echoed_header(&t, "traceparent");
    assert_eq!(tp.len(), 1);
    assert!(tp[0].starts_with(&format!("00-{}-", id[0])), "{t}");
    assert_eq!(echoed_header(&t, "host"), ["app.example.com"]);
}

#[tokio::test]
async fn public_route_gets_no_assertion() {
    let env = Env::default().await;
    let (_, t) = env
        .get_text(
            "app.example.com",
            "/static/x",
            &[("ABALONE-ASSERTION", "forged")],
        )
        .await;
    assert!(echoed_header(&t, "abalone-assertion").is_empty(), "35: {t}");
}

#[tokio::test]
async fn connection_nominations() {
    let env = Env::default().await;
    // 37.
    let r = raw(
        env.addr,
        b"GET /static/x HTTP/1.1\r\nhost: app.example.com\r\nconnection: close, Abalone-Assertion\r\n\r\n",
        std::time::Duration::from_secs(2),
    )
    .await;
    assert_eq!(status_of(&r.text), 400, "{}", r.text);
    for bad in [
        "cookie",
        "host",
        "authorization",
        "x-forwarded-for",
        "x-forwarded-user",
    ] {
        let req =
            format!("GET /static/x HTTP/1.1\r\nhost: app.example.com\r\nconnection: {bad}\r\n\r\n");
        let r = raw(env.addr, req.as_bytes(), std::time::Duration::from_secs(2)).await;
        assert_eq!(status_of(&r.text), 400, "{bad}: {}", r.text);
    }
    // 38.
    let (s, t) = env
        .get_text(
            "app.example.com",
            "/static/x",
            &[
                ("connection", "x-custom"),
                ("x-custom", "1"),
                ("te", "gzip"),
                ("keep-alive", "1"),
            ],
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    for gone in ["x-custom", "te", "keep-alive", "connection", "upgrade"] {
        assert!(echoed_header(&t, gone).is_empty(), "{gone}: {t}");
    }
}

#[tokio::test]
async fn upgrade_removed_without_allow_upgrade() {
    let env = Env::default().await;
    // 53, 54.
    for (u, c) in [("websocket", "upgrade"), ("h2c", "upgrade, http2-settings")] {
        let (s, t) = env
            .get_text(
                "wsoff.example.com",
                "/",
                &[
                    ("upgrade", u),
                    ("connection", c),
                    ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
                    ("sec-websocket-version", "13"),
                    ("http2-settings", "AAMAAABkAAQCAAAAAAIAAAAA"),
                ],
            )
            .await;
        assert_eq!(s, StatusCode::OK, "{t}");
        assert!(echoed_header(&t, "upgrade").is_empty(), "{t}");
        assert!(echoed_header(&t, "http2-settings").is_empty(), "{t}");
    }
}

#[tokio::test]
async fn cookies() {
    let env = Env::default().await;
    // 42, 43.
    let (_, t) = env
        .get_text(
            "public.example.com",
            "/",
            &[(
                "cookie",
                "__Host-abalone-session=x; theme=dark; __HOST-ABALONE-csrf=y; abalone-x=1",
            )],
        )
        .await;
    assert_eq!(echoed_header(&t, "cookie"), ["theme=dark"], "{t}");
    let (_, t) = env
        .get_text(
            "public.example.com",
            "/",
            &[("cookie", "__HOST-ABALONE-session=x")],
        )
        .await;
    assert!(echoed_header(&t, "cookie").is_empty(), "{t}");
    // h2 sends one cookie header per crumb: joined with "; " for the h1 upstream.
    let mut c = h2_conn(env.addr).await;
    let r = c
        .send_request(
            Request::get("http://public.example.com/")
                .version(Version::HTTP_2)
                .header("cookie", "a=1")
                .header("cookie", "__Host-abalone-session=s")
                .header("cookie", "b=2")
                .body(empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let t = text(r).await;
    assert_eq!(echoed_header(&t, "cookie"), ["a=1; b=2"], "{t}");
}

#[tokio::test]
async fn route_header_options() {
    let env = Env::default().await;
    let (_, t) = env
        .get_text(
            "cfg.example.com",
            "/",
            &[
                ("authorization", "Bearer x"),
                ("x-tenant-id", "7"),
                ("X-Debug", "1"),
                ("x-tenantish", "kept"),
            ],
        )
        .await;
    assert!(echoed_header(&t, "authorization").is_empty(), "{t}");
    assert!(echoed_header(&t, "x-tenant-id").is_empty(), "{t}");
    assert!(echoed_header(&t, "x-debug").is_empty(), "{t}");
    assert_eq!(echoed_header(&t, "x-tenantish"), ["kept"]);
    // preserve_host = false: the upstream's authority.
    assert_eq!(
        echoed_header(&t, "host"),
        [env.app.addr.to_string().as_str()]
    );
    // Default forward_authorization = true.
    let (_, t) = env
        .get_text(
            "app.example.com",
            "/api/v2/webhook",
            &[("authorization", "Bearer x")],
        )
        .await;
    assert_eq!(echoed_header(&t, "authorization"), ["Bearer x"]);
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

#[tokio::test]
async fn response_hygiene() {
    let env = Env::start(Options::default().app(responder(&[
        ("set-cookie", "__Host-abalone-session=evil"), // 44
        ("set-cookie", "=__Host-abalone-session=x"),   // 88
        ("set-cookie", "ABALONE-x=1"),
        ("set-cookie", "theme=dark"),
        ("abalone-assertion", "leak"),
        ("connection", "x-hop"),
        ("x-hop", "1"),
        ("keep-alive", "timeout=5"),
        ("cache-control", "public, max-age=3600"), // 83
        ("cdn-cache-control", "max-age=600"),      // 84
        ("cloudflare-cdn-cache-control", "max-age=600"),
        ("surrogate-control", "max-age=600"),
        ("x-app", "1"),
    ])))
    .await;
    let r = env
        .get("app.example.com", "/api/x", &[("cookie", SESSION_COOKIE)])
        .await;
    let h = r.headers();
    let cookies: Vec<_> = h
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect();
    assert_eq!(cookies, ["theme=dark"]);
    for gone in [
        "abalone-assertion",
        "x-hop",
        "keep-alive",
        "cdn-cache-control",
        "cloudflare-cdn-cache-control",
        "surrogate-control",
    ] {
        assert!(h.get(gone).is_none(), "{gone}");
    }
    assert_eq!(h.get("cache-control").unwrap(), "private, max-age=3600");
    assert_eq!(h.get("x-app").unwrap(), "1");
    // Public route: Cache-Control kept, CDN headers kept.
    let r = env.get("app.example.com", "/static/x", &[]).await;
    assert_eq!(
        r.headers().get("cache-control").unwrap(),
        "public, max-age=3600"
    );
    assert!(r.headers().get("cdn-cache-control").is_some());
    // upstream-auth with Authorization: private.
    let r = env
        .get(
            "app.example.com",
            "/api/v2/webhook",
            &[("authorization", "Bearer x")],
        )
        .await;
    assert_eq!(
        r.headers().get("cache-control").unwrap(),
        "private, max-age=3600"
    );
    // cache_control = "upstream": untouched.
    let r = env
        .get("cacheup.example.com", "/", &[("cookie", SESSION_COOKIE)])
        .await;
    assert_eq!(
        r.headers().get("cache-control").unwrap(),
        "public, max-age=3600"
    );
}

#[tokio::test]
async fn absent_cache_control_becomes_private_no_store() {
    let env =
        Env::start(Options::default().app(responder(&[("cdn-cache-control", "max-age=600")])))
            .await;
    let r = env
        .get("app.example.com", "/api/x", &[("cookie", SESSION_COOKIE)])
        .await;
    assert_eq!(
        r.headers().get("cache-control").unwrap(),
        "private, no-store"
    );
    assert!(r.headers().get("cdn-cache-control").is_none());
}

#[tokio::test]
async fn gate_extra_headers_appended() {
    let env = Env::default().await;
    // Gate clears a duplicate cookie but the request is a preflight: forwarded with the
    // gate's Set-Cookie appended.
    let r = h1(
        env.addr,
        Request::options("/api/x")
            .header("host", "app.example.com")
            .header(
                "cookie",
                "__Host-abalone-session=a; __Host-abalone-session=b",
            )
            .header("origin", "https://app.example.com")
            .header("access-control-request-method", "POST")
            .body(empty())
            .unwrap(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    assert!(
        r.headers()
            .get("set-cookie")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
}

#[tokio::test]
async fn error_bodies_carry_no_request_data() {
    let env = Env::default().await;
    let cases: Vec<Vec<u8>> = vec![
        format!("GET /{CANARY}/%zz HTTP/1.1\r\nhost: app.example.com\r\nconnection: close\r\n\r\n").into_bytes(),
        format!("GET /{CANARY} HTTP/1.1\r\nhost: {CANARY}.example.com\r\nconnection: close\r\n\r\n").into_bytes(),
        format!("{CANARY} / HTTP/1.1\r\nhost: app.example.com\r\nconnection: close\r\n\r\n").into_bytes(),
        format!("GET /{CANARY} HTTP/1.1\r\nhost: dead.example.com\r\nx-c: {CANARY}\r\nconnection: close\r\n\r\n").into_bytes(),
        format!("GET /{CANARY} HTTP/1.1\r\nhost: app.example.com\r\nconnection: close, {CANARY}, cookie\r\n\r\n").into_bytes(),
    ];
    for c in cases {
        let r = raw(env.addr, &c, std::time::Duration::from_secs(3)).await;
        assert!(status_of(&r.text) >= 400, "{}", r.text);
        assert!(!r.text.contains(CANARY), "{}", r.text);
        assert!(
            r.text
                .to_ascii_lowercase()
                .contains("cache-control: no-store"),
            "{}",
            r.text
        );
    }
}

#[tokio::test]
async fn navigation_errors_use_gate_render() {
    let env = Env::default().await;
    let r = env
        .get("app.example.com", "/api/%zz", &[("accept", "text/html")])
        .await;
    // Not canonicalisable: meta is None, plain page.
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    let r = env
        .get(
            "dead.example.com",
            "/",
            &[
                ("sec-fetch-mode", "navigate"),
                ("sec-fetch-dest", "document"),
            ],
        )
        .await;
    assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
    assert!(text(r).await.contains("Error page"));
}

#[tokio::test]
async fn shared_subnet_only_forwards_the_observed_client() {
    for (peers, expected) in [("[\"127.0.0.0/8\"]", "127.0.0.20"), ("[]", "127.0.0.1")] {
        let config = format!("[trusted_proxies]\npeer_cidrs = {peers}\n");
        let env = Env::start(Options::default().extra(&config)).await;
        let (status, body) = env
            .get_text(
                "public.example.com",
                "/",
                &[
                    ("x-forwarded-for", "192.0.2.99, 127.0.0.20"),
                    ("x-forwarded-proto", "https"),
                ],
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(echoed_header(&body, "x-forwarded-for"), [expected]);
    }
}

#[tokio::test]
async fn trusted_proxies_end_to_end() {
    let env =
        Env::start(Options::default().extra(
            "[trusted_proxies]\ncidrs = [\"127.0.0.0/8\"]\nskip_cidrs = [\"34.120.0.1/32\"]\n",
        ))
        .await;
    // 40, 90: the rightmost element that is neither trusted nor skipped.
    let (s, t) = env
        .get_text(
            "public.example.com",
            "/",
            &[
                ("x-forwarded-for", "203.0.113.9, 34.120.0.1, 127.0.0.5"),
                ("x-forwarded-proto", "https"),
            ],
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{t}");
    assert_eq!(echoed_header(&t, "x-forwarded-for"), ["203.0.113.9"]);
    assert_eq!(echoed_header(&t, "x-forwarded-proto"), ["https"]);
    // 41, 89, 91.
    for headers in [
        &[
            ("x-forwarded-for", "garbage"),
            ("x-forwarded-proto", "https"),
        ][..],
        &[
            ("x-forwarded-for", "127.0.0.7"),
            ("x-forwarded-proto", "https"),
        ],
        &[("x-forwarded-for", "1.2.3.4")],
        &[
            ("x-forwarded-for", "1.2.3.4"),
            ("x-forwarded-proto", "http"),
        ],
    ] {
        let (s, t) = env.get_text("public.example.com", "/", headers).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{headers:?}: {t}");
    }
    assert_eq!(
        env.app
            .connections
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );
}

/// A custom `proto_header` and an upstream that accepts `_` names.
const CUSTOM_PROTO: &str = r#"
[[upstreams]]
id = "under"
url = "http://{APP}"
allow_underscore_headers = true

[[routes]]
id = "under"
host = "under.example.com"
path = "/"
mode = "public"
upstream = "under"
"#;

/// routing.md §6.2 step 3: a custom `proto_header` is read from a trusted peer and then
/// removed like `X-Forwarded-Proto`; from an untrusted peer it is only removed. Its `_`
/// spelling stays removed on an upstream with `allow_underscore_headers`.
#[tokio::test]
async fn custom_proto_header_never_forwarded() {
    for (trust, ok_value) in [("cidrs = [\"127.0.0.0/8\"]\n", "https"), ("", "forged")] {
        let extra = format!(
            "[trusted_proxies]\n{trust}proto_header = \"CloudFront-Forwarded-Proto\"\n{CUSTOM_PROTO}"
        );
        let env = Env::start(Options::default().extra(&extra)).await;
        for host in ["public.example.com", "under.example.com"] {
            let (s, t) = env
                .get_text(
                    host,
                    "/",
                    &[
                        ("x-forwarded-for", "203.0.113.9"),
                        ("cloudfront-forwarded-proto", ok_value),
                        ("cloudfront_forwarded_proto", "forged"),
                        ("keep", "me"),
                    ],
                )
                .await;
            assert_eq!(s, StatusCode::OK, "{trust} {host}: {t}");
            assert!(
                echoed_header(&t, "cloudfront-forwarded-proto").is_empty(),
                "{trust} {host}: {t}"
            );
            assert!(
                echoed_header(&t, "cloudfront_forwarded_proto").is_empty(),
                "{trust} {host}: {t}"
            );
            assert_eq!(echoed_header(&t, "x-forwarded-proto"), ["https"], "{t}");
            assert_eq!(echoed_header(&t, "keep"), ["me"], "{t}");
        }
    }
}

#[tokio::test]
async fn response_headers_follow_only_the_winning_route() {
    let routes = r#"
[[routes]]
id = "spa"
host = "app.example.com"
path = "/site"
mode = "public"
upstream = "app"
response_headers = { Content-Security-Policy = "default-src 'self'", Permissions-Policy = "camera=()" }

[[routes]]
id = "site-api"
host = "app.example.com"
path = "/site/api"
mode = "browser"
application = "app"
policy = { allow_any_authenticated = true }
upstream = "app"
response_headers = { Cache-Control = "public, s-maxage=90, max-age=30", Pragma = "no-cache", Referrer-Policy = "origin" }

[[routes]]
id = "storage"
host = "app.example.com"
path = "/site/api/storage"
mode = "browser"
application = "app"
policy = { allow_any_authenticated = true }
upstream = "app"
response_headers = { Strict-Transport-Security = "max-age=3600" }
"#;
    let app = handler(|req| async move {
        let r = Response::builder().header("Abalone-Assertion", "forged");
        let r = match req.uri().path() {
            "/site/api/storage/file" => r
                .status(302)
                .header("Location", "https://storage.example.com/file?sig=test")
                .header("Cache-Control", "private, no-store")
                .header("Referrer-Policy", "no-referrer"),
            "/site/api/error" => r.status(503).header("Cache-Control", "public"),
            "/site/index.html" => r.header("Cache-Control", "no-cache"),
            _ => r
                .header("Content-Security-Policy", "old")
                .header("content-security-policy", "older")
                .header("Cache-Control", "public, max-age=86400"),
        };
        r.body(full("body")).unwrap()
    });
    let env = Env::start(Options::default().extra(routes).app(app)).await;
    let host = "app.example.com";
    for (path, cache) in [
        ("/site/index.html", "no-cache"),
        ("/site/main.js", "public, max-age=86400"),
    ] {
        let r = env.get(host, path, &[]).await;
        let h = r.headers();
        assert_eq!(h["cache-control"], cache);
        assert_eq!(h.get_all("content-security-policy").iter().count(), 1);
        assert_eq!(h["content-security-policy"], "default-src 'self'");
        assert_eq!(h["permissions-policy"], "camera=()");
        assert!(!h.contains_key("abalone-assertion"));
    }
    let auth = &[("cookie", SESSION_COOKIE)];
    let r = env.get(host, "/site/api/error", auth).await;
    assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(r.headers()["cache-control"], "private, max-age=30");
    assert_eq!(r.headers()["pragma"], "no-cache");
    assert_eq!(r.headers()["referrer-policy"], "origin");
    assert!(!r.headers().contains_key("content-security-policy"));

    let r = env.get(host, "/site/api/storage/file", auth).await;
    assert_eq!(r.status(), StatusCode::FOUND);
    let h = r.headers();
    assert_eq!(h["location"], "https://storage.example.com/file?sig=test");
    assert_eq!(h["cache-control"], "private, no-store");
    assert_eq!(h["referrer-policy"], "no-referrer");
    assert_eq!(h["strict-transport-security"], "max-age=3600");
    assert!(!h.contains_key("pragma"));

    for (accept, status) in [
        ("text/html", StatusCode::FOUND),
        ("application/json", StatusCode::UNAUTHORIZED),
    ] {
        let r = env
            .get(host, "/site/api/error", &[("accept", accept)])
            .await;
        assert_eq!(r.status(), status);
        assert!(!r.headers().contains_key("pragma"));
    }
}
