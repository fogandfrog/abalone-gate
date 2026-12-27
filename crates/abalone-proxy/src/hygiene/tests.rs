//! Header hygiene unit tests (routing.md §6, vectors 34–38, 42–44, 59, 83–88).

// Test-only seed and index arithmetic on small bounded values.
#![allow(clippy::arithmetic_side_effects, clippy::as_conversions)]

use proptest::prelude::*;

use super::*;

fn map(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
        h.append(
            HeaderName::from_bytes(k.as_bytes()).unwrap(),
            HeaderValue::from_bytes(v.as_bytes()).unwrap(),
        );
    }
    h
}

/// Every header name the built-in rules cover, with a suffix for prefix rules.
fn covered_names() -> Vec<String> {
    let mut names: Vec<String> = IDENTITY_RULES
        .iter()
        .chain(FORWARDING_RULES)
        .map(|r| match r.strip_suffix('*') {
            Some(p) => format!("{p}suffix"),
            None => (*r).to_owned(),
        })
        .collect();
    names.extend(
        [
            "abalone-assertion",
            "x-forwarded-user",
            "x-forwarded-email",
            "x-forwarded-groups",
            "x-forwarded-access-token",
            "x-forwarded-ssl",
            "x-forwarded-prefix",
            "x-original-uri",
            "x-original-url",
            "x-envoy-original-path",
            "cf-access-client-secret",
            "cf-access-client-id",
            "cf-access-jwt-assertion",
            "cf-access-authenticated-user-email",
            "x-webauth-user",
            "tailscale-user-login",
            "x-ms-client-principal",
            "x-ms-client-principal-name",
            "x-goog-authenticated-user-email",
            "x-amzn-oidc-data",
            "cf-connecting-ip",
            "cf-connecting-ipv6",
        ]
        .map(str::to_owned),
    );
    names
}

fn random_case(s: &str, seed: u64) -> String {
    s.chars()
        .enumerate()
        .map(|(i, c)| {
            if (seed >> (i % 64)) & 1 == 1 {
                c.to_ascii_uppercase()
            } else {
                c
            }
        })
        .collect()
}

#[test]
fn every_builtin_name_is_removed_in_any_case() {
    let rules = builtin_rules();
    for (i, name) in covered_names().iter().enumerate() {
        for seed in [0u64, u64::MAX, 0x5555_5555_5555_5555, i as u64 * 7919] {
            let spelled = random_case(name, seed);
            let mut h = HeaderMap::new();
            // Two occurrences: every one goes.
            h.append(
                HeaderName::from_bytes(spelled.as_bytes()).unwrap(),
                HeaderValue::from_static("forged"),
            );
            h.append(
                HeaderName::from_bytes(spelled.as_bytes()).unwrap(),
                HeaderValue::from_static("forged-again"),
            );
            h.insert("x-keep", HeaderValue::from_static("1"));
            remove_matching(&mut h, &rules);
            assert_eq!(h.len(), 1, "{spelled} survived");
            assert!(h.contains_key("x-keep"));
        }
    }
}

#[test]
fn vectors_59_85_86() {
    let mut h = map(&[
        ("X-HTTP-Method-Override", "DELETE"),
        ("X-Forwarded-Ssl", "off"),
        ("X-Original-URI", "/admin"),
        ("X-Envoy-Original-Path", "/admin"),
        ("Cf-Access-Client-Secret", "s"),
        ("X-WEBAUTH-USER", "admin"),
        ("Tailscale-User-Login", "a@b"),
        ("Remote-User", "admin"),
        ("X-Real-IP", "1.2.3.4"),
        ("Forwarded", "for=1.2.3.4"),
        ("traceparent", "00-aa-bb-01"),
        ("X-Request-Id", "client"),
        ("Content-Length", "3"),
        ("Expect", "100-continue"),
        ("Host", "evil.example.com"),
    ]);
    remove_matching(&mut h, &builtin_rules());
    assert!(h.is_empty(), "{h:?}");
}

/// routing.md §6.2 step 3: the configured `proto_header` is removed whatever its name, in
/// any case and in its `_` spelling; the default adds nothing, and a `*` is not a prefix.
#[test]
fn request_rules_cover_the_proto_header() {
    assert_eq!(request_rules("x-forwarded-proto"), builtin_rules());
    let rules = request_rules("CloudFront-Forwarded-Proto");
    assert_eq!(rules.len(), builtin_rules().len() + 1);
    let mut h = map(&[
        ("CLOUDFRONT-FORWARDED-PROTO", "http"),
        ("cloudfront-forwarded-proto", "https"),
        ("cloudfront-forwarded-protocol", "kept"),
    ]);
    remove_matching(&mut h, &rules);
    assert_eq!(
        h.keys().map(HeaderName::as_str).collect::<Vec<_>>(),
        ["cloudfront-forwarded-protocol"]
    );
    assert!(dashed_name_denied("cloudfront_forwarded_proto", &rules));
    assert!(!dashed_name_denied(
        "cloudfront_forwarded_proto",
        &builtin_rules()
    ));
    let mut t = map(&[("cloudfront-forwarded-proto", "https"), ("x-checksum", "1")]);
    request_trailer_hygiene(&mut t, &rules);
    assert_eq!(
        t.keys().map(HeaderName::as_str).collect::<Vec<_>>(),
        ["x-checksum"]
    );
    let star = request_rules("x-proto*");
    let mut h = map(&[("x-proto*", "https"), ("x-protocol", "kept")]);
    remove_matching(&mut h, &star);
    assert_eq!(
        h.keys().map(HeaderName::as_str).collect::<Vec<_>>(),
        ["x-protocol"]
    );
}

#[test]
fn route_rules_exact_and_prefix() {
    let rules = [NameRule::parse("X-Internal-*"), NameRule::parse("x-tenant")];
    let mut h = map(&[
        ("x-internal-a", "1"),
        ("X-INTERNAL-B", "1"),
        ("x-tenant", "1"),
        ("x-tenant-id", "kept"),
    ]);
    remove_matching(&mut h, &rules);
    assert_eq!(h.len(), 1);
    assert!(h.contains_key("x-tenant-id"));
}

#[test]
fn hop_by_hop_and_nominated() {
    // Vector 38.
    let mut h = map(&[
        ("connection", "x-custom, keep-alive"),
        ("connection", "X-Other"),
        ("x-custom", "1"),
        ("x-other", "1"),
        ("keep-alive", "timeout=5"),
        ("proxy-connection", "keep-alive"),
        ("proxy-authorization", "Basic Zm9v"),
        ("proxy-authenticate", "Basic"),
        ("transfer-encoding", "chunked"),
        ("te", "trailers"),
        ("upgrade", "h2c"),
        ("http2-settings", "AAMAAABkAAQAoAAAAAIAAAAA"),
        ("x-keep", "1"),
    ]);
    assert!(te_trailers(&h));
    strip_hop_by_hop(&mut h);
    assert_eq!(h.len(), 1, "{h:?}");
    assert!(h.contains_key("x-keep"));
}

#[test]
fn malicious_connection_vector_37() {
    let none: [NameRule; 0] = [];
    for bad in [
        "close, Abalone-Assertion",
        "X-Forwarded-For",
        "cookie",
        "Host",
        "authorization",
        "cf-access-jwt-assertion",
        "x-ms-client-principal-id",
        ":authority",
    ] {
        let h = map(&[("connection", bad)]);
        assert!(connection_is_malicious(&h, &none), "{bad}");
    }
    for ok in ["close", "keep-alive, upgrade", "x-custom", "te"] {
        let h = map(&[("connection", ok)]);
        assert!(!connection_is_malicious(&h, &none), "{ok}");
    }
    let route = [NameRule::parse("x-tenant*")];
    let h = map(&[("connection", "x-tenant-id")]);
    assert!(connection_is_malicious(&h, &route));
}

fn cookie_after(values: &[&str]) -> Option<String> {
    let mut h = HeaderMap::new();
    for v in values {
        h.append(
            header::COOKIE,
            HeaderValue::from_bytes(v.as_bytes()).unwrap(),
        );
    }
    filter_request_cookies(&mut h);
    assert!(h.get_all(header::COOKIE).iter().count() <= 1);
    h.get(header::COOKIE)
        .map(|v| v.to_str().unwrap().to_owned())
}

#[test]
fn request_cookies() {
    // Vector 42.
    assert_eq!(
        cookie_after(&["__Host-abalone-session=x; theme=dark"]).as_deref(),
        Some("theme=dark")
    );
    // Vector 43, and whitespace variants.
    assert_eq!(cookie_after(&["__HOST-ABALONE-session=x"]), None);
    assert_eq!(
        cookie_after(&["  __Host-abalone-session =x ;a=1"]).as_deref(),
        Some("a=1")
    );
    assert_eq!(cookie_after(&["\t__host-abalone-central-logto=x"]), None);
    assert_eq!(
        cookie_after(&["abalone=1; Abalone-x=2; b=2"]).as_deref(),
        Some("b=2")
    );
    // Nameless cookies that a browser could read as prefixed.
    assert_eq!(
        cookie_after(&["=__Host-abalone-session=x; c=3"]).as_deref(),
        Some("c=3")
    );
    assert_eq!(
        cookie_after(&["__Secure-thing; c=3"]).as_deref(),
        Some("c=3")
    );
    assert_eq!(cookie_after(&["=__secure-x=1"]), None);
    // Vector 87: both duplicates go (the gate treats the request as unauthenticated).
    assert_eq!(
        cookie_after(&["__Host-abalone-session=a; __Host-abalone-session=b"]),
        None
    );
    // HTTP/2 split cookies are joined.
    assert_eq!(
        cookie_after(&["a=1", "b=2", ";;"]).as_deref(),
        Some("a=1; b=2")
    );
    assert_eq!(cookie_after(&["plain"]).as_deref(), Some("plain"));
}

#[test]
fn set_cookie_filter() {
    for bad in [
        "__Host-abalone-session=evil; Path=/; Secure", // 44
        "=__Host-abalone-session=x",                   // 88
        "__host-ABALONE-session=x",
        " __Host-abalone-session =x",
        "__Host-abalone-central-logto=x; Max-Age=0",
        "__Secure-x",
        "=__secure-y=1",
        "__HOST-abalone-hop",
    ] {
        assert!(set_cookie_is_abalone(bad.as_bytes()), "{bad}");
    }
    for ok in [
        "theme=dark; Path=/",
        "session=1",
        "__Host-app=1",
        "x=__Host-abalone",
    ] {
        assert!(!set_cookie_is_abalone(ok.as_bytes()), "{ok}");
    }
}

#[test]
fn response_hygiene_removes_abalone_and_hop_by_hop() {
    let mut h = map(&[
        ("abalone-assertion", "leak"),
        ("Abalone-Debug", "x"),
        ("set-cookie", "__Host-abalone-session=evil"),
        ("set-cookie", "theme=dark"),
        ("connection", "x-secret"),
        ("x-secret", "1"),
        ("transfer-encoding", "chunked"),
        ("keep-alive", "timeout=5"),
        ("upgrade", "websocket"),
        ("content-type", "text/plain"),
    ]);
    response_hygiene(&mut h, false);
    assert_eq!(h.len(), 2, "{h:?}");
    assert_eq!(h.get("set-cookie").unwrap(), "theme=dark");
    let mut h = map(&[("upgrade", "websocket"), ("connection", "Upgrade")]);
    response_hygiene(&mut h, true);
    assert_eq!(h.get("upgrade").unwrap(), "websocket");
    assert_eq!(h.get("connection").unwrap(), "upgrade");
}

fn cache_after(pairs: &[(&str, &str)]) -> String {
    let mut h = map(pairs);
    rewrite_cache_headers(&mut h);
    for name in CDN_CACHE_HEADERS {
        assert!(!h.contains_key(*name));
    }
    let all: Vec<_> = h.get_all(header::CACHE_CONTROL).iter().collect();
    assert_eq!(all.len(), 1);
    all[0].to_str().unwrap().to_owned()
}

#[test]
fn cache_rewrite() {
    // Vector 83.
    assert_eq!(
        cache_after(&[("cache-control", "public, max-age=3600")]),
        "private, max-age=3600"
    );
    // Vector 84.
    assert_eq!(
        cache_after(&[
            ("cdn-cache-control", "max-age=600"),
            ("cloudflare-cdn-cache-control", "max-age=600"),
            ("surrogate-control", "max-age=600"),
            ("surrogate-key", "k"),
        ]),
        "private, no-store"
    );
    assert_eq!(cache_after(&[("cache-control", "PUBLIC")]), "private");
    assert_eq!(
        cache_after(&[("cache-control", "s-maxage=60, no-store")]),
        "no-store"
    );
    assert_eq!(
        cache_after(&[
            ("cache-control", "max-age=1"),
            ("cache-control", "S-MaxAge = 9, private")
        ]),
        "max-age=1, private"
    );
    assert_eq!(
        cache_after(&[("cache-control", r#"no-cache="set-cookie, x", public"#)]),
        r#"private, no-cache="set-cookie, x""#
    );
}

#[test]
fn split_list_respects_quotes() {
    assert_eq!(
        split_list(br#"a, "b, c", d=\"x"#),
        vec![&b"a"[..], &br#""b, c""#[..], &br#"d=\"x"#[..]]
    );
}

proptest! {
    /// Whatever the request carries, no identity, forwarding or hop-by-hop header and no
    /// Abalone cookie survives the request procedure; unrelated headers do.
    #[test]
    fn request_hygiene_property(
        picks in proptest::collection::vec((0usize..64, any::<u64>()), 0..24),
        junk in proptest::collection::vec("[a-z]{1,8}", 0..6),
        cookies in proptest::collection::vec("[ \t]{0,2}(__Host-|__HOST-|__Secure-)?(abalone|ABALONE|theme)?[a-z-]{0,6}[ \t]{0,2}(=[a-z]{0,4})?", 0..6),
    ) {
        let names = covered_names();
        let mut h = HeaderMap::new();
        for (i, seed) in &picks {
            let name = &names[i % names.len()];
            h.append(HeaderName::from_bytes(random_case(name, *seed).as_bytes()).unwrap(), HeaderValue::from_static("x"));
        }
        for j in &junk {
            h.append(HeaderName::from_bytes(format!("x-app-{j}").as_bytes()).unwrap(), HeaderValue::from_static("keep"));
        }
        if !cookies.is_empty() {
            h.insert(header::COOKIE, HeaderValue::from_str(&cookies.join(";")).unwrap());
        }
        h.insert(header::CONNECTION, HeaderValue::from_static("x-app-zzz"));
        strip_hop_by_hop(&mut h);
        remove_matching(&mut h, &builtin_rules());
        filter_request_cookies(&mut h);
        let rules = builtin_rules();
        for name in h.keys() {
            prop_assert!(!rules.iter().any(|r| r.matches(name.as_str())), "{name}");
            prop_assert!(!HOP_BY_HOP.contains(&name.as_str()));
        }
        for j in &junk {
            if j != "zzz" {
                let expected = format!("x-app-{j}");
                prop_assert!(h.contains_key(expected.as_str()));
            }
        }
        if let Some(c) = h.get(header::COOKIE) {
            for pair in c.as_bytes().split(|&b| b == b';') {
                prop_assert!(!request_cookie_is_abalone(pair.trim_ascii()));
            }
        }
    }
}

#[test]
fn cache_rewrite_unbalanced_quote_fails_closed() {
    // Found by the `header_hygiene` fuzz target: two field lines, each with an unclosed
    // quote, joined into one quoted string that swallowed a separator, and the rewrite
    // was not idempotent.
    assert_eq!(
        cache_after(&[("cache-control", "\"&"), ("cache-control", "G\",")]),
        "private, no-store"
    );
    assert_eq!(
        cache_after(&[("cache-control", "max-age=1"), ("cache-control", "x=\"a\\")]),
        "private, no-store"
    );
}

/// RT-03: only unqualified `private`, or `no-store` without `must-understand`, protect the
/// whole response (RFC 9111 §5.2.2.3, §5.2.2.5, §5.2.2.7).
#[test]
fn cache_rewrite_qualified_and_odd_forms() {
    for (upstream, forwarded) in [
        (
            r#"max-age=3600, private="set-cookie""#,
            "private, max-age=3600",
        ),
        ("private=set-cookie, max-age=3600", "private, max-age=3600"),
        (r#"PRIVATE="a, b", max-age=1"#, "private, max-age=1"),
        ("private=", "private"),
        (
            "must-understand, no-store, max-age=60",
            "private, must-understand, no-store, max-age=60",
        ),
        (
            "no-store, MUST-UNDERSTAND",
            "private, no-store, MUST-UNDERSTAND",
        ),
        ("no-store=x, max-age=60", "private, no-store=x, max-age=60"),
        ("Private", "Private"),
        ("no-store", "no-store"),
        (
            r#"x="private", max-age=5"#,
            r#"private, x="private", max-age=5"#,
        ),
        ("must-understand, private", "must-understand, private"),
    ] {
        assert_eq!(
            cache_after(&[("cache-control", upstream)]),
            forwarded,
            "{upstream}"
        );
    }
}

/// RT-10: `Clear-Site-Data` is removed, or with the route's opt-in loses the directives
/// that reach Abalone's cookies or more than the application's state.
#[test]
fn clear_site_data() {
    let mut h = map(&[("clear-site-data", r#""cookies""#)]);
    filter_clear_site_data(&mut h, false);
    assert!(h.get("clear-site-data").is_none());
    let mut h = map(&[("clear-site-data", r#""cache""#)]);
    filter_clear_site_data(&mut h, false);
    assert!(h.get("clear-site-data").is_none());
    for (upstream, kept) in [
        (r#""cache", "cookies", "*""#, Some(r#""cache""#)),
        (
            r#""Cookies", "executionContexts", "STORAGE""#,
            Some(r#""executionContexts""#),
        ),
        (r#""*""#, None),
        ("cookies, \"cache\"", Some(r#""cache""#)),
        (r#""cache"#, None),
    ] {
        let mut h = map(&[("clear-site-data", upstream)]);
        filter_clear_site_data(&mut h, true);
        assert_eq!(
            h.get("clear-site-data").map(|v| v.to_str().unwrap()),
            kept,
            "{upstream}"
        );
    }
}

/// RT-01: names with `_` are taken out; under `allow_underscore_headers` the denied names
/// stay denied in their `_` spelling.
#[test]
fn underscore_names() {
    let mut h = map(&[
        ("x_custom", "1"),
        ("x-ok", "2"),
        ("abalone_assertion", "forged"),
        ("x_custom", "3"),
    ]);
    let taken = take_underscore_headers(&mut h);
    assert_eq!(h.len(), 1);
    let names: Vec<_> = taken
        .iter()
        .map(|(n, v)| (n.as_str(), v.to_str().unwrap()))
        .collect();
    assert_eq!(
        names,
        [
            ("x_custom", "1"),
            ("x_custom", "3"),
            ("abalone_assertion", "forged")
        ]
    );
    let rules = builtin_rules();
    for denied in [
        "abalone_assertion",
        "x_forwarded_for",
        "remote_user",
        "x_webauth_user",
        "cf_access_authenticated_user_email",
        "x-forwarded_email",
        "content_length",
        "transfer_encoding",
        "proxy_authorization",
        "x_request_id",
    ] {
        assert!(dashed_name_denied(denied, &rules), "{denied}");
    }
    for allowed in ["x_custom", "my_header", "x-app_id"] {
        assert!(!dashed_name_denied(allowed, &rules), "{allowed}");
    }
    assert!(dashed_name_denied(
        "x_tenant",
        &[NameRule::parse("x-tenant")]
    ));
    // `Connection` nominations are compared the same way.
    let h = map(&[("connection", "close, abalone_assertion")]);
    assert!(connection_is_malicious(&h, &[]));
}

/// RT-02: trailer hygiene and the `Trailer` declaration.
#[test]
fn trailers() {
    let rules = builtin_rules();
    let mut t = map(&[
        ("x-forwarded-user", "admin"),
        ("abalone-assertion", "forged"),
        ("x_forwarded_user", "admin"),
        ("x-forwarded-for", "6.6.6.6"),
        ("host", "evil"),
        ("authorization", "Bearer x"),
        ("content-length", "1"),
        ("x-checksum", "abc"),
        ("origin", "https://example.com"),
        ("sec-fetch-site", "same-origin"),
        ("access-control-request-method", "POST"),
    ]);
    request_trailer_hygiene(&mut t, &rules);
    assert_eq!(
        t.keys().map(HeaderName::as_str).collect::<Vec<_>>(),
        ["x-checksum"]
    );

    let mut t = map(&[
        ("grpc-status", "0"),
        ("grpc-message", "ok"),
        ("content-security-policy", "default-src *"),
        ("referrer_policy", "unsafe-url"),
        ("cdn-cache-control", "public"),
        ("set-cookie", "__Host-abalone-session=x"),
        ("abalone-x", "1"),
        ("clear-site-data", "\"cookies\""),
        ("connection", "close"),
    ]);
    response_trailer_hygiene(&mut t);
    let mut names: Vec<_> = t.keys().map(HeaderName::as_str).collect();
    names.sort_unstable();
    assert_eq!(names, ["grpc-message", "grpc-status"]);

    let mut h = map(&[
        ("trailer", "x-forwarded-user, x-checksum"),
        ("trailer", "Abalone-Assertion, bad name"),
    ]);
    filter_trailer_declaration(&mut h, |t| request_trailer_hygiene(t, &rules));
    assert_eq!(h.get("trailer").unwrap(), "x-checksum");
    let mut h = map(&[("trailer", "Referrer-Policy, CDN-Cache-Control, grpc-status")]);
    filter_trailer_declaration(&mut h, response_trailer_hygiene);
    assert_eq!(h.get("trailer").unwrap(), "grpc-status");
    let mut h = map(&[("trailer", "x-forwarded-user")]);
    filter_trailer_declaration(&mut h, |t| request_trailer_hygiene(t, &rules));
    assert!(h.get("trailer").is_none());
}

/// RT-I2: repeated or layered transfer codings are counted across lines.
#[test]
fn transfer_codings() {
    assert_eq!(transfer_coding_count(&map(&[])), 0);
    assert_eq!(
        transfer_coding_count(&map(&[("transfer-encoding", "chunked")])),
        1
    );
    assert_eq!(
        transfer_coding_count(&map(&[("transfer-encoding", "identity, chunked")])),
        2
    );
    assert_eq!(
        transfer_coding_count(&map(&[
            ("transfer-encoding", "chunked"),
            ("transfer-encoding", "chunked")
        ])),
        2
    );
    assert_eq!(
        transfer_coding_count(&map(&[("transfer-encoding", " , chunked,")])),
        1
    );
}
