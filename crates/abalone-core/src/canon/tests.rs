//! routing.md §8 canonicalisation vectors, plus property tests.

#![allow(clippy::arithmetic_side_effects)]

use proptest::prelude::*;

use super::*;

const MAX: u64 = 8192;

fn host1(value: &[u8]) -> Result<CanonicalHost, CanonError> {
    canonical_host(&HostInput {
        host_headers: &[value],
        authority: None,
        absolute_form_authority: None,
        is_http2: false,
        external_port: 443,
    })
}

fn name(s: &str) -> Result<CanonicalHost, CanonError> {
    Ok(CanonicalHost::Name(s.to_owned()))
}

const BAD: Result<CanonicalHost, CanonError> = Err(CanonError::BadRequest);
const NO_ROUTE: Result<CanonicalHost, CanonError> = Ok(CanonicalHost::NoRoute);

#[test]
fn host_vectors() {
    let cases: &[(&str, &[u8], Result<CanonicalHost, CanonError>)] = &[
        ("25", b"APP.Example.COM", name("app.example.com")),
        ("26", b"app.example.com.", BAD),
        ("27", b"app.example.com:443", name("app.example.com")),
        ("28", b"app.example.com:8443", NO_ROUTE),
        ("29", b"10.0.0.5", NO_ROUTE),
        ("29b", b"[::1]", NO_ROUTE),
        ("29c", b"[::1]:443", NO_ROUTE),
        ("31", b"user@app.example.com", BAD),
        ("70", b"app.example.com:", BAD),
        ("71", b"app.example.com:0443", BAD),
        ("72", b"app.example.com:70000", BAD),
        ("port0", b"app.example.com:0", BAD),
        ("empty", b"", BAD),
        ("path", b"app.example.com/x", BAD),
        ("query", b"app.example.com?x", BAD),
        ("space", b"app .example.com", BAD),
        ("ctl", b"app\x00.example.com", BAD),
        ("utf8", "é.example.com".as_bytes(), BAD),
        ("double-dot", b"a..b", BAD),
        ("leading-hyphen", b"-a.example.com", BAD),
        ("trailing-hyphen", b"a-.example.com", BAD),
        ("underscore", b"a_b.example.com", BAD),
        ("bare-v6", b"::1", BAD),
        ("two-colons", b"a.example.com:443:443", BAD),
        ("v6-junk", b"[::1]x", BAD),
        ("v6-bad", b"[zz]", BAD),
        ("bracket-mid", b"a[b]", BAD),
        (
            "idna-alabel",
            b"xn--e1afmkfd.example",
            name("xn--e1afmkfd.example"),
        ),
        ("ip-bad-port", b"10.0.0.5:0443", BAD),
    ];
    for (n, input, expected) in cases {
        assert_eq!(&host1(input), expected, "vector {n}");
    }
    let long_label = format!("{}.example.com", "a".repeat(64));
    assert_eq!(host1(long_label.as_bytes()), BAD);
    let ok_label = format!("{}.example.com", "a".repeat(63));
    assert!(matches!(
        host1(ok_label.as_bytes()),
        Ok(CanonicalHost::Name(_))
    ));
    let long_total = ["abcdefghi"; 26].join(".");
    assert!(long_total.len() > 253);
    assert_eq!(host1(long_total.as_bytes()), BAD);
}

#[test]
fn host_framing_vectors() {
    let base = HostInput {
        host_headers: &[],
        authority: None,
        absolute_form_authority: None,
        is_http2: false,
        external_port: 443,
    };
    // 30: two Host headers; missing Host.
    let two: &[&[u8]] = &[b"app.example.com", b"app.example.com"];
    assert_eq!(
        canonical_host(&HostInput {
            host_headers: two,
            ..base
        }),
        BAD
    );
    assert_eq!(canonical_host(&base), BAD);
    // 32: HTTP/2 authority and a different Host.
    let evil: &[&[u8]] = &[b"evil.example.com"];
    let h2 = HostInput {
        is_http2: true,
        authority: Some(b"app.example.com"),
        ..base
    };
    assert_eq!(
        canonical_host(&HostInput {
            host_headers: evil,
            ..h2
        }),
        BAD
    );
    // 73: equal after normalisation.
    let same: &[&[u8]] = &[b"app.example.com:443"];
    assert_eq!(
        canonical_host(&HostInput {
            host_headers: same,
            authority: Some(b"APP.example.com"),
            ..h2
        }),
        name("app.example.com")
    );
    assert_eq!(canonical_host(&h2), name("app.example.com"));
    // 74: HTTP/2 with Host and no :authority.
    let app: &[&[u8]] = &[b"app.example.com"];
    assert_eq!(
        canonical_host(&HostInput {
            host_headers: app,
            authority: None,
            ..h2
        }),
        BAD
    );
    // HTTP/2, two Host headers.
    assert_eq!(
        canonical_host(&HostInput {
            host_headers: two,
            ..h2
        }),
        BAD
    );
    // 33: absolute form naming another host.
    assert_eq!(
        canonical_host(&HostInput {
            host_headers: app,
            absolute_form_authority: Some(b"evil.example.com"),
            ..base
        }),
        BAD
    );
    assert_eq!(
        canonical_host(&HostInput {
            host_headers: app,
            absolute_form_authority: Some(b"APP.example.com:443"),
            ..base
        }),
        name("app.example.com")
    );
    // A Host with another port on HTTP/2 disagrees with an authority without one.
    let other_port: &[&[u8]] = &[b"app.example.com:8443"];
    assert_eq!(
        canonical_host(&HostInput {
            host_headers: other_port,
            ..h2
        }),
        BAD
    );
}

fn path_ok(raw: &str) -> CanonicalTarget {
    canonical_target(raw.as_bytes(), MAX).unwrap_or_else(|e| panic!("{raw}: {e}"))
}

fn path_err(raw: &[u8]) -> CanonError {
    match canonical_target(raw, MAX) {
        Ok(t) => panic!("{}: accepted as {t:?}", String::from_utf8_lossy(raw)),
        Err(e) => e,
    }
}

#[test]
fn path_vectors_accepted() {
    let cases: &[(&str, &str, &str)] = &[
        ("1", "/", "/"),
        ("2", "/static/app.js", "/static/app.js"),
        ("8-ok", "/api/v2/webhook", "/api/v2/webhook"),
        ("11", "/%61pi/x", "/api/x"),
        ("12", "/api/%7euser", "/api/~user"),
        ("17", "/api/x/", "/api/x/"),
        ("57", "/api/%C3%A9", "/api/%C3%A9"),
        ("57-lower", "/api/%c3%a9", "/api/%C3%A9"),
        ("69", "/api/%E2%82%AC", "/api/%E2%82%AC"),
        ("space-kept", "/a%20b", "/a%20b"),
        ("percent-kept", "/a%25", "/a%25"),
        ("subdelims", "/a!$&'()*+,=:@b", "/a!$&'()*+,=:@b"),
        ("abalonex", "/.abalonex", "/.abalonex"),
        ("dots-in-name", "/a/..b/c.", "/a/..b/c."),
    ];
    for (n, raw, canonical) in cases {
        let t = path_ok(raw);
        assert_eq!(t.path, *canonical, "vector {n}");
        assert_eq!(t.matching_path, *canonical, "vector {n}");
        assert!(!t.has_semicolon);
        assert_eq!(t.query, None);
    }
    // 58: the query is forwarded byte for byte.
    let t = path_ok("/api?x=%2F..%2F");
    assert_eq!(t.path, "/api");
    assert_eq!(t.query.as_deref(), Some("x=%2F..%2F"));
    assert_eq!(t.forwarded(), "/api?x=%2F..%2F");
    let t = path_ok("/api?");
    assert_eq!(t.query.as_deref(), Some(""));
    assert_eq!(t.forwarded(), "/api?");
    let t = path_ok("/a?b?c/d");
    assert_eq!(t.query.as_deref(), Some("b?c/d"));
    // 18 and 64: segment parameters; the forwarded path keeps them.
    let t = path_ok("/api;jsessionid=1/x");
    assert!(t.has_semicolon);
    assert_eq!(t.path, "/api;jsessionid=1/x");
    assert_eq!(t.matching_path, "/api/x");
    assert_eq!(path_ok("/admin;x/panel").matching_path, "/admin/panel");
    assert_eq!(path_ok("/a;b").matching_path, "/a");
}

#[test]
fn path_vectors_refused() {
    let cases: &[(&str, &[u8])] = &[
        ("8", b"/api/v2/webhook/../../admin"),
        ("9", b"/static/%2e%2e/api"),
        ("10", b"/static%2F..%2Fapi"),
        ("13", b"/api/a%2fb"),
        ("14", b"/api/a%252e%252e/"),
        ("15", b"/api/a%zz"),
        ("15b", b"/api/a%2"),
        ("15c", b"/api/a%"),
        ("16", b"//api/x"),
        ("19", b"/api\\x"),
        ("22", b"/%2Eabalone/callback"),
        ("56", "/api/é".as_bytes()),
        ("65", b"/static/..;/admin"),
        ("65b", b"/static/.;x/admin"),
        ("66", b"/api/%25%32%65%25%32%65/"),
        ("67", b"/api/%C0%AE%C0%AE/"),
        ("68", b"/api/%3B"),
        ("dot", b"/a/./b"),
        ("dotdot-end", b"/a/.."),
        ("dot-end", b"/a/."),
        ("empty-mid", b"/a//b"),
        ("empty", b""),
        ("relative", b"api"),
        ("query-only", b"?x"),
        ("backslash-enc", b"/a%5Cb"),
        ("nul", b"/a%00"),
        ("ctl", b"/a%1F"),
        ("del", b"/a%7F"),
        ("raw-space", b"/a b"),
        ("hash", b"/a#b"),
        ("brace", b"/a{b"),
        ("pipe", b"/a|b"),
        ("caret", b"/a^b"),
        ("backtick", b"/a`b"),
        ("quote", b"/a\"b"),
        ("lt", b"/a<b"),
        ("raw-ctl", b"/a\x01b"),
        ("surrogate", b"/%ED%A0%80"),
        ("above-max", b"/%F4%90%80%80"),
        ("truncated-utf8", b"/%C3"),
        ("split-utf8", b"/%C3a%A9"),
        ("lone-continuation", b"/%A9"),
        ("query-hash", b"/a?b#c"),
        ("query-space", b"/a?b c"),
        ("query-utf8", "/a?é".as_bytes()),
        ("double-literal", b"/a%2541"),
        ("seg-param-empty", b"/;x/a"),
    ];
    for (n, raw) in cases {
        assert_eq!(path_err(raw), CanonError::BadRequest, "vector {n}");
    }
}

#[test]
fn path_semicolon_matching_form_edge_cases() {
    // `/;x/a` has an empty first segment in the matching form, refused above; a final
    // empty segment after parameters is allowed like a trailing slash.
    let t = path_ok("/a/;x");
    assert_eq!(t.matching_path, "/a/");
}

#[test]
fn uri_length_limit() {
    let path = format!("/{}", "a".repeat(99));
    assert!(canonical_target(path.as_bytes(), 100).is_ok());
    assert_eq!(
        canonical_target(format!("{path}?").as_bytes(), 100),
        Err(CanonError::UriTooLong)
    );
    // Measured after normalisation: %61 counts as one byte.
    let encoded = format!("/{}", "%61".repeat(99));
    assert!(canonical_target(encoded.as_bytes(), 100).is_ok());
}

#[test]
fn canonical_route_paths() {
    for ok in ["/", "/api", "/api/v2", "/%C3%A9", "/a/"] {
        assert!(is_canonical_path(ok), "{ok}");
    }
    for bad in [
        "", "api", "/%61pi", "/%c3%a9", "/a;b", "/a?b", "/a/../b", "//a", "/a%2F",
    ] {
        assert!(!is_canonical_path(bad), "{bad}");
    }
    assert!(is_canonical_host_name("app.example.com"));
    for bad in [
        "App.example.com",
        "app.example.com.",
        "10.0.0.1",
        "",
        "a..b",
        "a:1",
    ] {
        assert!(!is_canonical_host_name(bad), "{bad}");
    }
}

#[test]
fn normal_form() {
    assert_eq!(upstream_normal_form("/"), "/");
    assert_eq!(upstream_normal_form("/API/X/"), "/api/x");
    assert_eq!(upstream_normal_form("/a"), "/a");
    // Escapes keep uppercase hex (RT-08); reserved sub-delims are decoded (RT-06);
    // code points whose simple case mapping is ASCII fold to it (RT-07).
    assert_eq!(upstream_normal_form("/Caf%C3%A9/"), "/caf%C3%A9");
    assert_eq!(upstream_normal_form("/%40Admin/x"), "/@admin/x");
    assert_eq!(
        upstream_normal_form("/%21%24%26%27%28%29%2A%2B%2C%3D%3A%40"),
        "/!$&'()*+,=:@"
    );
    assert_eq!(upstream_normal_form("/a%20b%22%25"), "/a%20b%22%25");
    assert_eq!(upstream_normal_form("/adm%C4%B1n"), "/admin");
    assert_eq!(upstream_normal_form("/ADM%C4%B0N"), "/admin");
    assert_eq!(upstream_normal_form("/%C5%BFtatic"), "/static");
    assert_eq!(upstream_normal_form("/%E2%84%AAey"), "/key");
    // Other non-ASCII stays encoded, including letters whose mapping is not ASCII.
    assert_eq!(upstream_normal_form("/%E2%84%ABx"), "/%E2%84%ABx");
    assert_eq!(upstream_normal_form("/%C3%A9%C4%B1"), "/%C3%A9i");
    // Total on non-canonical input.
    assert_eq!(upstream_normal_form("/%zz%4"), "/%zz%4");
    assert_eq!(upstream_normal_form("/é"), "/é");
}

#[test]
fn format_suffix() {
    assert_eq!(without_format_suffix("/admin.json"), Some("/admin"));
    assert_eq!(without_format_suffix("/a/b.HTML"), Some("/a/b"));
    assert_eq!(
        without_format_suffix("/static/app.min.js"),
        Some("/static/app.min")
    );
    assert_eq!(without_format_suffix("/v1.2"), Some("/v1"));
    assert_eq!(without_format_suffix("/a.b/c.d"), Some("/a.b/c"));
    // No suffix: no dot in the last segment, a dotfile, an empty or non-alphanumeric
    // extension, the root.
    for normal in [
        "/",
        "/admin",
        "/a.b/c",
        "/.env",
        "/x/.well-known",
        "/admin.",
        "/admin.j-s",
        "/admin.%C3%A9",
        "/admin.j@",
    ] {
        assert_eq!(without_format_suffix(normal), None, "{normal}");
    }
}

#[test]
fn strict_normal_form_decodes_sub_delimiters_only() {
    assert_eq!(strict_normal_form("/"), "/");
    assert_eq!(strict_normal_form("/%40Staff/X/"), "/@Staff/X/");
    assert_eq!(
        strict_normal_form("/%21%24%26%27%28%29%2A%2B%2C%3D%3A%40"),
        "/!$&'()*+,=:@"
    );
    // No case folding, no Unicode folding, other escapes kept.
    assert_eq!(strict_normal_form("/ADM%C4%B1N"), "/ADM%C4%B1N");
    assert_eq!(strict_normal_form("/Caf%C3%A9"), "/Caf%C3%A9");
    assert_eq!(strict_normal_form("/a%20b%22%25"), "/a%20b%22%25");
    // Total on non-canonical input.
    assert_eq!(strict_normal_form("/%zz%4"), "/%zz%4");
    assert_eq!(strict_normal_form("/é%40"), "/é@");
}

fn path_char() -> impl Strategy<Value = String> {
    prop_oneof![
        4 => "[a-zA-Z0-9]".prop_map(String::from),
        2 => Just("/".to_owned()),
        1 => Just(".".to_owned()),
        1 => Just(";".to_owned()),
        1 => Just("%".to_owned()),
        1 => "%[0-9a-fA-F]{2}".prop_map(String::from),
        1 => "[-_~!$&'()*+,=:@]".prop_map(String::from),
        1 => "[\\\\ #?é\\x00]".prop_map(String::from),
    ]
}

fn raw_path() -> impl Strategy<Value = String> {
    prop::collection::vec(path_char(), 0..24).prop_map(|v| format!("/{}", v.concat()))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4096))]

    /// Canonicalising a canonical target changes nothing (idempotence), and the
    /// decision input (matching form) is derived from the forwarded path alone.
    #[test]
    fn canonical_target_is_idempotent(raw in raw_path()) {
        if let Ok(t) = canonical_target(raw.as_bytes(), MAX) {
            let again = canonical_target(t.forwarded().as_bytes(), MAX).unwrap();
            prop_assert_eq!(&again, &t);
            // Decision/forward agreement: what an upstream receives canonicalises to the
            // same matching form Abalone used for the decision.
            prop_assert_eq!(again.matching_path, t.matching_path.clone());
            // The canonical output has none of the refused forms.
            prop_assert!(!t.path.contains("//"));
            prop_assert!(!t.matching_path.split('/').any(|s| s == "." || s == ".."));
            prop_assert!(!t.path.contains("%2E") && !t.path.contains("%2F"));
            prop_assert!(!has_double_encoding(&t.path));
            prop_assert!(t.path.bytes().all(path_byte_allowed));
            // Kept encodings are uppercase.
            let b = t.path.as_bytes();
            for (i, &c) in b.iter().enumerate() {
                if c == b'%' {
                    for d in [i + 1, i + 2] {
                        let h = b[d];
                        prop_assert!(h.is_ascii_digit() || (b'A'..=b'F').contains(&h));
                    }
                }
            }
        }
    }

    /// The upstream-normal form is idempotent and fixes every path already in it: a
    /// request in normal form is never refused by route stability (routing.md §3.1).
    #[test]
    fn normal_form_is_idempotent(raw in raw_path()) {
        if let Ok(t) = canonical_target(raw.as_bytes(), MAX) {
            let n = upstream_normal_form(&t.matching_path);
            prop_assert_eq!(upstream_normal_form(&n), n.clone());
            // Escapes in the normal form keep uppercase hex.
            let b = n.as_bytes();
            for (i, &c) in b.iter().enumerate() {
                if c == b'%' {
                    for d in [i + 1, i + 2] {
                        let h = b[d];
                        prop_assert!(h.is_ascii_digit() || (b'A'..=b'F').contains(&h));
                    }
                }
            }
            // The strict normal form is idempotent and is step 1 of the normal form.
            let s = strict_normal_form(&t.matching_path);
            prop_assert_eq!(strict_normal_form(&s), s.clone());
            prop_assert_eq!(upstream_normal_form(&s), n);
        }
    }

    /// Decoding an unreserved byte is the same as writing it literally.
    #[test]
    fn unreserved_encoding_is_transparent(raw in "/[a-zA-Z0-9_~-]{1,16}") {
        let encoded: String = raw
            .bytes()
            .map(|b| if b == b'/' { "/".to_owned() } else { format!("%{b:02x}") })
            .collect();
        prop_assert_eq!(
            canonical_target(encoded.as_bytes(), MAX).unwrap().path,
            canonical_target(raw.as_bytes(), MAX).unwrap().path
        );
    }

    /// Host canonicalisation is idempotent and lowercases.
    #[test]
    fn canonical_host_is_idempotent(raw in "[a-zA-Z0-9.:\\-\\[\\]@ ]{0,40}") {
        if let Ok(CanonicalHost::Name(n)) = host1(raw.as_bytes()) {
            prop_assert_eq!(host1(n.as_bytes()), Ok(CanonicalHost::Name(n.clone())));
            prop_assert!(is_canonical_host_name(&n));
            prop_assert_eq!(n.to_ascii_lowercase(), n);
        }
    }

    /// Arbitrary bytes never panic.
    #[test]
    fn arbitrary_bytes(raw in prop::collection::vec(any::<u8>(), 0..64)) {
        let _ = canonical_target(&raw, MAX);
        let _ = host1(&raw);
    }
}
