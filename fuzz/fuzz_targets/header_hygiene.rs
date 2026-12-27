//! Request and response header hygiene (routing.md §6): no panic; no Abalone cookie
//! survives `Cookie` filtering or response hygiene; the cache rewrite never leaves a
//! shared-cacheable response (unqualified `private`, or `no-store` without
//! `must-understand`); `Clear-Site-Data` never keeps `"cookies"`, `"storage"` or `"*"`;
//! no `_` name and no denied name survives trailer hygiene; every pass is idempotent.
#![no_main]

use abalone_proxy::hygiene::{
    builtin_rules, connection_is_malicious, dashed_name_denied, filter_clear_site_data,
    filter_request_cookies, filter_trailer_declaration, is_abalone_cookie_name,
    request_trailer_hygiene, response_hygiene, response_trailer_hygiene, rewrite_cache_headers,
    set_cookie_is_abalone, split_list, take_underscore_headers,
};
use http::{HeaderMap, HeaderName, HeaderValue, header};
use libfuzzer_sys::fuzz_target;

/// Builds a header map from `name: value` lines; unrepresentable lines are skipped.
fn headers(data: &[u8], default_name: &HeaderName) -> HeaderMap {
    let mut h = HeaderMap::new();
    for line in data.split(|&b| b == b'\n') {
        let (name, value) = match line.iter().position(|&b| b == b':') {
            Some(i) => match HeaderName::from_bytes(&line[..i]) {
                Ok(n) => (n, &line[i + 1..]),
                Err(_) => (default_name.clone(), line),
            },
            None => (default_name.clone(), line),
        };
        if let Ok(v) = HeaderValue::from_bytes(value) {
            h.append(name, v);
        }
    }
    h
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    let _ = split_list(rest);
    match selector % 5 {
        0 => {
            let mut h = headers(rest, &header::COOKIE);
            let _ = connection_is_malicious(&h, &builtin_rules());
            filter_request_cookies(&mut h);
            let cookies: Vec<_> = h.get_all(header::COOKIE).iter().cloned().collect();
            assert!(cookies.len() <= 1);
            for v in &cookies {
                for pair in v.as_bytes().split(|&b| b == b';') {
                    let name = pair.split(|&b| b == b'=').next().unwrap_or_default();
                    assert!(!is_abalone_cookie_name(name.trim_ascii()), "{v:?}");
                }
            }
            let mut again = h.clone();
            filter_request_cookies(&mut again);
            assert_eq!(again, h);
        }
        1 => {
            let mut h = headers(rest, &header::SET_COOKIE);
            response_hygiene(&mut h, selector & 4 != 0);
            for v in h.get_all(header::SET_COOKIE) {
                assert!(!set_cookie_is_abalone(v.as_bytes()));
            }
            assert!(!h.keys().any(|k| k.as_str().starts_with("abalone-")));
            let mut again = h.clone();
            response_hygiene(&mut again, selector & 4 != 0);
            assert_eq!(again, h);
        }
        2 => {
            let mut h = headers(rest, &HeaderName::from_static("clear-site-data"));
            filter_clear_site_data(&mut h, selector & 8 != 0);
            for v in h.get_all("clear-site-data") {
                for d in split_list(v.as_bytes()) {
                    let d = d.to_ascii_lowercase();
                    let inner = d.strip_prefix(b"\"").and_then(|x| x.strip_suffix(b"\""));
                    let inner = inner.unwrap_or(&d).trim_ascii();
                    assert!(
                        ![&b"cookies"[..], b"storage", b"*"].contains(&inner),
                        "{v:?}"
                    );
                }
            }
            let mut again = h.clone();
            filter_clear_site_data(&mut again, true);
            assert_eq!(again, h);
        }
        3 => {
            let rules = builtin_rules();
            let mut h = headers(rest, &header::TRAILER);
            let mut t = h.clone();
            let _ = take_underscore_headers(&mut h);
            assert!(!h.keys().any(|k| k.as_str().contains('_')));
            request_trailer_hygiene(&mut t, &rules);
            for k in t.keys() {
                assert!(!k.as_str().contains('_') && !dashed_name_denied(k.as_str(), &rules));
            }
            let mut r = h.clone();
            response_trailer_hygiene(&mut r);
            assert!(!r.contains_key(header::SET_COOKIE));
            assert!(!r.keys().any(|k| k.as_str().starts_with("abalone-")));
            filter_trailer_declaration(&mut h, |d| request_trailer_hygiene(d, &rules));
            let mut again = h.clone();
            filter_trailer_declaration(&mut again, |d| request_trailer_hygiene(d, &rules));
            assert_eq!(again, h);
        }
        _ => {
            let mut h = headers(rest, &header::CACHE_CONTROL);
            rewrite_cache_headers(&mut h);
            let values: Vec<_> = h.get_all(header::CACHE_CONTROL).iter().collect();
            assert_eq!(values.len(), 1);
            let raw: Vec<Vec<u8>> = split_list(values[0].as_bytes())
                .into_iter()
                .map(|d| d.trim_ascii().to_ascii_lowercase())
                .collect();
            let directives: Vec<Vec<u8>> = raw
                .iter()
                .map(|d| {
                    let name = d.split(|&b| b == b'=').next().unwrap_or_default();
                    name.trim_ascii().to_vec()
                })
                .collect();
            let must_understand = raw.iter().any(|d| d == b"must-understand");
            assert!(
                raw.iter()
                    .any(|d| d == b"private" || (!must_understand && d == b"no-store")),
                "{values:?}"
            );
            assert!(!directives.iter().any(|d| d == b"public" || d == b"s-maxage"), "{values:?}");
            for cdn in ["cdn-cache-control", "cloudflare-cdn-cache-control", "surrogate-control"] {
                assert!(h.get(cdn).is_none());
            }
            let mut again = h.clone();
            rewrite_cache_headers(&mut again);
            assert_eq!(again, h);
        }
    }
});
