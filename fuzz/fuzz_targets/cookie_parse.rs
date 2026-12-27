//! Cookie parsing (security-requirements.md fuzz targets): `pairs` never panics, `read`
//! returns a value only for exactly one well-formed occurrence.
#![no_main]

use abalone_oidc::cookies::{self, CookieRead};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    for (n, v) in cookies::pairs(data) {
        assert!(!n.starts_with(b" ") && !v.ends_with(b" "));
    }
    let mut headers = http::HeaderMap::new();
    for part in data.split(|b| *b == b'\n') {
        if let Ok(v) = http::HeaderValue::from_bytes(part) {
            headers.append(http::header::COOKIE, v);
        }
    }
    for name in [cookies::SESSION, cookies::HOP, cookies::FLOW] {
        match cookies::read(&headers, name) {
            CookieRead::One(v) => {
                assert!(v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
                if let Some(d) = cookies::decode32(&v) {
                    assert_eq!(d.len(), 32);
                    assert_eq!(cookies::encode(&d), v);
                }
            }
            CookieRead::Absent | CookieRead::Duplicate => {}
        }
    }
});
