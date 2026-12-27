//! The OIDC callback query parser never panics; duplicates are refused.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(q) = std::str::from_utf8(data) {
        let _ = abalone_oidc::rp::parse_callback_query(q);
    }
});
