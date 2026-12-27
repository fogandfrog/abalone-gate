//! The token-endpoint response parser never panics.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = abalone_oidc::rp::parse_token_response(data);
});
