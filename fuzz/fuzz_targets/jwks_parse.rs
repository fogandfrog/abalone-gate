//! JWK and JWKS parsing (OKP Ed25519, AKP ML-DSA-65, thumbprints).
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Some(kids) = abalone_verify::fuzz_parse_jwks(data) {
        assert!(kids.iter().all(|k| k.len() == 43));
    }
});
