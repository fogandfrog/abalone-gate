//! JWS compact parsing and verification in abalone-verify (identity-jwt.md §10), with an
//! RFC 8037 pinned key. Must never panic; with random input it must never accept.
#![no_main]

use std::sync::OnceLock;

use abalone_verify::{Algorithm, KeySource, PublicJwk, Verifier, VerifierConfig};
use libfuzzer_sys::fuzz_target;

fn verifier() -> &'static Verifier {
    static V: OnceLock<Verifier> = OnceLock::new();
    V.get_or_init(|| {
        let jwk =
            r#"{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#;
        let mut config = VerifierConfig::new(
            "https://auth.example.com",
            "https://wiki.example.com",
            Algorithm::EdDsa,
            KeySource::Pinned(vec![PublicJwk(jwk.to_owned())]),
        );
        config.verification_cache_entries = 0;
        Verifier::new(config).expect("valid fuzz configuration")
    })
}

fuzz_target!(|data: &[u8]| {
    let r = verifier().verify(&[data], 1_797_076_800);
    assert!(r.is_err(), "a forged token was accepted");
});
