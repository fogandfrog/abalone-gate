//! Red team, wave C: attacks on the verifier crate that held (docs/reviews/waveb-jwt.md,
//! "Checked and sound"). These tests pass and pin the behaviour; they complement the
//! crate's own rejection tests with cases those do not cover.

// Helpers outside `#[test]` functions are not covered by clippy.toml's test exemptions.
#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

use abalone_verify::{
    Algorithm, KeySource, PublicJwk, Verifier, VerifierConfig, VerifyError, jwk_thumbprint,
};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::json;

const ISS: &str = "https://auth.example.com";
const AUD: &str = "https://wiki.example.com";
const NOW: u64 = 1_797_076_800;

/// The order of the Ed25519 group, little-endian (RFC 8032 §5.1).
const ED25519_L: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];

struct Key {
    pair: Ed25519KeyPair,
    kid: String,
    jwk: PublicJwk,
}

fn key() -> Key {
    let doc = Ed25519KeyPair::generate_pkcs8v1(&aws_lc_rs::rand::SystemRandom::new()).unwrap();
    let pair = Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap();
    let public = pair.public_key().as_ref().to_vec();
    let kid = jwk_thumbprint(Algorithm::EdDsa, &public);
    let jwk = PublicJwk(
        json!({"kty": "OKP", "crv": "Ed25519", "x": URL_SAFE_NO_PAD.encode(&public),
               "kid": kid, "alg": "EdDSA"})
        .to_string(),
    );
    Key { pair, kid, jwk }
}

fn verifier(k: &Key) -> Verifier {
    Verifier::new(VerifierConfig::new(
        ISS,
        AUD,
        Algorithm::EdDsa,
        KeySource::Pinned(vec![k.jwk.clone()]),
    ))
    .unwrap()
}

fn header(k: &Key) -> String {
    json!({"typ": "abalone-assertion+jwt", "alg": "EdDSA", "kid": k.kid}).to_string()
}

fn payload() -> String {
    json!({
        "ver": 1, "iss": ISS, "aud": AUD, "sub": "u1.x",
        "idp": {"iss": "https://logto.example.com/oidc", "sub": "x"},
        "kind": "user", "sid": "s1.x", "iat": NOW, "nbf": NOW, "exp": NOW + 60,
        "jti": "j", "auth_time": NOW,
    })
    .to_string()
}

/// Signs raw header and payload text; returns the signing input and the signature.
fn sign(k: &Key, header: &str, payload: &str) -> (String, Vec<u8>) {
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header),
        URL_SAFE_NO_PAD.encode(payload)
    );
    let sig = k.pair.sign(input.as_bytes()).as_ref().to_vec();
    (input, sig)
}

/// Ed25519 signature malleability (RFC 8032 §5.1.7): `S + L` verifies under a lax
/// implementation and would give a second token string for the same claims (a second
/// verification-cache entry, a second `jti`-equal token for replay detectors keyed on the
/// string). aws-lc refuses `S ≥ L`.
#[test]
fn held_ed25519_s_plus_l_is_refused() {
    let k = key();
    let v = verifier(&k);
    let (input, sig) = sign(&k, &header(&k), &payload());
    let good = format!("{input}.{}", URL_SAFE_NO_PAD.encode(&sig));
    assert!(v.verify(&[good.as_bytes()], NOW).is_ok());
    let mut malleated = sig.clone();
    let mut carry = 0u16;
    for (i, l) in ED25519_L.iter().enumerate() {
        let sum = u16::from(malleated[32 + i]) + u16::from(*l) + carry;
        malleated[32 + i] = sum.to_le_bytes()[0];
        carry = sum >> 8;
    }
    assert_eq!(carry, 0, "S + L fits in 32 bytes");
    let token = format!("{input}.{}", URL_SAFE_NO_PAD.encode(&malleated));
    assert_eq!(
        v.verify(&[token.as_bytes()], NOW),
        Err(VerifyError::Signature)
    );
}

/// A signature segment whose unused trailing bits are set decodes, under a lax base64
/// decoder, to the same signature: a second string for one token. Refused as malformed.
#[test]
fn held_non_canonical_base64url_signature_is_refused() {
    let k = key();
    let v = verifier(&k);
    let (input, sig) = sign(&k, &header(&k), &payload());
    let encoded = URL_SAFE_NO_PAD.encode(&sig);
    // 64 bytes = 86 characters; the last one carries 2 bits and 4 unused zero bits.
    let last = encoded.chars().last().unwrap();
    let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let index = alphabet.find(last).unwrap();
    let tweaked = alphabet.chars().nth(index | 1).unwrap();
    assert_ne!(tweaked, last);
    let token = format!("{input}.{}{tweaked}", &encoded[..encoded.len() - 1]);
    assert_eq!(
        v.verify(&[token.as_bytes()], NOW),
        Err(VerifyError::Malformed)
    );
}

/// Duplicate member names written with a JSON escape (`aud` is `aud`), signed with
/// the real key: the escaped and the plain spelling are the same member, refused at every
/// depth, in the payload and in the header.
#[test]
fn held_escaped_duplicate_members_are_refused() {
    let k = key();
    let v = verifier(&k);
    let p = payload();
    let body = p.strip_suffix('}').unwrap();
    for (h, p) in [
        (
            header(&k),
            format!(r#"{body},"aud":"https://other.example.com"}}"#),
        ),
        (
            header(&k),
            p.replace(r#""idp":{"#, r#""idp":{"sub":"someone-else","#),
        ),
        (
            format!(
                r#"{},"alg":"none"}}"#,
                header(&k).strip_suffix('}').unwrap()
            ),
            p.clone(),
        ),
    ] {
        let (input, sig) = sign(&k, &h, &p);
        let token = format!("{input}.{}", URL_SAFE_NO_PAD.encode(&sig));
        assert_eq!(
            v.verify(&[token.as_bytes()], NOW),
            Err(VerifyError::Malformed),
            "{h} {p}"
        );
    }
}
