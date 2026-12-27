//! Public JWKs of Abalone's two key types (identity-jwt.md §8): `OKP` Ed25519 (RFC 8037)
//! and `AKP` ML-DSA-65 (RFC 9964), their RFC 7638 thumbprints, and the JWKS document.

use std::collections::HashMap;

use aws_lc_rs::digest;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Map, Value};

use crate::Algorithm;
use crate::strict_json::parse_object;

/// Raw Ed25519 public key length.
pub const ED25519_PUBLIC_LEN: usize = 32;
/// Raw ML-DSA-65 public key length (FIPS 204).
pub const ML_DSA_65_PUBLIC_LEN: usize = 1952;
/// Largest JWKS document accepted.
pub const MAX_JWKS_BYTES: usize = 1024 * 1024;
/// Most keys accepted in one JWKS.
pub const MAX_JWKS_KEYS: usize = 64;

/// A public key the verifier can use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct VerifyKey {
    pub(crate) kid: String,
    pub(crate) alg: Algorithm,
    pub(crate) public: Vec<u8>,
}

/// Why a JWK was not accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum JwkError {
    /// Not one of Abalone's key types (skipped in a JWKS).
    Unsupported,
    /// One of Abalone's key types, malformed.
    Invalid,
    /// Carries private key material.
    Private,
}

/// RFC 7638 thumbprint (SHA-256, base64url without padding) of a public key, over the
/// required members in lexicographic order: `crv`, `kty`, `x` for OKP; `alg`, `kty`, `pub`
/// for AKP (identity-jwt.md §8.2).
#[must_use]
pub fn jwk_thumbprint(alg: Algorithm, public: &[u8]) -> String {
    let key = URL_SAFE_NO_PAD.encode(public);
    // Base64url characters never need JSON escaping, so this is the canonical form.
    let canonical = match alg {
        Algorithm::Dual | Algorithm::EdEs | Algorithm::EdMl | Algorithm::All => {
            return String::new();
        }
        Algorithm::Es384 => {
            let Some((x, y)) = ec_coordinates(public) else {
                return String::new();
            };
            format!(r#"{{"crv":"P-384","kty":"EC","x":"{x}","y":"{y}"}}"#)
        }
        Algorithm::EdDsa => format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{key}"}}"#),
        Algorithm::MlDsa65 => format!(r#"{{"alg":"ML-DSA-65","kty":"AKP","pub":"{key}"}}"#),
    };
    URL_SAFE_NO_PAD.encode(digest::digest(&digest::SHA256, canonical.as_bytes()))
}

/// Split an uncompressed SEC1 P-384 point into JWK coordinates.
pub fn ec_coordinates(public: &[u8]) -> Option<(String, String)> {
    let [4, point @ ..] = public else { return None };
    if point.len() != 96 {
        return None;
    }
    let (x, y) = point.split_at(48);
    Some((URL_SAFE_NO_PAD.encode(x), URL_SAFE_NO_PAD.encode(y)))
}

fn str_member<'a>(obj: &'a Map<String, Value>, name: &str) -> Result<Option<&'a str>, JwkError> {
    match obj.get(name) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(JwkError::Invalid),
    }
}

/// Parses one JWK object.
pub(crate) fn parse_jwk(obj: &Map<String, Value>) -> Result<VerifyKey, JwkError> {
    if obj.contains_key("d") || obj.contains_key("priv") {
        return Err(JwkError::Private);
    }
    let kty = str_member(obj, "kty")?.ok_or(JwkError::Invalid)?;
    let declared_alg = str_member(obj, "alg")?;
    let (alg, field, len) = match kty {
        "OKP" => {
            if str_member(obj, "crv")? != Some("Ed25519") {
                return Err(JwkError::Unsupported);
            }
            if declared_alg.is_some_and(|a| a != "EdDSA") {
                return Err(JwkError::Invalid);
            }
            (Algorithm::EdDsa, "x", ED25519_PUBLIC_LEN)
        }
        "EC" if str_member(obj, "crv")? == Some("P-384") => {
            if declared_alg.is_some_and(|a| a != "ES384") {
                return Err(JwkError::Invalid);
            }
            (Algorithm::Es384, "x", 48)
        }
        "AKP" => {
            if declared_alg != Some("ML-DSA-65") {
                return Err(JwkError::Unsupported);
            }
            (Algorithm::MlDsa65, "pub", ML_DSA_65_PUBLIC_LEN)
        }
        _ => return Err(JwkError::Unsupported),
    };
    if str_member(obj, "use")?.is_some_and(|u| u != "sig") {
        return Err(JwkError::Invalid);
    }
    match obj.get("key_ops") {
        None => {}
        Some(Value::Array(ops)) if ops.iter().any(|o| o == "verify") => {}
        Some(_) => return Err(JwkError::Invalid),
    }
    let encoded = str_member(obj, field)?.ok_or(JwkError::Invalid)?;
    let mut public = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| JwkError::Invalid)?;
    if public.len() != len {
        return Err(JwkError::Invalid);
    }
    if alg == Algorithm::Es384 {
        let y = URL_SAFE_NO_PAD
            .decode(str_member(obj, "y")?.ok_or(JwkError::Invalid)?)
            .map_err(|_| JwkError::Invalid)?;
        if y.len() != 48 {
            return Err(JwkError::Invalid);
        }
        public.insert(0, 4);
        public.extend(y);
    }
    let kid = jwk_thumbprint(alg, &public);
    // A `kid` that is not the thumbprint would let one key be published under another
    // key's identifier.
    if str_member(obj, "kid")?.is_some_and(|k| k != kid) {
        return Err(JwkError::Invalid);
    }
    Ok(VerifyKey { kid, alg, public })
}

/// Parses one JWK from JSON text.
pub(crate) fn parse_jwk_text(text: &str) -> Result<VerifyKey, JwkError> {
    parse_object(text.as_bytes())
        .ok_or(JwkError::Invalid)
        .and_then(|obj| parse_jwk(&obj))
}

/// Why a JWKS document was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum JwksError {
    Malformed,
    Private,
    DuplicateKid,
}

/// Parses a JWKS document. Keys of other types are skipped (the set may hold keys this
/// verifier does not use); a private key or a repeated `kid` refuses the whole document.
pub(crate) fn parse_jwks(bytes: &[u8]) -> Result<HashMap<String, VerifyKey>, JwksError> {
    if bytes.len() > MAX_JWKS_BYTES {
        return Err(JwksError::Malformed);
    }
    let doc = parse_object(bytes).ok_or(JwksError::Malformed)?;
    let Some(Value::Array(keys)) = doc.get("keys") else {
        return Err(JwksError::Malformed);
    };
    if keys.len() > MAX_JWKS_KEYS {
        return Err(JwksError::Malformed);
    }
    let mut out = HashMap::new();
    for key in keys {
        let Value::Object(obj) = key else {
            return Err(JwksError::Malformed);
        };
        match parse_jwk(obj) {
            Ok(k) => {
                if out.insert(k.kid.clone(), k).is_some() {
                    return Err(JwksError::DuplicateKid);
                }
            }
            Err(JwkError::Private) => return Err(JwksError::Private),
            Err(JwkError::Unsupported | JwkError::Invalid) => {}
        }
    }
    Ok(out)
}

/// Parses a JWKS document and returns the `kid`s of the keys this crate can use, for
/// fuzzing and diagnostics.
#[doc(hidden)]
#[must_use]
pub fn fuzz_parse_jwks(bytes: &[u8]) -> Option<Vec<String>> {
    parse_jwks(bytes).ok().map(|m| m.into_keys().collect())
}

impl crate::PublicJwk {
    /// Validate the complete Abalone key set before replacing a trusted snapshot.
    /// Persist only canonical public fields. A mixed gateway may publish both algorithms.
    pub fn snapshot(bytes: &[u8], algorithm: Algorithm) -> Result<Vec<Self>, crate::VerifyError> {
        let invalid = crate::VerifyError::Fetch;
        if bytes.len() > MAX_JWKS_BYTES {
            return Err(invalid);
        }
        let doc = parse_object(bytes).ok_or(crate::VerifyError::Fetch)?;
        let keys = doc
            .get("keys")
            .and_then(Value::as_array)
            .ok_or(crate::VerifyError::Fetch)?;
        if keys.len() > MAX_JWKS_KEYS {
            return Err(invalid);
        }
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        for value in keys {
            let key = parse_jwk(value.as_object().ok_or(crate::VerifyError::Fetch)?)
                .map_err(|_| crate::VerifyError::Fetch)?;
            if !seen.insert(key.kid) {
                return Err(invalid);
            }
            if algorithm.accepts(key.alg) {
                let data = URL_SAFE_NO_PAD.encode(&key.public);
                out.push(Self(match key.alg {
                    Algorithm::Dual | Algorithm::EdEs | Algorithm::EdMl | Algorithm::All => {
                        return Err(invalid);
                    }
                    Algorithm::Es384 => {
                        let (x, y) =
                            ec_coordinates(&key.public).ok_or(crate::VerifyError::Fetch)?;
                        format!(r#"{{"kty":"EC","crv":"P-384","alg":"ES384","x":"{x}","y":"{y}"}}"#)
                    }
                    Algorithm::EdDsa => format!(r#"{{"kty":"OKP","crv":"Ed25519","x":"{data}"}}"#),
                    Algorithm::MlDsa65 => {
                        format!(r#"{{"kty":"AKP","alg":"ML-DSA-65","pub":"{data}"}}"#)
                    }
                }));
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 8037 appendix A.2 and A.3.
    const RFC8037_X: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
    const RFC8037_THUMBPRINT: &str = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k";

    #[test]
    fn rfc8037_thumbprint() {
        let public = URL_SAFE_NO_PAD.decode(RFC8037_X).unwrap();
        assert_eq!(
            jwk_thumbprint(Algorithm::EdDsa, &public),
            RFC8037_THUMBPRINT
        );
        let jwk = format!(r#"{{"kty":"OKP","crv":"Ed25519","x":"{RFC8037_X}"}}"#);
        let key = parse_jwk_text(&jwk).unwrap();
        assert_eq!(key.kid, RFC8037_THUMBPRINT);
        assert_eq!(key.alg, Algorithm::EdDsa);
    }

    #[test]
    fn jwk_refusals() {
        let ok = format!(
            r#"{{"kty":"OKP","crv":"Ed25519","x":"{RFC8037_X}","kid":"{RFC8037_THUMBPRINT}","alg":"EdDSA","use":"sig","key_ops":["verify"]}}"#
        );
        assert!(parse_jwk_text(&ok).is_ok());
        let cases = [
            (
                format!(r#"{{"kty":"OKP","crv":"Ed25519","x":"{RFC8037_X}","d":"x"}}"#),
                JwkError::Private,
            ),
            (
                format!(r#"{{"kty":"OKP","crv":"Ed25519","x":"{RFC8037_X}","kid":"other"}}"#),
                JwkError::Invalid,
            ),
            (
                format!(r#"{{"kty":"OKP","crv":"Ed25519","x":"{RFC8037_X}","alg":"ES256"}}"#),
                JwkError::Invalid,
            ),
            (
                format!(r#"{{"kty":"OKP","crv":"Ed25519","x":"{RFC8037_X}","use":"enc"}}"#),
                JwkError::Invalid,
            ),
            (
                format!(r#"{{"kty":"OKP","crv":"Ed25519","x":"{RFC8037_X}","key_ops":["sign"]}}"#),
                JwkError::Invalid,
            ),
            (
                r#"{"kty":"OKP","crv":"Ed25519","x":"AAAA"}"#.to_owned(),
                JwkError::Invalid,
            ),
            (
                format!(r#"{{"kty":"OKP","crv":"X25519","x":"{RFC8037_X}"}}"#),
                JwkError::Unsupported,
            ),
            (
                r#"{"kty":"RSA","n":"AQAB","e":"AQAB"}"#.to_owned(),
                JwkError::Unsupported,
            ),
            (
                r#"{"kty":"AKP","alg":"ML-DSA-44","pub":"AA"}"#.to_owned(),
                JwkError::Unsupported,
            ),
            (
                r#"{"kty":"AKP","alg":"ML-DSA-65","pub":"AA"}"#.to_owned(),
                JwkError::Invalid,
            ),
        ];
        for (jwk, want) in cases {
            assert_eq!(parse_jwk_text(&jwk), Err(want), "{jwk}");
        }
    }

    #[test]
    fn jwks_document() {
        let one = format!(r#"{{"kty":"OKP","crv":"Ed25519","x":"{RFC8037_X}"}}"#);
        let rsa = r#"{"kty":"RSA","n":"AQAB","e":"AQAB"}"#;
        let doc = format!(r#"{{"keys":[{one},{rsa}]}}"#);
        let keys = parse_jwks(doc.as_bytes()).unwrap();
        assert_eq!(keys.len(), 1);
        assert!(keys.contains_key(RFC8037_THUMBPRINT));
        let dup = format!(r#"{{"keys":[{one},{one}]}}"#);
        assert_eq!(parse_jwks(dup.as_bytes()), Err(JwksError::DuplicateKid));
        let private = r#"{"keys":[{"kty":"OKP","crv":"Ed25519","x":"AA","d":"AA"}]}"#;
        assert_eq!(parse_jwks(private.as_bytes()), Err(JwksError::Private));
        assert_eq!(parse_jwks(b"{}"), Err(JwksError::Malformed));
        assert_eq!(parse_jwks(br#"{"keys":[1]}"#), Err(JwksError::Malformed));
        assert_eq!(
            parse_jwks(br#"{"keys":[],"keys":[]}"#),
            Err(JwksError::Malformed)
        );
    }
}
