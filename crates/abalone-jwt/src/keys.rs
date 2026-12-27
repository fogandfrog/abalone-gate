//! Signing keys (identity-jwt.md §8): PKCS#8 loading, RFC 7638 `kid`s, key states and the
//! JWKS document.

use std::path::Path;

use abalone_core::config::{KeyState, SigningAlg, SigningKey};
use abalone_core::secret::{REDACTED, read_secret_file};
use abalone_verify::{Algorithm, PublicJwk, jwk_thumbprint};
use aws_lc_rs::signature::{self, Ed25519KeyPair, KeyPair, PqdsaKeyPair};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Serialize;

use crate::JwtError;

/// RFC 7638 thumbprint (SHA-256, base64url, 43 characters).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Kid(pub String);

/// The verifier-side name of a signing algorithm.
#[must_use]
pub const fn verify_alg(alg: SigningAlg) -> Algorithm {
    match alg {
        SigningAlg::EdDSA => Algorithm::EdDsa,
        SigningAlg::MlDsa65 => Algorithm::MlDsa65,
        SigningAlg::Dual => Algorithm::Dual,
        SigningAlg::EdEs => Algorithm::EdEs,
        SigningAlg::EdMl => Algorithm::EdMl,
        SigningAlg::All => Algorithm::All,
        SigningAlg::Es384 => Algorithm::Es384,
    }
}

/// Signature length in base64url characters (identity-jwt.md §9).
#[must_use]
pub const fn signature_chars(alg: SigningAlg) -> u64 {
    match alg {
        SigningAlg::EdDSA => 86,
        SigningAlg::MlDsa65 => 4412,
        SigningAlg::Dual => 4540,
        SigningAlg::EdEs => 214,
        SigningAlg::EdMl => 4498,
        SigningAlg::All => 4626,
        SigningAlg::Es384 => 128,
    }
}

enum Signer {
    Es384(signature::EcdsaKeyPair),
    Ed25519(Ed25519KeyPair),
    MlDsa65(PqdsaKeyPair),
}

/// A loaded signing key. Private material stays inside aws-lc-rs key objects.
pub struct LoadedKey {
    pub alg: SigningAlg,
    pub state: KeyState,
    pub kid: Kid,
    /// Public JWK as published.
    pub public_jwk: Jwk,
    signer: Signer,
}

impl std::fmt::Debug for LoadedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoadedKey")
            .field("alg", &self.alg)
            .field("state", &self.state)
            .field("kid", &self.kid)
            .field("private", &REDACTED)
            .finish()
    }
}

impl LoadedKey {
    /// Loads a PKCS#8 DER private key (identity-jwt.md §8.1) and computes its `kid`.
    ///
    /// Ed25519: PKCS#8 v1 (RFC 8410) only. ML-DSA-65: the seed-only form only (54 bytes),
    /// never the expanded private key. Both are checked by re-encoding the loaded key and
    /// comparing, so any other encoding, trailing data or a key of the other algorithm is
    /// refused.
    pub fn from_pkcs8(alg: SigningAlg, state: KeyState, der: &[u8]) -> Result<Self, JwtError> {
        let (signer, public, canonical) = match alg {
            SigningAlg::Dual | SigningAlg::EdEs | SigningAlg::EdMl | SigningAlg::All => {
                return Err(JwtError::BadKey);
            }
            SigningAlg::Es384 => {
                let kp = signature::EcdsaKeyPair::from_pkcs8(
                    &signature::ECDSA_P384_SHA384_FIXED_SIGNING,
                    der,
                )
                .map_err(|_| JwtError::BadKey)?;
                let canonical = kp.to_pkcs8v1().map_err(|_| JwtError::BadKey)?;
                let public = kp.public_key().as_ref().to_vec();
                (Signer::Es384(kp), public, canonical)
            }
            SigningAlg::EdDSA => {
                let kp = Ed25519KeyPair::from_pkcs8(der).map_err(|_| JwtError::BadKey)?;
                let canonical = kp.to_pkcs8v1().map_err(|_| JwtError::BadKey)?;
                let public = kp.public_key().as_ref().to_vec();
                (Signer::Ed25519(kp), public, canonical)
            }
            SigningAlg::MlDsa65 => {
                let kp = PqdsaKeyPair::from_pkcs8(&signature::ML_DSA_65_SIGNING, der)
                    .map_err(|_| JwtError::BadKey)?;
                let canonical = kp.to_pkcs8v1().map_err(|_| JwtError::BadKey)?;
                let public = kp.public_key().as_ref().to_vec();
                (Signer::MlDsa65(kp), public, canonical)
            }
        };
        // `Document` wipes itself on drop; compare without keeping a copy.
        if canonical.as_ref() != der {
            return Err(JwtError::BadKey);
        }
        let kid = jwk_thumbprint(verify_alg(alg), &public);
        let x = URL_SAFE_NO_PAD.encode(&public);
        let public_jwk = match alg {
            SigningAlg::Dual | SigningAlg::EdEs | SigningAlg::EdMl | SigningAlg::All => {
                return Err(JwtError::BadKey);
            }
            SigningAlg::Es384 => {
                let (x, y) = abalone_verify::ec_coordinates(&public).ok_or(JwtError::BadKey)?;
                Jwk::Ec {
                    kty: "EC",
                    crv: "P-384",
                    alg: "ES384",
                    x,
                    y,
                    kid: kid.clone(),
                    r#use: "sig",
                    key_ops: ["verify"],
                }
            }
            SigningAlg::EdDSA => Jwk::Okp {
                kty: "OKP",
                crv: "Ed25519",
                x,
                kid: kid.clone(),
                alg: "EdDSA",
                r#use: "sig",
                key_ops: ["verify"],
            },
            SigningAlg::MlDsa65 => Jwk::Akp {
                kty: "AKP",
                alg: "ML-DSA-65",
                public: x,
                kid: kid.clone(),
                r#use: "sig",
                key_ops: ["verify"],
            },
        };
        Ok(Self {
            alg,
            state,
            kid: Kid(kid),
            public_jwk,
            signer,
        })
    }

    /// Reads and loads a key file through the secret-file checks of configuration.md §1
    /// (absolute path, regular file, not world-readable, not group- or world-writable,
    /// bounded size, read into zeroizing memory), so `serve`, `abalone keys status` and
    /// validation rule 9 apply the same checks (wave C review JT-06, CX-JWT-01). The file
    /// content is wiped after loading.
    pub fn from_file(alg: SigningAlg, state: KeyState, path: &Path) -> Result<Self, JwtError> {
        let der = read_secret_file(path).map_err(JwtError::KeyFile)?;
        Self::from_pkcs8(alg, state, der.expose())
    }

    /// Signs the JWS signing input. ML-DSA-65 signing is hedged (randomised), pure mode,
    /// empty context (FIPS 204), as aws-lc-rs implements it.
    pub fn sign(&self, input: &[u8]) -> Result<Vec<u8>, JwtError> {
        match &self.signer {
            Signer::Es384(kp) => Ok(kp
                .sign(&aws_lc_rs::rand::SystemRandom::new(), input)
                .map_err(|_| JwtError::Signing)?
                .as_ref()
                .to_vec()),
            Signer::Ed25519(kp) => Ok(kp.sign(input).as_ref().to_vec()),
            Signer::MlDsa65(kp) => {
                let mut out = vec![0; kp.algorithm().signature_len()];
                let n = kp.sign(input, &mut out).map_err(|_| JwtError::Signing)?;
                out.truncate(n);
                Ok(out)
            }
        }
    }

    /// The public JWK as JSON text, for pinning in a verifier.
    pub fn public_jwk_json(&self) -> Result<String, JwtError> {
        serde_json::to_string(&self.public_jwk).map_err(|_| JwtError::Signing)
    }
}

/// Public JWK (identity-jwt.md §8.3). Member order as published.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum Jwk {
    Ec {
        kty: &'static str,
        crv: &'static str,
        alg: &'static str,
        x: String,
        y: String,
        kid: String,
        r#use: &'static str,
        key_ops: [&'static str; 1],
    },
    Okp {
        kty: &'static str,
        crv: &'static str,
        x: String,
        kid: String,
        alg: &'static str,
        r#use: &'static str,
        key_ops: [&'static str; 1],
    },
    Akp {
        kty: &'static str,
        alg: &'static str,
        #[serde(rename = "pub")]
        public: String,
        kid: String,
        r#use: &'static str,
        key_ops: [&'static str; 1],
    },
}

/// The JWKS document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Jwks {
    pub keys: Vec<Jwk>,
}

/// `Content-Type` of the JWKS response.
pub const JWKS_CONTENT_TYPE: &str = "application/jwk-set+json";
/// `Cache-Control` of the JWKS response.
pub const JWKS_CACHE_CONTROL: &str = "public, max-age=300";

/// Whether a listener may serve the JWKS (identity-jwt.md §8.3): the auth origin and the
/// internal TLS listener always; the plain internal listener only with
/// `[development] allow_insecure`.
#[must_use]
pub const fn jwks_served_on(plain_internal_listener: bool, allow_insecure: bool) -> bool {
    !plain_internal_listener || allow_insecure
}

/// All configured keys, with the state rules of identity-jwt.md §8.4 enforced at load.
#[derive(Debug, Default)]
pub struct KeySet {
    keys: Vec<LoadedKey>,
}

impl KeySet {
    /// Builds the set. Refuses two active keys for one algorithm and duplicate `kid`s.
    pub fn new(keys: Vec<LoadedKey>) -> Result<Self, JwtError> {
        for (i, a) in keys.iter().enumerate() {
            for b in keys.iter().skip(i.saturating_add(1)) {
                if a.kid == b.kid {
                    return Err(JwtError::DuplicateKid);
                }
                if a.alg == b.alg && a.state == KeyState::Active && b.state == KeyState::Active {
                    return Err(JwtError::TwoActiveKeys(a.alg));
                }
            }
        }
        Ok(Self { keys })
    }

    /// Loads every `[[keys]]` entry from its file.
    pub fn load(entries: &[SigningKey]) -> Result<Self, JwtError> {
        let keys = entries
            .iter()
            .map(|k| LoadedKey::from_file(k.alg, k.state, &k.private_key_file.0))
            .collect::<Result<Vec<_>, _>>()?;
        Self::new(keys)
    }

    /// Refuses the set unless every algorithm in `used` has an active key (§8.4).
    pub fn require_active(
        &self,
        used: impl IntoIterator<Item = SigningAlg>,
    ) -> Result<(), JwtError> {
        for &alg in used.into_iter().flat_map(SigningAlg::components) {
            if self.active(alg).is_none() {
                return Err(JwtError::NoActiveKey(alg));
            }
        }
        Ok(())
    }

    /// The active key for `alg`.
    #[must_use]
    pub fn active(&self, alg: SigningAlg) -> Option<&LoadedKey> {
        self.keys
            .iter()
            .find(|k| k.alg == alg && k.state == KeyState::Active)
    }

    /// Every published key of `alg` (any state), as JWKs for a pinned verifier.
    pub fn public_jwks_for(&self, alg: SigningAlg) -> Result<Vec<PublicJwk>, JwtError> {
        self.keys
            .iter()
            .filter(|k| alg.components().contains(&k.alg))
            .map(|k| k.public_jwk_json().map(PublicJwk))
            .collect()
    }

    /// Every published key: active first, then next, then retired.
    #[must_use]
    pub fn jwks(&self) -> Jwks {
        let rank = |s: KeyState| match s {
            KeyState::Active => 0u8,
            KeyState::Next => 1,
            KeyState::Retired => 2,
        };
        let mut sorted: Vec<&LoadedKey> = self.keys.iter().collect();
        sorted.sort_by_key(|k| rank(k.state));
        Jwks {
            keys: sorted.into_iter().map(|k| k.public_jwk.clone()).collect(),
        }
    }

    /// The JWKS response body (`application/jwk-set+json`).
    pub fn jwks_json(&self) -> Result<String, JwtError> {
        serde_json::to_string(&self.jwks()).map_err(|_| JwtError::Signing)
    }

    /// `abalone keys status`: (kid, alg, state) for every key.
    #[must_use]
    pub fn status(&self) -> Vec<(Kid, SigningAlg, KeyState)> {
        self.keys
            .iter()
            .map(|k| (k.kid.clone(), k.alg, k.state))
            .collect()
    }
}
