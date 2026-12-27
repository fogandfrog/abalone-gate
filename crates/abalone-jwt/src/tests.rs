//! Track 4 tests for issuance: known answers, both algorithms through the verifier crate,
//! claim mapping, the token cache, the size budget, rotation across replicas and the
//! lookup API.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use abalone_core::config::{Application, KeyState, SigningAlg};
use abalone_core::policy::{
    ClaimData, Principal, PrincipalKind, ProviderIdentity, SessionDigest, SessionView, UnixTime,
};
use abalone_core::secret::Key32;
use abalone_verify::{
    Algorithm, Identity, JwksDocument, KeySource, Verifier, VerifierConfig, VerifyError,
};
use aws_lc_rs::signature::{Ed25519KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};

use crate::lookup::{
    Channel, IDENTITY_PATH, LookupBackend, LookupRequest, LookupResponse, LookupService,
    LookupSession, PICTURE_PATH, PictureError, StoreUnavailable, sniff_picture,
};
use crate::*;

const ISS: &str = "https://auth.example.com";
const NOW: UnixTime = UnixTime(1_797_076_800);

// RFC 8037 appendix A.1 private key (`d`) and the matching identifiers.
const RFC8037_D: &str = "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A";
const RFC8037_KID: &str = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k";

fn rfc8037_pkcs8() -> Vec<u8> {
    // PKCS#8 v1 (RFC 8410): SEQUENCE { 0, AlgorithmIdentifier { 1.3.101.112 }, OCTET STRING
    // { OCTET STRING seed } }.
    let mut der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    der.extend(URL_SAFE_NO_PAD.decode(RFC8037_D).unwrap());
    der
}

fn ed_der() -> Vec<u8> {
    let rng = aws_lc_rs::rand::SystemRandom::new();
    Ed25519KeyPair::generate_pkcs8v1(&rng)
        .unwrap()
        .as_ref()
        .to_vec()
}

fn ml_der() -> Vec<u8> {
    PqdsaKeyPair::generate(&ML_DSA_65_SIGNING)
        .unwrap()
        .to_pkcs8v1()
        .unwrap()
        .as_ref()
        .to_vec()
}

fn key(alg: SigningAlg, state: KeyState, der: &[u8]) -> LoadedKey {
    LoadedKey::from_pkcs8(alg, state, der).unwrap()
}

fn app(value: Value) -> Application {
    serde_json::from_value(value).unwrap()
}

fn wiki(alg: &str) -> Application {
    app(json!({
        "id": "wiki",
        "audience": "https://wiki.example.com",
        "algorithm": alg,
        "roles": {"wiki-editors": "editor", "staff": "reader", "everyone": "reader"},
        "claims": [
            {"name": "email", "from": "id_token:email", "type": "string", "max_length": 254},
            {"name": "roles", "from": "roles", "type": "string_array", "max_items": 8, "max_item_length": 32},
        ],
        "lookup": {
            "enabled": true,
            "claims": [
                {"name": "email", "from": "id_token:email", "type": "string", "max_length": 254},
                {"name": "name", "from": "userinfo:name", "type": "string", "max_length": 128},
                {"name": "groups", "from": "id_token:groups", "type": "string_array", "max_items": 16, "max_item_length": 64},
            ],
            "picture": true,
            "rate_limit_per_second": 4,
        },
    }))
}

fn session(central: u8) -> SessionView {
    let id_token = json!({
        "iss": "https://logto.example.com/oidc", "sub": "x7k2m9p4q1",
        "email": "ada@example.com", "groups": ["staff", "wiki-editors", "everyone"],
    });
    SessionView {
        central: SessionDigest([central; 32]),
        provider: serde_json::from_value(json!("logto")).unwrap(),
        principal: Principal {
            sub: derive_subject(&idp()),
            idp: idp(),
            kind: PrincipalKind::User,
        },
        auth_time: UnixTime(NOW.0 - 3600),
        auth_time_asserted: true,
        groups: vec!["staff".into(), "wiki-editors".into(), "everyone".into()],
        claims: ClaimData {
            id_token: id_token.as_object().unwrap().clone(),
            userinfo: Some(json!({"name": "Ada Lovelace"}).as_object().unwrap().clone()),
        },
        absolute_expiry: UnixTime(NOW.0 + 86_400),
    }
}

fn idp() -> ProviderIdentity {
    ProviderIdentity {
        iss: "https://logto.example.com/oidc".into(),
        sub: "x7k2m9p4q1".into(),
    }
}

fn sid_key() -> Key32 {
    Key32::new([7; 32])
}

fn verifier_for(keys: &KeySet, app: &Application) -> Verifier {
    let mut cfg = VerifierConfig::new(
        ISS,
        &app.audience,
        verify_alg(app.algorithm),
        KeySource::Pinned(keys.public_jwks_for(app.algorithm).unwrap()),
    );
    cfg.format = match app.assertion_format() {
        abalone_core::config::AssertionFormat::Jwt => abalone_verify::AssertionFormat::Jwt,
        abalone_core::config::AssertionFormat::Jws => abalone_verify::AssertionFormat::Jws,
    };
    Verifier::new(cfg).unwrap()
}

fn decode_part(compact: &str, i: usize) -> String {
    String::from_utf8(
        URL_SAFE_NO_PAD
            .decode(compact.split('.').nth(i).unwrap())
            .unwrap(),
    )
    .unwrap()
}

// --- keys --------------------------------------------------------------------------

#[test]
fn rfc8037_key_known_answer() {
    let k = key(SigningAlg::EdDSA, KeyState::Active, &rfc8037_pkcs8());
    assert_eq!(k.kid.0, RFC8037_KID);
    // Exactly the JWK of identity-jwt.md §8.3.
    assert_eq!(
        k.public_jwk_json().unwrap(),
        r#"{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","kid":"kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k","alg":"EdDSA","use":"sig","key_ops":["verify"]}"#
    );
    // RFC 8037 A.4: Ed25519 is deterministic, so the signature is a known answer.
    let sig = k
        .sign(b"eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc")
        .unwrap();
    assert_eq!(
        URL_SAFE_NO_PAD.encode(sig),
        "hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg"
    );
    assert!(!format!("{k:?}").contains("nWGx"));
}

#[test]
fn ml_dsa_seed_only_pkcs8() {
    let der = ml_der();
    assert_eq!(der.len(), 54, "seed-only form");
    // Seed-only PKCS#8: fixed 22-byte prefix (OID 2.16.840.1.101.3.4.3.18, [0] seed).
    assert_eq!(
        der[..22],
        [
            0x30, 0x34, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65,
            0x03, 0x04, 0x03, 0x12, 0x04, 0x22, 0x80, 0x20
        ]
    );
    let k = key(SigningAlg::MlDsa65, KeyState::Active, &der);
    assert_eq!(k.kid.0.len(), 43);
    let jwk: Value = serde_json::from_str(&k.public_jwk_json().unwrap()).unwrap();
    assert_eq!(jwk["kty"], "AKP");
    assert_eq!(jwk["alg"], "ML-DSA-65");
    assert_eq!(jwk["pub"].as_str().unwrap().len(), 2603);
    assert!(jwk.get("priv").is_none());
    let sig = k.sign(b"input").unwrap();
    assert_eq!(sig.len(), 3309);
    assert_ne!(sig, k.sign(b"input").unwrap(), "hedged signing");
    // Same seed, same kid (replicas loading one file agree).
    assert_eq!(key(SigningAlg::MlDsa65, KeyState::Next, &der).kid, k.kid);
}

#[test]
fn key_files_refused() {
    let ed = ed_der();
    let ml = ml_der();
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let ed_v2 = Ed25519KeyPair::generate_pkcs8(&rng)
        .unwrap()
        .as_ref()
        .to_vec();
    let mut trailing = ed.clone();
    trailing.push(0);
    for (alg, der, what) in [
        (SigningAlg::MlDsa65, &ed, "Ed25519 key declared ML-DSA-65"),
        (SigningAlg::EdDSA, &ml, "ML-DSA key declared EdDSA"),
        (SigningAlg::EdDSA, &ed_v2, "PKCS#8 v2"),
        (SigningAlg::EdDSA, &trailing, "trailing data"),
        (SigningAlg::EdDSA, &vec![], "empty"),
        (SigningAlg::MlDsa65, &ml[..53].to_vec(), "truncated"),
    ] {
        assert!(
            matches!(
                LoadedKey::from_pkcs8(alg, KeyState::Active, der),
                Err(JwtError::BadKey)
            ),
            "{what}"
        );
    }
    assert!(matches!(
        LoadedKey::from_file(
            SigningAlg::EdDSA,
            KeyState::Active,
            std::path::Path::new("/nonexistent")
        ),
        Err(JwtError::KeyFile(_))
    ));
}

#[test]
fn key_set_rules_and_jwks() {
    let (a, b, m) = (ed_der(), ed_der(), ml_der());
    assert!(matches!(
        KeySet::new(vec![
            key(SigningAlg::EdDSA, KeyState::Active, &a),
            key(SigningAlg::EdDSA, KeyState::Active, &b)
        ]),
        Err(JwtError::TwoActiveKeys(SigningAlg::EdDSA))
    ));
    assert!(matches!(
        KeySet::new(vec![
            key(SigningAlg::EdDSA, KeyState::Active, &a),
            key(SigningAlg::EdDSA, KeyState::Retired, &a)
        ]),
        Err(JwtError::DuplicateKid)
    ));
    let set = KeySet::new(vec![
        key(SigningAlg::EdDSA, KeyState::Retired, &b),
        key(SigningAlg::MlDsa65, KeyState::Next, &m),
        key(SigningAlg::EdDSA, KeyState::Active, &a),
    ])
    .unwrap();
    assert!(set.require_active([SigningAlg::EdDSA]).is_ok());
    assert!(matches!(
        set.require_active([SigningAlg::EdDSA, SigningAlg::MlDsa65]),
        Err(JwtError::NoActiveKey(SigningAlg::MlDsa65))
    ));
    let jwks: Value = serde_json::from_str(&set.jwks_json().unwrap()).unwrap();
    let keys = jwks["keys"].as_array().unwrap();
    // Active first, then next, then retired; no state, no private member.
    let kids: Vec<&str> = keys.iter().map(|k| k["kid"].as_str().unwrap()).collect();
    let status = set.status();
    let kid_of = |s: KeyState| status.iter().find(|x| x.2 == s).unwrap().0.0.clone();
    assert_eq!(
        kids,
        [
            kid_of(KeyState::Active),
            kid_of(KeyState::Next),
            kid_of(KeyState::Retired)
        ]
    );
    let text = set.jwks_json().unwrap();
    for word in ["\"d\"", "priv", "state", "active", "retired"] {
        assert!(!text.contains(word), "{word}");
    }
    assert!(jwks_served_on(false, false));
    assert!(!jwks_served_on(true, false));
    assert!(jwks_served_on(true, true));
    // The lookup API follows the same rule (JT-01): TLS always, plaintext only insecure.
    assert!(crate::lookup::lookup_served_on(false, false));
    assert!(!crate::lookup::lookup_served_on(true, false));
    assert!(crate::lookup::lookup_served_on(true, true));
}

// --- issuance ----------------------------------------------------------------------

const DUAL: &str = "ES384+ML-DSA-65";
fn ec_der() -> Vec<u8> {
    aws_lc_rs::signature::EcdsaKeyPair::generate_pkcs8(
        &aws_lc_rs::signature::ECDSA_P384_SHA384_FIXED_SIGNING,
        &aws_lc_rs::rand::SystemRandom::new(),
    )
    .unwrap()
    .as_ref()
    .to_vec()
}
fn keyset_both() -> KeySet {
    KeySet::new(vec![
        key(SigningAlg::EdDSA, KeyState::Active, &rfc8037_pkcs8()),
        key(SigningAlg::MlDsa65, KeyState::Active, &ml_der()),
        key(SigningAlg::Es384, KeyState::Active, &ec_der()),
    ])
    .unwrap()
}

#[test]
fn issue_round_trip_both_algorithms() {
    let keys = keyset_both();
    for alg in ["EdDSA", "ML-DSA-65"] {
        let app = wiki(alg);
        let a = build_assertion(&keys, ISS, &sid_key(), &app, &session(1), NOW).unwrap();
        // Header exactly as §2.
        let kid = &keys.active(app.algorithm).unwrap().kid.0;
        assert_eq!(
            decode_part(&a.compact, 0),
            format!(r#"{{"typ":"abalone-assertion+jwt","alg":"{alg}","kid":"{kid}"}}"#)
        );
        // Payload member order: fixed claims, then mapped claims in configuration order.
        let payload = decode_part(&a.compact, 1);
        let order: Vec<usize> = [
            "\"ver\"",
            "\"iss\"",
            "\"aud\"",
            "\"sub\"",
            "\"idp\"",
            "\"kind\"",
            "\"sid\"",
            "\"iat\"",
            "\"nbf\"",
            "\"exp\"",
            "\"jti\"",
            "\"auth_time\"",
            "\"email\"",
            "\"roles\"",
        ]
        .iter()
        .map(|m| payload.find(m).unwrap())
        .collect();
        assert!(order.windows(2).all(|w| w[0] < w[1]), "{payload}");
        let id = verifier_for(&keys, &app)
            .verify(&[a.compact.as_bytes()], NOW.0)
            .unwrap();
        assert_eq!(id.sub, derive_subject(&idp()).0);
        assert_eq!(id.sid, a.sid);
        assert_eq!(
            id.sid,
            derive_sid(&sid_key(), &SessionDigest([1; 32]), &app.audience)
        );
        assert_eq!(id.exp, NOW.0 + 60);
        assert_eq!(id.iat, NOW.0);
        assert_eq!(id.auth_time, NOW.0 - 3600);
        assert_eq!(id.jti.len(), 22);
        assert_eq!(id.claims["email"], "ada@example.com");
        assert_eq!(
            id.claims["roles"],
            json!(["editor", "reader"]),
            "deduplicated, sorted"
        );
        let size = HEADER_LINE_PREFIX.len() + a.compact.len();
        match alg {
            "EdDSA" => assert!(size < 1000, "{size}"),
            _ => assert!((5000..6000).contains(&size), "{size}"),
        }
    }
}

#[test]
fn token_for_a_refused_at_b() {
    let keys = keyset_both();
    let a = wiki("EdDSA");
    let mut b = wiki("EdDSA");
    b.audience = "https://mcp.example.com".into();
    let t = build_assertion(&keys, ISS, &sid_key(), &a, &session(1), NOW).unwrap();
    assert_eq!(
        verifier_for(&keys, &b).verify(&[t.compact.as_bytes()], NOW.0),
        Err(VerifyError::Audience)
    );
    // An EdDSA token at an ML-DSA application.
    let ml = wiki("ML-DSA-65");
    let v = Verifier::new(VerifierConfig::new(
        ISS,
        ml.audience.as_str(),
        Algorithm::MlDsa65,
        KeySource::Pinned(keys.public_jwks_for(SigningAlg::MlDsa65).unwrap()),
    ))
    .unwrap();
    assert_eq!(
        v.verify(&[t.compact.as_bytes()], NOW.0),
        Err(VerifyError::UnknownKid)
    );
}

#[test]
fn claim_mapping_rules() {
    let s = session(1);
    let roles = BTreeMap::from([("staff".to_owned(), "reader".to_owned())]);
    let mapping = |v: Value| -> Vec<abalone_core::config::ClaimMapping> {
        serde_json::from_value(v).unwrap()
    };
    // Type mismatch is absence, not coercion.
    let m = mapping(json!([
        {"name": "e", "from": "id_token:email", "type": "integer"},
        {"name": "g", "from": "id_token:groups", "type": "string", "max_length": 10},
        {"name": "n", "from": "userinfo:name", "type": "string", "max_length": 64},
        {"name": "c", "from": "const", "value": ["x", "y"], "type": "string_array", "max_items": 2, "max_item_length": 1},
        {"name": "flag", "from": "const", "value": true, "type": "bool"},
        {"name": "r", "from": "roles", "type": "string_array", "max_items": 4, "max_item_length": 16},
    ]));
    let out = map_claims(&m, &roles, &s, Enforcement::Assertion).unwrap();
    let names: Vec<&str> = out.values.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, ["n", "c", "flag", "r"]);
    assert_eq!(out.values[3].1, json!(["reader"]));
    // Oversize: omit records the name; reject fails; required fails when absent.
    let m = mapping(json!([
        {"name": "e", "from": "id_token:email", "type": "string", "max_length": 3},
        {"name": "g", "from": "id_token:groups", "type": "string_array", "max_items": 2, "max_item_length": 64},
    ]));
    let out = map_claims(&m, &roles, &s, Enforcement::Assertion).unwrap();
    assert!(out.values.is_empty());
    assert_eq!(out.omitted, ["e", "g"]);
    let m = mapping(json!([
        {"name": "e", "from": "id_token:email", "type": "string", "max_length": 3, "on_oversize": "reject"},
    ]));
    assert!(matches!(
        map_claims(&m, &roles, &s, Enforcement::Assertion),
        Err(JwtError::ClaimRejected(n)) if n == "e"
    ));
    assert!(
        map_claims(&m, &roles, &s, Enforcement::Lookup)
            .unwrap()
            .values
            .is_empty()
    );
    let m = mapping(json!([
        {"name": "x", "from": "id_token:missing", "type": "string", "max_length": 3, "required": true},
    ]));
    assert!(matches!(
        map_claims(&m, &roles, &s, Enforcement::Assertion),
        Err(JwtError::RequiredClaimMissing(n)) if n == "x"
    ));
    // No mapped role: absent.
    let m = mapping(json!([
        {"name": "r", "from": "roles", "type": "string_array", "max_items": 4, "max_item_length": 16, "required": true},
    ]));
    assert!(matches!(
        map_claims(&m, &BTreeMap::new(), &s, Enforcement::Assertion),
        Err(JwtError::RequiredClaimMissing(_))
    ));
}

#[test]
fn token_cache_reuse_and_reissue() {
    let keys = Arc::new(keyset_both());
    let issuer = TokenIssuer::new(keys, ISS, sid_key());
    let app = wiki("EdDSA");
    let s = session(1);
    let first = issuer.issue(&app, &s, NOW).unwrap();
    // More than half the lifetime (60 s) remains: same token.
    let again = issuer.issue(&app, &s, UnixTime(NOW.0 + 29)).unwrap();
    assert_eq!(again.jti, first.jti);
    // Exactly half remains: reissued, and the new one has its full lifetime.
    let fresh = issuer.issue(&app, &s, UnixTime(NOW.0 + 30)).unwrap();
    assert_ne!(fresh.jti, first.jti);
    assert_eq!(fresh.exp, UnixTime(NOW.0 + 90));
    // One token per application.
    let mut other = wiki("EdDSA");
    other.audience = "https://mcp.example.com".into();
    let o = issuer.issue(&other, &s, UnixTime(NOW.0 + 31)).unwrap();
    assert_ne!(o.sid, fresh.sid);
    assert_eq!(
        issuer.issue(&app, &s, UnixTime(NOW.0 + 31)).unwrap().jti,
        fresh.jti
    );
    // A clock going backwards never reuses a token "from the future".
    let back = issuer.issue(&app, &s, UnixTime(NOW.0 + 1)).unwrap();
    assert_ne!(back.jti, fresh.jti);
    // forget drops every application's token of that session.
    issuer.forget(&s.central);
    assert_eq!(issuer.cached_sessions(), 0);
    assert_ne!(
        issuer.issue(&app, &s, UnixTime(NOW.0 + 2)).unwrap().jti,
        back.jti
    );
}

#[test]
fn token_cache_bounded() {
    let issuer = TokenIssuer::new(Arc::new(keyset_both()), ISS, sid_key()).with_cache_sessions(3);
    let app = wiki("EdDSA");
    for i in 0..10 {
        issuer.issue(&app, &session(i), NOW).unwrap();
        assert!(issuer.cached_sessions() <= 3);
    }
}

// --- size budget -------------------------------------------------------------------

const IDP_ISS: &str = "https://logto.example.com/oidc";

fn inputs<'a>(
    idp_issuers: &'a [&'a str],
    max_subject: u32,
    nesting_depth: u32,
) -> BudgetInputs<'a> {
    BudgetInputs {
        issuer: ISS,
        idp_issuers,
        max_subject,
        nesting_depth,
    }
}

/// `wiki` with eight distinct 32-byte role values: the largest `roles` claim its limits
/// allow.
fn wiki_8_roles(alg: &str, value: impl Fn(u8) -> String) -> Application {
    let mut app = wiki(alg);
    app.roles = (0..8u8).map(|i| (format!("g{i}"), value(i))).collect();
    app
}

#[test]
fn size_budget_bounds_the_real_worst_case() {
    let keys = keyset_both();
    // The worst strings that pass `check_provider_strings`: every byte escapes to two.
    let nasty = |n: usize| "\"".repeat(n);
    let long_iss = format!("https://{}.example.com", "a".repeat(40));
    for alg in ["EdDSA", "ML-DSA-65", DUAL] {
        let mut app = wiki_8_roles(alg, |i| {
            format!("{}{}", "\\".repeat(31), char::from(b'a' + i))
        });
        app.max_assertion_bytes = serde_json::from_value(json!("64KiB")).unwrap();
        let mut s = session(1);
        s.principal.idp = ProviderIdentity {
            iss: long_iss.clone(),
            sub: nasty(64),
        };
        s.claims.id_token.insert("email".into(), json!(nasty(254)));
        s.groups = (0..8).map(|i| format!("g{i}")).collect();
        s.auth_time = UnixTime(u64::MAX - 2000);
        check_provider_strings(std::slice::from_ref(&app), &s.principal.idp, &s.claims).unwrap();
        let t =
            build_assertion(&keys, ISS, &sid_key(), &app, &s, UnixTime(u64::MAX - 1000)).unwrap();
        let actual = u64::try_from(HEADER_LINE_PREFIX.len() + t.compact.len()).unwrap();
        let issuers = [IDP_ISS, long_iss.as_str()];
        let worst = worst_case_header_bytes(&app, &inputs(&issuers, 64, 0)).unwrap();
        assert!(actual <= worst, "{alg}: actual {actual} > worst {worst}");
        // Tight: the only slack is `kind` (`"user"` against the reserved `"delegated"`).
        assert!(worst - actual < 10, "{alg}: actual {actual}, worst {worst}");
    }
}

/// identity-jwt.md §9: 2 bytes per provider byte, `idp.iss` exact, roles exact.
#[test]
fn size_budget_validation_and_runtime() {
    let keys = keyset_both();
    let plain = |alg: &str| {
        app(json!({"id": "plain", "audience": "https://wiki.example.com", "algorithm": alg}))
    };
    let issuers = [IDP_ISS];
    let default = inputs(&issuers, 255, 0);
    let ed_plain = check_budget(&plain("EdDSA"), &default).unwrap();
    let ml_plain = check_budget(&plain("ML-DSA-65"), &default).unwrap();
    // E-mail and eight 32-byte roles: the largest the `wiki` limits allow.
    let role = |i: u8| format!("{}{}", "r".repeat(31), char::from(b'a' + i));
    let ed = wiki_8_roles("EdDSA", role);
    let ml = wiki_8_roles("ML-DSA-65", role);
    let ed_wiki = check_budget(&ed, &default).unwrap();
    let ml_wiki = worst_case_header_bytes(&ml, &default).unwrap();
    // The `wiki` application as configured (two distinct role values).
    let ml_wiki_real = worst_case_header_bytes(&wiki("ML-DSA-65"), &default).unwrap();
    eprintln!(
        "budget: EdDSA plain {ed_plain}, ML-DSA plain {ml_plain}, EdDSA email+8 roles \
         {ed_wiki}, ML-DSA email+8 roles {ml_wiki}, ML-DSA wiki as configured {ml_wiki_real}"
    );
    // Every case fits the 7,680-byte default.
    assert!(ml_wiki <= 7680, "{ml_wiki}");
    check_budget(&ml, &default).unwrap();
    // The refusal gives the computed figure.
    let mut ml = ml;
    ml.max_assertion_bytes = serde_json::from_value(json!("6KiB")).unwrap();
    let err = check_budget(&ml, &default).unwrap_err();
    assert!(matches!(err, JwtError::OverBudget { worst, limit: 6144 } if worst == ml_wiki));
    assert!(err.to_string().contains(&ml_wiki.to_string()), "{err}");
    // `idp.iss` counts at the longest configured issuer, exactly.
    let long = format!("https://{}.example.com", "a".repeat(100));
    let two = [IDP_ISS, long.as_str()];
    let delta = worst_case_header_bytes(&ed, &inputs(&two, 255, 0)).unwrap()
        - worst_case_header_bytes(&ed, &default).unwrap();
    let grow = u64::try_from(long.len() - IDP_ISS.len()).unwrap() * 4;
    assert!((grow / 3..=grow / 3 + 2).contains(&delta), "{delta}");
    // Nesting adds the chain.
    assert!(
        worst_case_header_bytes(&ed, &inputs(&issuers, 255, 2)).unwrap()
            > worst_case_header_bytes(&ed, &default).unwrap()
    );
    // Runtime: a token over the budget is not sent.
    let mut small = wiki("ML-DSA-65");
    small.max_assertion_bytes = serde_json::from_value(json!("5KiB")).unwrap();
    assert!(matches!(
        build_assertion(&keys, ISS, &sid_key(), &small, &session(1), NOW),
        Err(JwtError::Oversize)
    ));
    assert_eq!(
        [b64_len(0), b64_len(1), b64_len(2), b64_len(3), b64_len(4)],
        [0, 2, 3, 4, 6]
    );
}

// --- the decoded examples of identity-jwt.md §12 -----------------------------------

#[test]
fn contract_examples_verify() {
    let ed = key(SigningAlg::EdDSA, KeyState::Active, &rfc8037_pkcs8());
    let ml = key(SigningAlg::MlDsa65, KeyState::Active, &ml_der());
    let example_12_1 = r#"{"ver":1,"iss":"https://auth.example.com","aud":"https://wiki.example.com","sub":"u1.3q2-Hn7XtQGZp0kL4Bz8yVm9cW1aR6sJdPfO5uEiTgA","idp":{"iss":"https://logto.example.com/oidc","sub":"x7k2m9p4q1"},"kind":"user","sid":"s1.Lm0QwYz4Fq2cVb8nR1tKj7HdS5pXg3aUeO9iW6yZrCo","iat":1797076800,"nbf":1797076800,"exp":1797076860,"jti":"bS3d9QfK2mXc7vLp1rTw0A","auth_time":1797073200,"email":"ada@example.com","roles":["editor","reader"]}"#;
    let example_12_2 = r#"{"ver":1,"iss":"https://auth.example.com","aud":"https://mcp.example.com","sub":"u1.Yc8Wq3nZp1Lk7Tx0Hb4Rm2Vf9Sd6Ga5Je3Ou8Ki1Pw","idp":{"iss":"https://accounts.google.com","sub":"107812345678901234567"},"kind":"user","sid":"s1.Pq7Rz2Xw5Kc8Vn1Ld4Hj0Bt6Gs3Fm9Ya2Ue5Oi8Nc","iat":1797076800,"nbf":1797076800,"exp":1797076860,"jti":"Hk9Pq2Lm5Xn8Rz1Vt4Wb7g","auth_time":1797073200,"chain":["https://edge.example.com"],"email":"ada@example.com","name":"Ada Lovelace"}"#;
    let sign = |k: &LoadedKey, payload: &str| {
        let header = format!(
            r#"{{"typ":"abalone-assertion+jwt","alg":"{}","kid":"{}"}}"#,
            k.alg.jose_name(),
            k.kid.0
        );
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header),
            URL_SAFE_NO_PAD.encode(payload)
        );
        let sig = URL_SAFE_NO_PAD.encode(k.sign(input.as_bytes()).unwrap());
        format!("{input}.{sig}")
    };
    // §12.1: the Ed25519 example, with the RFC 8037 key whose kid the example shows.
    assert_eq!(ed.kid.0, RFC8037_KID);
    let t = sign(&ed, example_12_1);
    let v = Verifier::new(VerifierConfig::new(
        ISS,
        "https://wiki.example.com",
        Algorithm::EdDsa,
        KeySource::Pinned(vec![abalone_verify::PublicJwk(
            ed.public_jwk_json().unwrap(),
        )]),
    ))
    .unwrap();
    let id = v.verify(&[t.as_bytes()], NOW.0).unwrap();
    assert_eq!(id.idp_sub, "x7k2m9p4q1");
    assert_eq!(id.claims.len(), 2);
    // 784 bytes (the contract said "about 640" before this test measured it).
    assert!((750..820).contains(&t.len()), "{}", t.len());
    // §12.2: ML-DSA, through one outer deployment.
    let t = sign(&ml, example_12_2);
    let mut cfg = VerifierConfig::new(
        ISS,
        "https://mcp.example.com",
        Algorithm::MlDsa65,
        KeySource::Pinned(vec![abalone_verify::PublicJwk(
            ml.public_jwk_json().unwrap(),
        )]),
    );
    assert_eq!(
        Verifier::new(cfg.clone())
            .unwrap()
            .verify(&[t.as_bytes()], NOW.0),
        Err(VerifyError::Chain)
    );
    cfg.max_chain = Some(2);
    let id = Verifier::new(cfg)
        .unwrap()
        .verify(&[t.as_bytes()], NOW.0)
        .unwrap();
    assert_eq!(id.chain, ["https://edge.example.com"]);
    // "about 5 KB".
    assert!((5000..5500).contains(&t.len()), "{}", t.len());
}

// --- rotation across replicas (identity-jwt.md §8.4) -------------------------------

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

/// A replica: its key configuration, issuer and JWKS.
fn replica(keys: &[(&[u8], KeyState)]) -> TokenIssuer {
    let set = KeySet::new(
        keys.iter()
            .map(|(der, state)| key(SigningAlg::EdDSA, *state, der))
            .collect(),
    )
    .unwrap();
    TokenIssuer::new(Arc::new(set), ISS, sid_key())
}

struct Jwks(Mutex<String>);

impl abalone_verify::JwksFetcher for Jwks {
    fn fetch(&self, _url: &str) -> impl Future<Output = Result<JwksDocument, VerifyError>> + Send {
        let body = self.0.lock().unwrap().clone().into_bytes();
        async move {
            Ok(JwksDocument {
                body,
                max_age: Some(Duration::from_secs(300)),
                age: Duration::ZERO,
                no_store: false,
            })
        }
    }
}

#[test]
fn rotation_across_replicas() {
    let (k1, k2) = (ed_der(), ed_der());
    let app = wiki("EdDSA");
    let s = session(1);
    let fetcher = Jwks(Mutex::new(String::new()));
    let v = Verifier::new(VerifierConfig::new(
        ISS,
        app.audience.as_str(),
        Algorithm::EdDsa,
        KeySource::Jwks {
            url: "https://auth.example.com/.abalone/jwks.json".into(),
        },
    ))
    .unwrap();
    let mut t = NOW.0;
    let check_all = |replicas: &[&TokenIssuer], jwks_from: &TokenIssuer, t: u64| {
        *fetcher.0.lock().unwrap() = jwks_from.keys().jwks_json().unwrap();
        for r in replicas {
            r.forget(&s.central);
            let a = r.issue(&app, &s, UnixTime(t)).unwrap();
            block_on(v.verify_with(&fetcher, &[a.compact.as_bytes()], t))
                .unwrap_or_else(|e| panic!("token of a replica refused at {t}: {e}"));
        }
    };
    // Steady state: k1 active everywhere.
    let old = replica(&[(&k1, KeyState::Active)]);
    check_all(&[&old], &old, t);
    // Step 1 rolling out: k2 added as next. Old and new replicas both sign with k1.
    let step1 = replica(&[(&k1, KeyState::Active), (&k2, KeyState::Next)]);
    t += 60;
    check_all(&[&old, &step1], &old, t);
    t += 900; // wait at least 15 minutes; the verifier's JWKS now comes from step 1
    check_all(&[&old, &step1], &step1, t);
    // Step 2 rolling out: k2 active, k1 retired. Replicas of steps 1 and 2 coexist and the
    // JWKS of either covers both keys.
    let step2 = replica(&[(&k2, KeyState::Active), (&k1, KeyState::Retired)]);
    t += 60;
    check_all(&[&step1, &step2], &step1, t);
    t += 300;
    check_all(&[&step1, &step2], &step2, t);
    // Step 3: k1 removed after the waiting time; only k2 signs and is published.
    let step3 = replica(&[(&k2, KeyState::Active)]);
    t += 900;
    check_all(&[&step2, &step3], &step3, t);
}

#[test]
fn emergency_rotation() {
    let (compromised, fresh) = (ed_der(), ed_der());
    let app = wiki("EdDSA");
    let s = session(1);
    let before = replica(&[(&compromised, KeyState::Active)]);
    let after = replica(&[(&fresh, KeyState::Active)]);
    let fetcher = Jwks(Mutex::new(before.keys().jwks_json().unwrap()));
    let v = Verifier::new(VerifierConfig::new(
        ISS,
        app.audience.as_str(),
        Algorithm::EdDsa,
        KeySource::Jwks {
            url: "https://auth.example.com/.abalone/jwks.json".into(),
        },
    ))
    .unwrap();
    // A token forged with the stolen key, cached as verified.
    let forged = before.issue(&app, &s, NOW).unwrap();
    assert!(block_on(v.verify_with(&fetcher, &[forged.compact.as_bytes()], NOW.0)).is_ok());
    // The compromised key is deleted (not retired) and the new key published.
    *fetcher.0.lock().unwrap() = after.keys().jwks_json().unwrap();
    let t = NOW.0 + 31;
    let new_token = after.issue(&app, &s, UnixTime(t)).unwrap();
    // The first token under the new kid triggers the refetch …
    assert!(block_on(v.verify_with(&fetcher, &[new_token.compact.as_bytes()], t)).is_ok());
    // … which drops the cached verification of the forged token.
    assert_eq!(
        v.verify(&[forged.compact.as_bytes()], t),
        Err(VerifyError::UnknownKid)
    );
}

// --- lookup API --------------------------------------------------------------------

#[derive(Default)]
struct Backend {
    sessions: Mutex<BTreeMap<(String, String), Option<LookupSession>>>,
    picture: Mutex<Option<Result<Option<Vec<u8>>, PictureError>>>,
    down: Mutex<bool>,
}

impl LookupBackend for Backend {
    fn session(
        &self,
        sid: &str,
        audience: &str,
        _now: UnixTime,
    ) -> impl Future<Output = Result<Option<LookupSession>, StoreUnavailable>> + Send {
        let r = if *self.down.lock().unwrap() {
            Err(StoreUnavailable)
        } else {
            Ok(self
                .sessions
                .lock()
                .unwrap()
                .get(&(sid.to_owned(), audience.to_owned()))
                .cloned()
                .flatten())
        };
        async move { r }
    }

    fn picture(
        &self,
        _session: &LookupSession,
        _now: UnixTime,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, PictureError>> + Send {
        let r = self.picture.lock().unwrap().clone().unwrap_or(Ok(None));
        async move { r }
    }
}

struct LookupFixture {
    service: LookupService<Backend>,
    issuer: TokenIssuer,
    apps: Vec<Application>,
    mono: Instant,
}

impl LookupFixture {
    fn new(apps: Vec<Application>) -> Self {
        let keys = Arc::new(keyset_both());
        let mono = Instant::now();
        let service = LookupService::new(ISS, &apps, &keys, 1, Backend::default(), mono).unwrap();
        let issuer = TokenIssuer::new(keys, ISS, sid_key()).with_cache_sessions(0);
        Self {
            service,
            issuer,
            apps,
            mono,
        }
    }

    fn token(&self, app: usize, s: &SessionView) -> Assertion {
        let a = self.issuer.issue(&self.apps[app], s, NOW).unwrap();
        self.service.backend().sessions.lock().unwrap().insert(
            (a.sid.clone(), self.apps[app].audience.clone()),
            Some(LookupSession {
                view: s.clone(),
                has_picture: true,
            }),
        );
        a
    }

    fn call(&self, path: &str, auth: &[&[u8]], channel: Channel<'_>, now: u64) -> LookupResponse {
        let req = LookupRequest {
            method: "GET",
            path,
            authorization: auth,
            channel,
        };
        block_on(self.service.handle(&req, UnixTime(now), self.mono))
    }

    fn get(&self, token: &str) -> LookupResponse {
        let auth = abalone_verify::lookup_authorization(token.as_bytes());
        self.call(IDENTITY_PATH, &[&auth], Channel::Plain, NOW.0)
    }
}

fn error_code(r: &LookupResponse) -> String {
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    v["error"].as_str().unwrap().to_owned()
}

fn mcp() -> Application {
    app(json!({
        "id": "mcp", "audience": "https://mcp.example.com", "algorithm": "ML-DSA-65",
        "lookup": {"enabled": false},
    }))
}

#[test]
fn lookup_identity() {
    let f = LookupFixture::new(vec![wiki("EdDSA"), mcp()]);
    let a = f.token(0, &session(1));
    let r = f.get(&a.compact);
    assert_eq!(r.status, 200);
    assert!(
        r.headers
            .contains(&("cache-control", "private, no-store".to_owned()))
    );
    let body = String::from_utf8(r.body).unwrap();
    assert!(
        body.starts_with(r#"{"ver":1,"aud":"https://wiki.example.com","sub":"u1."#),
        "{body}"
    );
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["sid"], a.sid.as_str());
    assert_eq!(v["session_expires_at"], NOW.0 + 86_400);
    assert_eq!(v["picture"], true);
    // Exactly the lookup claims of this audience; not the JWT's `roles`.
    assert_eq!(
        v["claims"],
        json!({"email": "ada@example.com", "name": "Ada Lovelace",
               "groups": ["staff", "wiki-editors", "everyone"]})
    );
}

#[test]
fn lookup_refusals() {
    let f = LookupFixture::new(vec![wiki("EdDSA"), mcp()]);
    let a = f.token(0, &session(1));
    let auth = format!("Bearer {}", a.compact);
    // Authentication.
    for bad in [
        String::new(),
        a.compact.clone(),
        format!("Basic {}", a.compact),
        format!("Bearer  {}", a.compact),
        format!("Bearer {}x", a.compact),
        "Bearer x.y.z".to_owned(),
    ] {
        let r = f.call(IDENTITY_PATH, &[bad.as_bytes()], Channel::Plain, NOW.0);
        assert_eq!(
            (r.status, error_code(&r).as_str()),
            (401, "invalid_token"),
            "{bad:.30}"
        );
        assert!(r.headers.iter().any(|h| h.0 == "www-authenticate"));
    }
    let r = f.call(IDENTITY_PATH, &[], Channel::Plain, NOW.0);
    assert_eq!(r.status, 401);
    let r = f.call(
        IDENTITY_PATH,
        &[auth.as_bytes(), auth.as_bytes()],
        Channel::Plain,
        NOW.0,
    );
    assert_eq!(r.status, 401);
    // `bearer` scheme is case-insensitive.
    let lower = format!("bearer {}", a.compact);
    assert_eq!(
        f.call(IDENTITY_PATH, &[lower.as_bytes()], Channel::Plain, NOW.0)
            .status,
        200
    );
    // Zero leeway on exp: at exp the token is refused, unlike at applications.
    let r = f.call(
        IDENTITY_PATH,
        &[auth.as_bytes()],
        Channel::Plain,
        NOW.0 + 60,
    );
    assert_eq!(error_code(&r), "invalid_token");
    // A token for an audience without lookup.
    let m = f.token(1, &session(1));
    assert_eq!(error_code(&f.get(&m.compact)), "lookup_disabled");
    // A token signed by another deployment's key.
    let stranger_keys = KeySet::new(vec![key(SigningAlg::EdDSA, KeyState::Active, &ed_der())]);
    let stranger = TokenIssuer::new(Arc::new(stranger_keys.unwrap()), ISS, sid_key());
    let t = stranger.issue(&f.apps[0], &session(1), NOW).unwrap();
    assert_eq!(error_code(&f.get(&t.compact)), "invalid_token");
    // Revocation: the session behind the sid is gone.
    f.service.backend().sessions.lock().unwrap().clear();
    assert_eq!(error_code(&f.get(&a.compact)), "session_ended");
    // Store down.
    *f.service.backend().down.lock().unwrap() = true;
    assert_eq!(f.get(&a.compact).status, 503);
    // Paths and methods.
    assert_eq!(
        f.call("/v1/other", &[auth.as_bytes()], Channel::Plain, NOW.0)
            .status,
        404
    );
    let req = LookupRequest {
        method: "POST",
        path: IDENTITY_PATH,
        authorization: &[auth.as_bytes()],
        channel: Channel::Plain,
    };
    assert_eq!(block_on(f.service.handle(&req, NOW, f.mono)).status, 405);
}

#[test]
fn lookup_sid_mapping_must_match() {
    let f = LookupFixture::new(vec![wiki("EdDSA")]);
    let a = f.token(0, &session(1));
    // The sidmap points at a session of another user: refused.
    let mut other = session(2);
    other.principal.idp.sub = "someone-else".into();
    f.service.backend().sessions.lock().unwrap().insert(
        (a.sid.clone(), f.apps[0].audience.clone()),
        Some(LookupSession {
            view: other,
            has_picture: false,
        }),
    );
    assert_eq!(error_code(&f.get(&a.compact)), "session_ended");
    // Absolute expiry passed.
    let mut expired = session(1);
    expired.absolute_expiry = NOW;
    f.service.backend().sessions.lock().unwrap().insert(
        (a.sid.clone(), f.apps[0].audience.clone()),
        Some(LookupSession {
            view: expired,
            has_picture: false,
        }),
    );
    assert_eq!(error_code(&f.get(&a.compact)), "session_ended");
}

#[test]
fn lookup_mtls() {
    let mut w = wiki("EdDSA");
    w.lookup.require_mtls = true;
    w.lookup.client_cert_subjects = vec!["wiki.apps.svc".into(), "spiffe://apps/wiki".into()];
    let f = LookupFixture::new(vec![w]);
    let a = f.token(0, &session(1));
    let auth = format!("Bearer {}", a.compact);
    let call = |c| f.call(IDENTITY_PATH, &[auth.as_bytes()], c, NOW.0);
    assert_eq!(error_code(&call(Channel::Plain)), "mtls_required");
    assert_eq!(
        error_code(&call(Channel::Tls { client_sans: &[] })),
        "mtls_required"
    );
    use abalone_core::san::San;
    let wrong = [San::Dns("mcp.apps.svc".to_owned())];
    assert_eq!(
        error_code(&call(Channel::Tls {
            client_sans: &wrong
        })),
        "mtls_required"
    );
    // A SAN matches only an entry of its own type (wave C review, CX-RT-01): the DNS
    // name entry is not satisfied by a URI SAN with the same text, nor the URI entry by
    // a DNS SAN.
    let crossed = [
        San::Uri("wiki.apps.svc".to_owned()),
        San::Dns("spiffe://apps/wiki".to_owned()),
    ];
    for san in &crossed {
        assert_eq!(
            error_code(&call(Channel::Tls {
                client_sans: std::slice::from_ref(san)
            })),
            "mtls_required",
            "{san:?}"
        );
    }
    let right = [
        [
            San::Dns("other".to_owned()),
            San::Dns("wiki.apps.svc".to_owned()),
        ],
        [
            San::Dns("other".to_owned()),
            San::Uri("spiffe://apps/wiki".to_owned()),
        ],
    ];
    for sans in &right {
        assert_eq!(call(Channel::Tls { client_sans: sans }).status, 200);
    }
}

#[test]
fn lookup_rate_limits() {
    // Per sid: 10 per minute.
    let f = LookupFixture::new(vec![wiki("EdDSA")]);
    let mut w = wiki("EdDSA");
    w.lookup.rate_limit_per_second = 1000;
    let g = LookupFixture::new(vec![w]);
    let a = g.token(0, &session(1));
    for _ in 0..10 {
        assert_eq!(g.get(&a.compact).status, 200);
    }
    let r = g.get(&a.compact);
    assert_eq!((r.status, error_code(&r).as_str()), (429, "rate_limited"));
    let retry: u64 = r
        .headers
        .iter()
        .find(|h| h.0 == "retry-after")
        .unwrap()
        .1
        .parse()
        .unwrap();
    assert!((1..=7).contains(&retry), "{retry}");
    // Another sid is not affected.
    let b = g.token(0, &session(2));
    assert_eq!(g.get(&b.compact).status, 200);
    // Per application: 4/s with burst 8, across sids.
    let mut statuses = Vec::new();
    for i in 0..12 {
        let t = f.token(0, &session(10 + i));
        statuses.push(f.get(&t.compact).status);
    }
    assert_eq!(
        statuses.iter().filter(|s| **s == 200).count(),
        8,
        "{statuses:?}"
    );
    assert!(statuses[8..].iter().all(|s| *s == 429));
}

#[test]
fn lookup_picture() {
    let f = LookupFixture::new(vec![wiki("EdDSA"), mcp()]);
    let a = f.token(0, &session(1));
    let auth = format!("Bearer {}", a.compact);
    let get = || f.call(PICTURE_PATH, &[auth.as_bytes()], Channel::Plain, NOW.0);
    // No picture.
    assert_eq!(error_code(&get()), "no_picture");
    // A PNG.
    let png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
    *f.service.backend().picture.lock().unwrap() = Some(Ok(Some(png.clone())));
    let r = get();
    assert_eq!(r.status, 200);
    assert_eq!(r.body, png);
    for h in [
        ("content-type", "image/png"),
        ("cache-control", "private, max-age=3600"),
        ("content-security-policy", "default-src 'none'"),
        ("x-content-type-options", "nosniff"),
    ] {
        assert!(r.headers.contains(&(h.0, h.1.to_owned())), "{h:?}");
    }
    // HTML or SVG claiming to be an image: refused by magic bytes.
    for bad in [&b"<svg xmlns=..."[..], b"<html>", b""] {
        *f.service.backend().picture.lock().unwrap() = Some(Ok(Some(bad.to_vec())));
        assert_eq!(error_code(&get()), "no_picture");
    }
    // Too large.
    let mut big = png.clone();
    big.resize(256 * 1024 + 1, 0);
    *f.service.backend().picture.lock().unwrap() = Some(Ok(Some(big)));
    assert_eq!(error_code(&get()), "no_picture");
    *f.service.backend().picture.lock().unwrap() = Some(Err(PictureError::Provider));
    assert_eq!(
        (get().status, error_code(&get()).as_str()),
        (502, "provider_unavailable")
    );
    assert_eq!(sniff_picture(b"GIF89a.."), Some("image/gif"));
    assert_eq!(sniff_picture(b"RIFF\0\0\0\0WEBPVP8 "), Some("image/webp"));
    assert_eq!(sniff_picture(b"\xff\xd8\xff\xe0"), Some("image/jpeg"));
    // Application without `lookup.picture`.
    let mut w = wiki("EdDSA");
    w.lookup.picture = false;
    let g = LookupFixture::new(vec![w]);
    let t = g.token(0, &session(1));
    let auth = format!("Bearer {}", t.compact);
    let r = g.call(PICTURE_PATH, &[auth.as_bytes()], Channel::Plain, NOW.0);
    assert_eq!(error_code(&r), "no_picture");
    let r = g.get(&t.compact);
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["picture"], false);
}

#[test]
fn identity_debug_hides_claims() {
    let keys = keyset_both();
    let app = wiki("EdDSA");
    let a = build_assertion(&keys, ISS, &sid_key(), &app, &session(1), NOW).unwrap();
    assert!(!format!("{a:?}").contains(&a.compact));
    let id: Identity = verifier_for(&keys, &app)
        .verify(&[a.compact.as_bytes()], NOW.0)
        .unwrap();
    assert!(!format!("{id:?}").contains("ada@"));
}

// --- provider strings (identity-jwt.md §9) -----------------------------------------

#[test]
fn provider_strings_with_control_characters_are_refused() {
    let apps = [wiki("EdDSA")];
    let clean = session(1);
    check_provider_strings(&apps, &clean.principal.idp, &clean.claims).unwrap();
    for c in [
        '\u{0}', '\u{1}', '\n', '\u{1f}', '\u{7f}', '\u{2028}', '\u{2029}',
    ] {
        assert!(is_refused_char(c));
        let bad = format!("ab{c}cd");
        let reject = |idp: &ProviderIdentity, claims: &ClaimData, field: &str| {
            let err = check_provider_strings(&apps, idp, claims).unwrap_err();
            assert_eq!(err.field, field);
            assert_eq!(err.reason(), "provider_string_invalid");
            // The value never reaches the error (audit-events.md §4).
            assert!(!format!("{err} {err:?}").contains("ab"), "{err:?}");
        };
        let mut idp = clean.principal.idp.clone();
        idp.sub = bad.clone();
        reject(&idp, &clean.claims, "idp.sub");
        idp = clean.principal.idp.clone();
        idp.iss = bad.clone();
        reject(&idp, &clean.claims, "idp.iss");
        // A mapped assertion claim.
        let mut claims = clean.claims.clone();
        claims.id_token.insert("email".into(), json!(bad));
        reject(&clean.principal.idp, &claims, "id_token:email");
        // A lookup-only claim, inside an array.
        claims = clean.claims.clone();
        claims.id_token.insert("groups".into(), json!(["ok", bad]));
        reject(&clean.principal.idp, &claims, "id_token:groups");
        // Nested in an object, from userinfo.
        claims = clean.claims.clone();
        claims.userinfo = Some(
            json!({"name": {"given": [bad]}})
                .as_object()
                .unwrap()
                .clone(),
        );
        reject(&clean.principal.idp, &claims, "userinfo:name");
    }
    // Allowed: other non-ASCII, `"` and `\`, which JSON escapes to two bytes.
    for c in ['\u{80}', '\u{a0}', '\u{2027}', '\u{202a}', 'é', '"', '\\'] {
        assert!(!is_refused_char(c));
    }
    let mut claims = clean.claims.clone();
    claims
        .id_token
        .insert("email".into(), json!("\"é\\\u{a0}@example.com"));
    check_provider_strings(&apps, &clean.principal.idp, &claims).unwrap();
}

#[test]
fn unmapped_provider_claims_are_not_checked() {
    // `address.formatted` legitimately holds newlines; no application emits it.
    let apps = [wiki("EdDSA")];
    let mut s = session(1);
    s.claims.id_token.insert(
        "address".into(),
        json!({"formatted": "1 Main St\nSpringfield"}),
    );
    check_provider_strings(&apps, &s.principal.idp, &s.claims).unwrap();
    // No application at all: only the identity is checked.
    check_provider_strings(&[], &s.principal.idp, &s.claims).unwrap();
    s.principal.idp.sub = "a\u{0}".into();
    assert!(check_provider_strings(&[], &s.principal.idp, &s.claims).is_err());
}

#[test]
fn dual_requires_two_distinct_valid_signatures_and_bound_types() {
    let keys = keyset_both();
    let app = wiki(DUAL);
    let verifier = verifier_for(&keys, &app);
    let issue = |a: &Application| {
        build_assertion(&keys, ISS, &sid_key(), a, &session(1), NOW)
            .unwrap()
            .compact
    };
    let token = issue(&app);
    let verify = |t: &str| verifier.verify_token(t.as_bytes(), NOW.0);
    verify(&token).unwrap();
    let doc: Value = serde_json::from_str(&token).unwrap();
    let reject = |d: &Value| assert!(verify(&d.to_string()).is_err());
    let mut reversed = doc.clone();
    reversed["signatures"].as_array_mut().unwrap().reverse();
    verify(&reversed.to_string()).unwrap();
    let other: Value = serde_json::from_str(&issue(&app)).unwrap();
    let single = wiki("ML-DSA-65");
    let compact = issue(&single);
    let legacy = verifier_for(&keys, &single);
    assert!(verify(&compact).is_err());
    assert!(verify(&issue(&wiki("EdDSA"))).is_err());
    assert!(legacy.verify_token(token.as_bytes(), NOW.0).is_err());
    let parts: Vec<_> = compact.split('.').collect();
    let mut swapped = doc.clone();
    swapped["signatures"][1] = json!({"protected":parts[0],"signature":parts[2]});
    reject(&swapped);
    for i in 0..2 {
        let mut d = doc.clone();
        d["signatures"].as_array_mut().unwrap().remove(i);
        reject(&d);
        let mut d = doc.clone();
        d["signatures"][i] = doc["signatures"][1 - i].clone();
        reject(&d);
        let mut d = doc.clone();
        d["signatures"][i] = other["signatures"][i].clone();
        reject(&d);
        let mut d = doc.clone();
        d["signatures"][i]["header"] = json!({"alg":"none"});
        reject(&d);
        let part = &doc["signatures"][i];
        let mut sig = URL_SAFE_NO_PAD
            .decode(part["signature"].as_str().unwrap())
            .unwrap();
        assert_eq!(sig.len(), if i == 0 { 96 } else { 3309 });
        sig[0] ^= 1;
        let mut d = doc.clone();
        d["signatures"][i]["signature"] = json!(URL_SAFE_NO_PAD.encode(sig));
        reject(&d);
        let stripped = format!(
            "{}.{}.{}",
            part["protected"].as_str().unwrap(),
            doc["payload"].as_str().unwrap(),
            part["signature"].as_str().unwrap()
        );
        assert!(verify(&stripped).is_err());
        assert!(legacy.verify_token(stripped.as_bytes(), NOW.0).is_err());
    }
    let mut extra = doc.clone();
    extra["signatures"]
        .as_array_mut()
        .unwrap()
        .push(doc["signatures"][0].clone());
    reject(&extra);
    assert!(verify(&token.replacen('{', r#"{"payload":"x","#, 1)).is_err());
    assert!(verify(&format!("{token},{token}")).is_err());
    let mut padded = doc.clone();
    padded["signatures"][1]["signature"] = json!(format!(
        "{}=",
        doc["signatures"][1]["signature"].as_str().unwrap()
    ));
    reject(&padded);
}

#[test]
fn dual_limits_and_lookup() {
    let f = LookupFixture::new(vec![wiki(DUAL)]);
    let token = f.token(0, &session(1)).compact;
    assert_eq!(f.get(&token).status, 200);
    let auth = abalone_verify::lookup_authorization(token.as_bytes());
    assert_eq!(
        crate::lookup::bearer_audience(&[&auth]),
        Some(wiki(DUAL).audience.clone())
    );
    let keys = keyset_both();
    let mut a = wiki(DUAL);
    let input = inputs(&[IDP_ISS], 255, 0);
    let worst = worst_case_header_bytes(&a, &input).unwrap();
    let exact = u64::try_from(HEADER_LINE_PREFIX.len() + token.len()).unwrap();
    assert!(exact <= worst && exact <= 7680);
    let issue = |a: &Application| build_assertion(&keys, ISS, &sid_key(), a, &session(1), NOW);
    for (limit, ok) in [(worst, true), (worst - 1, false)] {
        a.max_assertion_bytes = format!("{limit}B").parse().unwrap();
        assert_eq!(check_budget(&a, &input).is_ok(), ok);
    }
    for (limit, ok) in [(exact, true), (exact - 1, false)] {
        a.max_assertion_bytes = format!("{limit}B").parse().unwrap();
        assert_eq!(issue(&a).is_ok(), ok);
    }
}

#[test]
fn late_jwks_response_cannot_restore_removed_hybrid_key() {
    struct Delayed(String);

    impl abalone_verify::JwksFetcher for Delayed {
        async fn fetch(&self, _url: &str) -> Result<JwksDocument, VerifyError> {
            let mut first = true;
            std::future::poll_fn(|cx| {
                if std::mem::take(&mut first) {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                } else {
                    Poll::Ready(())
                }
            })
            .await;
            Ok(JwksDocument {
                body: self.0.as_bytes().to_vec(),
                max_age: None,
                age: Duration::ZERO,
                no_store: false,
            })
        }
    }

    let keys = keyset_both();
    let a = wiki(DUAL);
    let token = build_assertion(&keys, ISS, &sid_key(), &a, &session(1), NOW)
        .unwrap()
        .compact;
    let headers = [token.as_bytes()];
    let v = Verifier::new(VerifierConfig::new(
        ISS,
        &a.audience,
        Algorithm::Dual,
        KeySource::Jwks {
            url: "https://auth.example.com/keys".into(),
        },
    ))
    .unwrap();
    let old = Delayed(keys.jwks_json().unwrap());
    let remaining = keys.public_jwks_for(SigningAlg::Es384).unwrap();
    let new = Jwks(Mutex::new(format!(r#"{{"keys":[{}]}}"#, remaining[0].0)));
    let mut pending = pin!(v.verify_with(&old, &headers, NOW.0));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(pending.as_mut().poll(&mut cx).is_pending());

    // The next refresh completes first, after the 30-second cooldown.
    assert_eq!(
        block_on(v.verify_with(&new, &headers, NOW.0 + 30)),
        Err(VerifyError::UnknownKid)
    );
    let current = v.known_kids();
    assert_eq!(current.len(), 1);
    assert_eq!(block_on(pending), Err(VerifyError::UnknownKid));
    assert_eq!(v.known_kids(), current);
    assert_eq!(v.verify(&headers, NOW.0 + 31), Err(VerifyError::UnknownKid));
}

#[test]
fn dual_jwks_removal_evicts_either_key() {
    let keys = keyset_both();
    let a = wiki(DUAL);
    let token = build_assertion(&keys, ISS, &sid_key(), &a, &session(1), NOW)
        .unwrap()
        .compact;
    for alg in [SigningAlg::Es384, SigningAlg::MlDsa65] {
        let mut cfg = VerifierConfig::new(
            ISS,
            &a.audience,
            Algorithm::Dual,
            KeySource::Jwks {
                url: "https://auth.example.com/keys".into(),
            },
        );
        cfg.verification_cache_entries = 8;
        let v = Verifier::new(cfg).unwrap();
        let full = keys.jwks_json().unwrap();
        let doc = |body: String| JwksDocument {
            body: body.into_bytes(),
            max_age: None,
            age: Duration::ZERO,
            no_store: false,
        };
        v.load_jwks(&doc(full), NOW.0).unwrap();
        v.verify_token(token.as_bytes(), NOW.0).unwrap();
        v.verify_token(token.as_bytes(), NOW.0).unwrap();
        let one = keys.public_jwks_for(alg).unwrap();
        let cfg = VerifierConfig::new(
            ISS,
            &a.audience,
            Algorithm::Dual,
            KeySource::Pinned(one.clone()),
        );
        assert!(Verifier::new(cfg).is_err());
        v.load_jwks(&doc(format!(r#"{{"keys":[{}]}}"#, one[0].0)), NOW.0)
            .unwrap();
        assert!(matches!(
            v.verify_token(token.as_bytes(), NOW.0),
            Err(VerifyError::UnknownKid)
        ));
    }
}

#[test]
#[ignore = "manual release timing"]
fn assertion_timings() {
    let keys = keyset_both();
    let s = session(1);
    for alg in ["ML-DSA-65", DUAL] {
        let a = wiki(alg);
        let v = verifier_for(&keys, &a);
        let start = Instant::now();
        let tokens: Vec<_> = (0..500)
            .map(|_| {
                build_assertion(&keys, ISS, &sid_key(), &a, &s, NOW)
                    .unwrap()
                    .compact
            })
            .collect();
        let signing = start.elapsed() / 500;
        let start = Instant::now();
        for t in &tokens {
            v.verify_token(t.as_bytes(), NOW.0).unwrap();
        }
        eprintln!(
            "{alg} line={} sign={signing:?} verify={:?}",
            tokens[0].len() + HEADER_LINE_PREFIX.len(),
            start.elapsed() / 500
        );
    }
}

#[test]
fn formats_pin_the_exact_required_set_and_budget() {
    let keys = Arc::new(keyset_both());
    let issuer = TokenIssuer::new(keys.clone(), ISS, sid_key());
    let s = session(1);
    let mut cases = Vec::new();
    for (format, names) in [
        ("jwt", json!("EdDSA")),
        ("jwt", json!("ES384")),
        ("jwt", json!("ML-DSA-65")),
        ("jws", json!(["EdDSA"])),
        ("jws", json!("ES384")),
        ("jws", json!(["ML-DSA-65"])),
        ("jws", json!(["ES384", "EdDSA"])),
        ("jws", json!(["ML-DSA-65", "EdDSA"])),
        ("jws", json!(["ML-DSA-65", "ES384"])),
        ("jws", json!(["ES384", "EdDSA", "ML-DSA-65"])),
    ] {
        let mut a = app(
            json!({"id":"wiki","audience":"https://wiki.example.com","lookup":{"enabled":true},"algorithm":names,"format":format}),
        );
        let (alg, wire) = Algorithm::configured(&names, Some(format)).unwrap();
        assert_eq!(alg, verify_alg(a.algorithm));
        let v = verifier_for(&keys, &a);
        assert_eq!(v.config().format, wire);
        let token = issuer.issue(&a, &s, NOW).unwrap().compact;
        assert_eq!(token.starts_with('{'), format == "jws");
        let exact = u64::try_from(HEADER_LINE_PREFIX.len() + token.len()).unwrap();
        let inputs = inputs(&[IDP_ISS], 255, 0);
        let worst = check_budget(&a, &inputs).unwrap();
        assert!(exact <= worst && worst <= 7680);
        let f = LookupFixture::new(vec![a.clone()]);
        let sample = f.token(0, &s);
        assert_eq!(f.get(&sample.compact).status, 200);
        for n in [exact, exact - 1] {
            a.max_assertion_bytes = format!("{n}B").parse().unwrap();
            assert_eq!(
                build_assertion(&keys, ISS, &sid_key(), &a, &s, NOW).is_ok(),
                n == exact
            );
        }
        for n in [worst, worst - 1] {
            a.max_assertion_bytes = format!("{n}B").parse().unwrap();
            assert_eq!(check_budget(&a, &inputs).is_ok(), n == worst);
        }
        cases.push((v, token));
    }
    for (i, (v, token)) in cases.iter().enumerate() {
        for (j, (_, other)) in cases.iter().enumerate() {
            assert_eq!(
                v.verify_token(other.as_bytes(), NOW.0).is_ok(),
                i == j,
                "policy {i}, input {j}"
            );
        }
        if !token.starts_with('{') {
            continue;
        }
        let mut doc: Value = serde_json::from_str(token).unwrap();
        let count = doc["signatures"].as_array().unwrap().len();
        assert_eq!(count, v.config().algorithm.components().len());
        doc["signatures"].as_array_mut().unwrap().reverse();
        v.verify_token(doc.to_string().as_bytes(), NOW.0).unwrap();
        for n in 0..count {
            let mut stripped = doc.clone();
            let part = stripped["signatures"].as_array_mut().unwrap().remove(n);
            let compact = format!(
                "{}.{}.{}",
                part["protected"].as_str().unwrap(),
                doc["payload"].as_str().unwrap(),
                part["signature"].as_str().unwrap()
            );
            for (other, _) in &cases {
                assert!(
                    other
                        .verify_token(stripped.to_string().as_bytes(), NOW.0)
                        .is_err()
                );
                assert!(other.verify_token(compact.as_bytes(), NOW.0).is_err());
            }
            let mut bad = doc.clone();
            bad["signatures"][n]["signature"] = json!("AA");
            assert!(v.verify_token(bad.to_string().as_bytes(), NOW.0).is_err());
        }
        if count == 3 {
            doc["signatures"][2] = doc["signatures"][0].clone();
            assert!(v.verify_token(doc.to_string().as_bytes(), NOW.0).is_err());
        }
    }
}

#[test]
fn issuer_and_verifier_reject_invalid_policy_shapes() {
    for (format, names) in [
        (Some("jwt"), json!(["ES384"])),
        (Some("jwt"), json!(["ES384", "ML-DSA-65"])),
        (Some("jwt"), json!(DUAL)),
        (None, json!(["ML-DSA-65"])),
        (Some("jws"), json!([])),
        (Some("jws"), json!(["EdDSA", "EdDSA"])),
        (Some("jws"), json!(["ES384", "none"])),
        (Some("jws"), json!([DUAL])),
        (Some("bad"), json!("ES384")),
    ] {
        let mut config =
            json!({"id":"wiki","audience":"https://wiki.example.com","algorithm":names});
        if let Some(f) = format {
            config["format"] = json!(f);
        }
        assert!(serde_json::from_value::<Application>(config).is_err());
        assert!(Algorithm::configured(&names, format).is_err());
    }
}
