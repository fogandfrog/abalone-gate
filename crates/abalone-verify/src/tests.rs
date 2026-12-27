//! Every rejection case of security-requirements.md "Identity JWT" for the verifier crate,
//! on both algorithms, plus the JWKS cache rules of identity-jwt.md §10.

use std::future::Future;
use std::pin::pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use aws_lc_rs::signature::{self as sig, KeyPair};
use serde_json::{Value, json};

use super::*;

const ISS: &str = "https://auth.example.com";
const AUD_A: &str = "https://wiki.example.com";
const AUD_B: &str = "https://mcp.example.com";
const NOW: u64 = 1_797_076_800;

enum Private {
    Ed(sig::Ed25519KeyPair),
    Ml(sig::PqdsaKeyPair),
}

struct TestKey {
    alg: Algorithm,
    private: Private,
    public: Vec<u8>,
}

impl TestKey {
    fn ed() -> Self {
        let doc =
            sig::Ed25519KeyPair::generate_pkcs8v1(&aws_lc_rs::rand::SystemRandom::new()).unwrap();
        let kp = sig::Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap();
        let public = kp.public_key().as_ref().to_vec();
        Self {
            alg: Algorithm::EdDsa,
            private: Private::Ed(kp),
            public,
        }
    }

    fn ml() -> Self {
        let kp = sig::PqdsaKeyPair::generate(&sig::ML_DSA_65_SIGNING).unwrap();
        let public = kp.public_key().as_ref().to_vec();
        Self {
            alg: Algorithm::MlDsa65,
            private: Private::Ml(kp),
            public,
        }
    }

    fn kid(&self) -> String {
        jwk_thumbprint(self.alg, &self.public)
    }

    fn jwk(&self) -> PublicJwk {
        let key = URL_SAFE_NO_PAD.encode(&self.public);
        PublicJwk(
            match self.alg {
                Algorithm::EdDsa => json!({"kty":"OKP","crv":"Ed25519","x":key,"kid":self.kid(),
                "alg":"EdDSA","use":"sig","key_ops":["verify"]}),
                Algorithm::MlDsa65 => json!({"kty":"AKP","alg":"ML-DSA-65","pub":key,
                "kid":self.kid(),"use":"sig","key_ops":["verify"]}),
                _ => panic!("unsupported fixture"),
            }
            .to_string(),
        )
    }

    fn sign_bytes(&self, input: &[u8]) -> Vec<u8> {
        match &self.private {
            Private::Ed(k) => k.sign(input).as_ref().to_vec(),
            Private::Ml(k) => {
                let mut out = vec![0; 3309];
                let n = k.sign(input, &mut out).unwrap();
                out.truncate(n);
                out
            }
        }
    }

    /// Signs raw header and payload JSON text.
    fn sign_raw(&self, header: &str, payload: &str) -> String {
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header),
            URL_SAFE_NO_PAD.encode(payload)
        );
        let s = self.sign_bytes(input.as_bytes());
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(s))
    }

    fn header(&self) -> Value {
        json!({"typ": TYP, "alg": self.alg.jose_name(), "kid": self.kid()})
    }

    fn sign(&self, header: &Value, payload: &Value) -> String {
        self.sign_raw(&header.to_string(), &payload.to_string())
    }

    fn token(&self, payload: &Value) -> String {
        self.sign(&self.header(), payload)
    }
}

fn payload(aud: &str) -> Value {
    json!({
        "ver": 1, "iss": ISS, "aud": aud,
        "sub": "u1.3q2-Hn7XtQGZp0kL4Bz8yVm9cW1aR6sJdPfO5uEiTgA",
        "idp": {"iss": "https://logto.example.com/oidc", "sub": "x7k2m9p4q1"},
        "kind": "user", "sid": "s1.Lm0QwYz4Fq2cVb8nR1tKj7HdS5pXg3aUeO9iW6yZrCo",
        "iat": NOW, "nbf": NOW, "exp": NOW + 60, "jti": "bS3d9QfK2mXc7vLp1rTw0A",
        "auth_time": NOW - 3600, "email": "ada@example.com", "roles": ["editor", "reader"]
    })
}

fn with(mut v: Value, name: &str, value: Value) -> Value {
    v.as_object_mut().unwrap().insert(name.to_owned(), value);
    v
}

fn without(mut v: Value, name: &str) -> Value {
    v.as_object_mut().unwrap().remove(name);
    v
}

fn verifier(key: &TestKey, aud: &str) -> Verifier {
    Verifier::new(VerifierConfig::new(
        ISS,
        aud,
        key.alg,
        KeySource::Pinned(vec![key.jwk()]),
    ))
    .unwrap()
}

fn check(v: &Verifier, token: &str) -> Result<Identity, VerifyError> {
    v.verify(&[token.as_bytes()], NOW)
}

fn both() -> [TestKey; 2] {
    [TestKey::ed(), TestKey::ml()]
}

#[test]
fn round_trip_both_algorithms() {
    for key in both() {
        let v = verifier(&key, AUD_A);
        let id = check(&v, &key.token(&payload(AUD_A))).unwrap();
        assert_eq!(id.sub, "u1.3q2-Hn7XtQGZp0kL4Bz8yVm9cW1aR6sJdPfO5uEiTgA");
        assert_eq!(id.idp_iss, "https://logto.example.com/oidc");
        assert_eq!(id.idp_sub, "x7k2m9p4q1");
        assert_eq!(id.kind, "user");
        assert_eq!(id.exp, NOW + 60);
        assert_eq!(id.auth_time, NOW - 3600);
        assert_eq!(
            id.claims.keys().collect::<Vec<_>>(),
            ["email", "roles"],
            "fixed claims are not mapped claims"
        );
        assert_eq!(id.claims["roles"], json!(["editor", "reader"]));
        // Debug never prints claim values.
        assert!(!format!("{id:?}").contains("ada@"));
    }
}

#[test]
fn rfc8037_signature_known_answer() {
    // RFC 8037 appendix A.4 / A.5: Ed25519 over "Example of Ed25519 signing".
    let x = URL_SAFE_NO_PAD
        .decode("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")
        .unwrap();
    let input = "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc";
    let s = URL_SAFE_NO_PAD
        .decode(
            "hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg",
        )
        .unwrap();
    sig::UnparsedPublicKey::new(Algorithm::EdDsa.verification().unwrap(), &x)
        .verify(input.as_bytes(), &s)
        .unwrap();
}

#[test]
fn claim_rejections() {
    for key in both() {
        let v = verifier(&key, AUD_A);
        let p = payload(AUD_A);
        let cases: Vec<(&str, Value, VerifyError)> = vec![
            (
                "wrong iss",
                with(p.clone(), "iss", json!("https://evil.example.com")),
                VerifyError::Issuer,
            ),
            (
                "iss with trailing slash",
                with(p.clone(), "iss", json!("https://auth.example.com/")),
                VerifyError::Issuer,
            ),
            (
                "aud of application B",
                payload(AUD_B),
                VerifyError::Audience,
            ),
            (
                "aud as array",
                with(p.clone(), "aud", json!([AUD_A])),
                VerifyError::Audience,
            ),
            (
                "expired beyond leeway",
                with(p.clone(), "exp", json!(NOW - 30)),
                VerifyError::Time,
            ),
            (
                "not yet valid",
                with(p.clone(), "nbf", json!(NOW + 31)),
                VerifyError::Time,
            ),
            (
                "iat in the future",
                with(
                    with(p.clone(), "iat", json!(NOW + 31)),
                    "exp",
                    json!(NOW + 90),
                ),
                VerifyError::Lifetime,
            ),
            (
                "lifetime above maximum",
                with(
                    with(p.clone(), "iat", json!(NOW - 10)),
                    "exp",
                    json!(NOW + 291),
                ),
                VerifyError::Lifetime,
            ),
            (
                "exp before iat",
                with(p.clone(), "iat", json!(NOW + 120)),
                VerifyError::Lifetime,
            ),
            (
                "nbf after exp",
                with(
                    with(p.clone(), "nbf", json!(NOW + 20)),
                    "exp",
                    json!(NOW + 10),
                ),
                VerifyError::Lifetime,
            ),
            (
                "ver 2",
                with(p.clone(), "ver", json!(2)),
                VerifyError::Version,
            ),
            (
                "ver missing",
                without(p.clone(), "ver"),
                VerifyError::Version,
            ),
            (
                "kind delegated",
                with(p.clone(), "kind", json!("delegated")),
                VerifyError::Kind,
            ),
            (
                "chain without nesting",
                with(p.clone(), "chain", json!(["https://edge.example.com"])),
                VerifyError::Chain,
            ),
            (
                "exp as float",
                with(p.clone(), "exp", json!(1.797_076_86e9)),
                VerifyError::Malformed,
            ),
            (
                "sub missing",
                without(p.clone(), "sub"),
                VerifyError::Malformed,
            ),
            (
                "idp not an object",
                with(p.clone(), "idp", json!("x")),
                VerifyError::Malformed,
            ),
            (
                "idp with extra member",
                with(p.clone(), "idp", json!({"iss":"a","sub":"b","x":1})),
                VerifyError::Malformed,
            ),
        ];
        for (name, payload, want) in cases {
            assert_eq!(
                check(&v, &key.token(&payload)),
                Err(want),
                "{name} {:?}",
                key.alg
            );
        }
        // Exactly at the edges of the leeway: accepted.
        let edge = with(
            with(p.clone(), "exp", json!(NOW - 29)),
            "iat",
            json!(NOW - 89),
        );
        let edge = with(edge, "nbf", json!(NOW - 89));
        assert!(check(&v, &key.token(&edge)).is_ok());
        let edge = with(
            with(p.clone(), "nbf", json!(NOW + 30)),
            "iat",
            json!(NOW + 30),
        );
        let edge = with(edge, "exp", json!(NOW + 90));
        assert!(check(&v, &key.token(&edge)).is_ok());
    }
}

#[test]
fn header_rejections() {
    for key in both() {
        let v = verifier(&key, AUD_A);
        let p = payload(AUD_A);
        let h = key.header();
        let other = if key.alg == Algorithm::EdDsa {
            "ML-DSA-65"
        } else {
            "EdDSA"
        };
        let cases: Vec<(&str, Value, VerifyError)> = vec![
            (
                "wrong typ",
                with(h.clone(), "typ", json!("JWT")),
                VerifyError::Typ,
            ),
            (
                "typ case",
                with(h.clone(), "typ", json!("Abalone-Assertion+JWT")),
                VerifyError::Typ,
            ),
            ("no typ", without(h.clone(), "typ"), VerifyError::Typ),
            (
                "alg swapped",
                with(h.clone(), "alg", json!(other)),
                VerifyError::Algorithm,
            ),
            (
                "alg none",
                with(h.clone(), "alg", json!("none")),
                VerifyError::Algorithm,
            ),
            (
                "alg HS256",
                with(h.clone(), "alg", json!("HS256")),
                VerifyError::Algorithm,
            ),
            ("no alg", without(h.clone(), "alg"), VerifyError::Algorithm),
            (
                "unknown kid",
                with(h.clone(), "kid", json!("nope")),
                VerifyError::UnknownKid,
            ),
            ("no kid", without(h.clone(), "kid"), VerifyError::UnknownKid),
            (
                "jku",
                with(h.clone(), "jku", json!("https://evil.example.com/jwks")),
                VerifyError::ForbiddenHeader,
            ),
            (
                "jwk",
                with(
                    h.clone(),
                    "jwk",
                    serde_json::from_str::<Value>(&key.jwk().0).unwrap(),
                ),
                VerifyError::ForbiddenHeader,
            ),
            (
                "x5u",
                with(h.clone(), "x5u", json!("https://evil.example.com/c")),
                VerifyError::ForbiddenHeader,
            ),
            (
                "x5c",
                with(h.clone(), "x5c", json!(["MIIB"])),
                VerifyError::ForbiddenHeader,
            ),
            (
                "crit",
                with(h.clone(), "crit", json!(["exp"])),
                VerifyError::ForbiddenHeader,
            ),
            (
                "b64",
                with(h.clone(), "b64", json!(false)),
                VerifyError::ForbiddenHeader,
            ),
        ];
        for (name, header, want) in cases {
            assert_eq!(
                check(&v, &key.sign(&header, &p)),
                Err(want),
                "{name} {:?}",
                key.alg
            );
        }
    }
}

#[test]
fn none_and_structural_rejections() {
    let key = TestKey::ed();
    let v = verifier(&key, AUD_A);
    let p = payload(AUD_A);
    let b = |s: &str| URL_SAFE_NO_PAD.encode(s);
    // Unsigned token: `none`, empty signature.
    let none = format!(
        "{}.{}.",
        b(&with(key.header(), "alg", json!("none")).to_string()),
        b(&p.to_string())
    );
    assert_eq!(check(&v, &none), Err(VerifyError::Algorithm));
    let good = key.token(&p);
    let (signing_input, _) = good.rsplit_once('.').unwrap();
    for bad in [
        String::new(),
        "garbage".to_owned(),
        "a.b".to_owned(),
        format!("{good}.x"),
        format!("{signing_input}."),
        format!("{good}="),
        good.replace('.', "=."),
        format!(" {good}"),
        format!("{}.{}", "x".repeat(MAX_TOKEN_BYTES), "y"),
    ] {
        assert!(check(&v, &bad).is_err(), "{bad:.40}");
    }
    assert_eq!(
        check(&v, &format!("{signing_input}.")),
        Err(VerifyError::Signature)
    );
    // Forged header without a token: not exactly one header value.
    assert_eq!(v.verify(&[], NOW), Err(VerifyError::HeaderCount));
    assert_eq!(
        v.verify(&[good.as_bytes(), good.as_bytes()], NOW),
        Err(VerifyError::HeaderCount)
    );
    assert_eq!(v.verify(&[b"x-forged"], NOW), Err(VerifyError::Malformed));
}

#[test]
fn tampering() {
    for key in both() {
        let v = verifier(&key, AUD_A);
        let good = key.token(&payload(AUD_A));
        let mut parts: Vec<String> = good.split('.').map(str::to_owned).collect();
        // Tampered payload: claim `aud` of B under A's signature.
        let forged_payload =
            URL_SAFE_NO_PAD.encode(with(payload(AUD_A), "kind", json!("user ")).to_string());
        let tampered = format!("{}.{}.{}", parts[0], forged_payload, parts[2]);
        assert_eq!(check(&v, &tampered), Err(VerifyError::Signature));
        // Tampered signature: flip one bit.
        let mut s = URL_SAFE_NO_PAD.decode(&parts[2]).unwrap();
        s[10] ^= 1;
        parts[2] = URL_SAFE_NO_PAD.encode(&s);
        assert_eq!(check(&v, &parts.join(".")), Err(VerifyError::Signature));
        // Truncated signature.
        let short = URL_SAFE_NO_PAD.encode(&s[..s.len() - 1]);
        assert_eq!(
            check(&v, &format!("{}.{}.{short}", parts[0], parts[1])),
            Err(VerifyError::Signature)
        );
    }
}

#[test]
fn duplicate_members_refused_even_when_signed() {
    let key = TestKey::ed();
    let v = verifier(&key, AUD_A);
    let p = payload(AUD_A).to_string();
    let dup_payload = p.replacen('{', &format!(r#"{{"aud":"{AUD_B}","#), 1);
    let token = key.sign_raw(&key.header().to_string(), &dup_payload);
    assert_eq!(check(&v, &token), Err(VerifyError::Malformed));
    let h = key.header().to_string();
    let dup_header = h.replacen('{', r#"{"alg":"none","#, 1);
    let token = key.sign_raw(&dup_header, &p);
    assert_eq!(check(&v, &token), Err(VerifyError::Malformed));
}

#[test]
fn ed25519_token_at_ml_dsa_application() {
    // The issuer's JWKS holds both keys; the ML-DSA application must still refuse a
    // validly signed EdDSA token (§10 item 5, I7).
    let ed = TestKey::ed();
    let ml = TestKey::ml();
    let jwks = format!(r#"{{"keys":[{},{}]}}"#, ed.jwk().0, ml.jwk().0);
    let v = Verifier::new(VerifierConfig::new(
        ISS,
        AUD_A,
        Algorithm::MlDsa65,
        KeySource::Jwks {
            url: "https://auth.example.com/.abalone/jwks.json".into(),
        },
    ))
    .unwrap();
    v.load_jwks(&doc(&jwks, None), NOW).unwrap();
    assert!(check(&v, &ml.token(&payload(AUD_A))).is_ok());
    assert_eq!(
        check(&v, &ed.token(&payload(AUD_A))),
        Err(VerifyError::Algorithm)
    );
    // Same for a header that lies about the algorithm.
    let lying = ed.sign(
        &with(ed.header(), "alg", json!("ML-DSA-65")),
        &payload(AUD_A),
    );
    assert_eq!(check(&v, &lying), Err(VerifyError::Algorithm));
    // And pinned: a pinned EdDSA key at an ML-DSA application is a configuration error.
    let mut cfg = VerifierConfig::new(
        ISS,
        AUD_A,
        Algorithm::MlDsa65,
        KeySource::Pinned(vec![ed.jwk()]),
    );
    assert_eq!(
        Verifier::new(cfg.clone()).unwrap_err(),
        ConfigError::KeyAlgorithm(0)
    );
    cfg.keys = KeySource::Pinned(vec![ml.jwk(), ml.jwk()]);
    assert_eq!(Verifier::new(cfg).unwrap_err(), ConfigError::DuplicateKid);
}

#[test]
fn chain_when_nesting_allowed() {
    let key = TestKey::ed();
    let mut cfg = VerifierConfig::new(ISS, AUD_A, key.alg, KeySource::Pinned(vec![key.jwk()]));
    cfg.max_chain = Some(1);
    let v = Verifier::new(cfg).unwrap();
    let one = with(payload(AUD_A), "chain", json!(["https://edge.example.com"]));
    assert_eq!(
        check(&v, &key.token(&one)).unwrap().chain,
        ["https://edge.example.com"]
    );
    let two = with(
        payload(AUD_A),
        "chain",
        json!(["https://a.example", "https://b.example"]),
    );
    assert_eq!(check(&v, &key.token(&two)), Err(VerifyError::Chain));
    let empty = with(payload(AUD_A), "chain", json!([]));
    assert_eq!(check(&v, &key.token(&empty)), Err(VerifyError::Chain));
}

#[test]
fn config_bounds() {
    let key = TestKey::ed();
    let base = VerifierConfig::new(ISS, AUD_A, key.alg, KeySource::Pinned(vec![key.jwk()]));
    assert!(Verifier::new(base.clone()).is_ok());
    let mut c = base.clone();
    c.leeway = Duration::from_secs(31);
    assert_eq!(Verifier::new(c).unwrap_err(), ConfigError::Leeway);
    let mut c = base.clone();
    c.max_lifetime = Duration::from_secs(301);
    assert_eq!(Verifier::new(c).unwrap_err(), ConfigError::Lifetime);
    for url in [
        "http://auth.example.com/jwks.json",
        "HTTP://auth.example.com/jwks.json",
        "https:///jwks.json",
        "file:///etc/jwks.json",
    ] {
        let mut c = base.clone();
        c.keys = KeySource::Jwks { url: url.into() };
        assert_eq!(
            Verifier::new(c).unwrap_err(),
            ConfigError::InsecureJwksUrl,
            "{url}"
        );
    }
    let mut c = base.clone();
    c.keys = KeySource::Pinned(vec![]);
    assert_eq!(Verifier::new(c).unwrap_err(), ConfigError::NoKeys);
    let mut c = base.clone();
    c.keys = KeySource::Pinned(vec![PublicJwk("{}".into())]);
    assert_eq!(Verifier::new(c).unwrap_err(), ConfigError::BadKey(0));
    let mut c = base;
    let mut private: Value = serde_json::from_str(&key.jwk().0).unwrap();
    private["d"] = json!("AAAA");
    c.keys = KeySource::Pinned(vec![PublicJwk(private.to_string())]);
    assert_eq!(Verifier::new(c).unwrap_err(), ConfigError::BadKey(0));
}

#[test]
fn leeway_zero_is_exact() {
    let key = TestKey::ed();
    let mut cfg = VerifierConfig::new(ISS, AUD_A, key.alg, KeySource::Pinned(vec![key.jwk()]));
    cfg.leeway = Duration::ZERO;
    let v = Verifier::new(cfg).unwrap();
    let t = key.token(&payload(AUD_A));
    assert!(v.verify(&[t.as_bytes()], NOW + 59).is_ok());
    // The cached verification honours the same bound.
    assert_eq!(v.verify(&[t.as_bytes()], NOW + 60), Err(VerifyError::Time));
}

// --- JWKS source -----------------------------------------------------------------------

fn doc(json: &str, max_age: Option<u64>) -> JwksDocument {
    JwksDocument {
        body: json.as_bytes().to_vec(),
        max_age: max_age.map(Duration::from_secs),
        age: Duration::ZERO,
        no_store: false,
    }
}

fn jwks_of(keys: &[&TestKey]) -> String {
    let keys: Vec<String> = keys.iter().map(|k| k.jwk().0).collect();
    format!(r#"{{"keys":[{}]}}"#, keys.join(","))
}

struct Fetcher {
    body: Mutex<Option<String>>,
    calls: AtomicUsize,
}

impl Fetcher {
    fn new(body: Option<String>) -> Self {
        Self {
            body: Mutex::new(body),
            calls: AtomicUsize::new(0),
        }
    }

    fn set(&self, body: Option<String>) {
        *self.body.lock().unwrap() = body;
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl JwksFetcher for Fetcher {
    fn fetch(&self, url: &str) -> impl Future<Output = Result<JwksDocument, VerifyError>> + Send {
        assert_eq!(url, "https://auth.example.com/.abalone/jwks.json");
        self.calls.fetch_add(1, Ordering::SeqCst);
        let r = self
            .body
            .lock()
            .unwrap()
            .as_deref()
            .map(|b| doc(b, Some(300)))
            .ok_or(VerifyError::Fetch);
        async move { r }
    }
}

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

fn jwks_verifier(alg: Algorithm) -> Verifier {
    Verifier::new(VerifierConfig::new(
        ISS,
        AUD_A,
        alg,
        KeySource::Jwks {
            url: "https://auth.example.com/.abalone/jwks.json".into(),
        },
    ))
    .unwrap()
}

fn verify_at(v: &Verifier, f: &Fetcher, token: &str, now: u64) -> Result<Identity, VerifyError> {
    block_on(v.verify_with(f, &[token.as_bytes()], now))
}

#[test]
fn jwks_fetch_and_unknown_kid_rate_limit() {
    let k1 = TestKey::ed();
    let k2 = TestKey::ed();
    let v = jwks_verifier(Algorithm::EdDsa);
    let f = Fetcher::new(Some(jwks_of(&[&k1])));
    // Never fetched: the sync path refuses, the async path fetches.
    assert_eq!(
        check(&v, &k1.token(&payload(AUD_A))),
        Err(VerifyError::Fetch)
    );
    assert!(verify_at(&v, &f, &k1.token(&payload(AUD_A)), NOW).is_ok());
    assert_eq!(f.calls(), 1);
    // Unknown kid within 30 s of the last fetch: rejected without fetching.
    let t2 = k2.token(&payload(AUD_A));
    assert_eq!(
        verify_at(&v, &f, &t2, NOW + 1),
        Err(VerifyError::UnknownKid)
    );
    assert_eq!(f.calls(), 1);
    // After 30 s: one refetch; k2 is now published.
    f.set(Some(jwks_of(&[&k1, &k2])));
    let later = with(
        with(payload(AUD_A), "iat", json!(NOW + 30)),
        "nbf",
        json!(NOW + 30),
    );
    let t2 = k2.token(&with(later, "exp", json!(NOW + 90)));
    assert!(verify_at(&v, &f, &t2, NOW + 30).is_ok());
    assert_eq!(f.calls(), 2);
    // Another unknown kid right after: no further fetch.
    let k3 = TestKey::ed();
    assert_eq!(
        verify_at(&v, &f, &k3.token(&payload(AUD_A)), NOW + 31),
        Err(VerifyError::UnknownKid)
    );
    assert_eq!(f.calls(), 2);
}

#[test]
fn removed_key_drops_cached_verification() {
    let k1 = TestKey::ed();
    let k2 = TestKey::ed();
    let v = jwks_verifier(Algorithm::EdDsa);
    v.load_jwks(&doc(&jwks_of(&[&k1, &k2]), None), NOW).unwrap();
    let t1 = k1.token(&payload(AUD_A));
    assert!(check(&v, &t1).is_ok());
    // Emergency rotation: k1 leaves the JWKS. The cached verification goes with it.
    v.load_jwks(&doc(&jwks_of(&[&k2]), None), NOW + 1).unwrap();
    assert_eq!(
        v.verify(&[t1.as_bytes()], NOW + 1),
        Err(VerifyError::UnknownKid)
    );
    assert_eq!(v.known_kids(), vec![k2.kid()]);
}

#[test]
fn jwks_expiry_fails_closed() {
    let k1 = TestKey::ed();
    let v = jwks_verifier(Algorithm::EdDsa);
    let f = Fetcher::new(Some(jwks_of(&[&k1])));
    assert!(verify_at(&v, &f, &k1.token(&payload(AUD_A)), NOW).is_ok());
    // The JWKS endpoint goes down. Within max-age the cached keys still work.
    f.set(None);
    let at = |t: u64| {
        let p = with(with(payload(AUD_A), "iat", json!(t)), "nbf", json!(t));
        k1.token(&with(p, "exp", json!(t + 60)))
    };
    assert!(
        verify_at(&v, &f, &at(NOW + 280), NOW + 280).is_ok(),
        "refresh due, fetch fails, old keys used"
    );
    assert_eq!(f.calls(), 2);
    // At expiry (300 s), no usable keys: refused.
    assert_eq!(
        verify_at(&v, &f, &at(NOW + 300), NOW + 300),
        Err(VerifyError::Fetch)
    );
    // The endpoint is back: the next allowed fetch restores service.
    f.set(Some(jwks_of(&[&k1])));
    assert!(verify_at(&v, &f, &at(NOW + 310), NOW + 310).is_ok());
}

#[test]
fn jwks_cache_bounds() {
    let k1 = TestKey::ed();
    let v = jwks_verifier(Algorithm::EdDsa);
    // A huge max-age is capped at 10 minutes.
    v.load_jwks(&doc(&jwks_of(&[&k1]), Some(86_400)), NOW)
        .unwrap();
    assert!(!v.jwks_refresh_due(NOW + 569));
    assert!(v.jwks_refresh_due(NOW + 570));
    let p = with(
        with(payload(AUD_A), "iat", json!(NOW + 600)),
        "nbf",
        json!(NOW + 600),
    );
    let t = k1.token(&with(p, "exp", json!(NOW + 660)));
    assert_eq!(
        v.verify(&[t.as_bytes()], NOW + 600),
        Err(VerifyError::Fetch)
    );
    // Malformed or private-key JWKS documents are refused and change nothing.
    assert_eq!(v.load_jwks(&doc("{}", None), NOW), Err(VerifyError::Fetch));
    let mut private: Value = serde_json::from_str(&k1.jwk().0).unwrap();
    private["d"] = json!("AAAA");
    let bad = format!(r#"{{"keys":[{private}]}}"#);
    assert_eq!(v.load_jwks(&doc(&bad, None), NOW), Err(VerifyError::Fetch));
    assert_eq!(v.known_kids(), vec![k1.kid()]);
    // Pinned verifiers never load a JWKS.
    let pinned = verifier(&k1, AUD_A);
    assert_eq!(
        pinned.load_jwks(&doc(&jwks_of(&[&k1]), None), NOW),
        Err(VerifyError::Fetch)
    );
}

/// identity-jwt.md §10: the cache lifetime is reduced by the response's age, and a
/// `no-store` or `no-cache` response replaces the keys but verifies nothing.
#[test]
fn jwks_age_and_no_store() {
    let k1 = TestKey::ed();
    let k2 = TestKey::ed();
    let token = |k: &TestKey, at: u64| {
        let p = with(with(payload(AUD_A), "iat", json!(at)), "nbf", json!(at));
        k.token(&with(p, "exp", json!(at + 60)))
    };
    // max-age 600 served 590 s old by a cache: usable for 10 s, not 10 minutes.
    let v = jwks_verifier(Algorithm::EdDsa);
    let d = JwksDocument::from_response(
        jwks_of(&[&k1]).into_bytes(),
        &["public, max-age=600"],
        Some("590"),
    )
    .unwrap();
    assert_eq!(d.age, Duration::from_secs(590));
    v.load_jwks(&d, NOW).unwrap();
    assert!(v.jwks_refresh_due(NOW));
    assert!(v.verify(&[token(&k1, NOW + 9).as_bytes()], NOW + 9).is_ok());
    assert_eq!(
        v.verify(&[token(&k1, NOW + 10).as_bytes()], NOW + 10),
        Err(VerifyError::Fetch)
    );
    // no-store: the old keys are replaced (k1 removed) and nothing verifies.
    let v = jwks_verifier(Algorithm::EdDsa);
    v.load_jwks(&doc(&jwks_of(&[&k1]), Some(300)), NOW).unwrap();
    assert!(v.verify(&[token(&k1, NOW).as_bytes()], NOW).is_ok());
    let d = JwksDocument::from_response(
        jwks_of(&[&k2]).into_bytes(),
        &["max-age=300", "No-Store"],
        None,
    )
    .unwrap();
    assert!(d.no_store);
    v.load_jwks(&d, NOW).unwrap();
    assert_eq!(v.known_kids(), vec![k2.kid()]);
    for k in [&k1, &k2] {
        assert_eq!(
            v.verify(&[token(k, NOW).as_bytes()], NOW),
            Err(VerifyError::Fetch)
        );
    }
    // Malformed cache headers are refused like a failed fetch.
    for (cc, age) in [
        (&["max-age=1", "max-age=2"][..], None),
        (&["max-age=x"][..], None),
        (&["max-age=60"][..], Some("soon")),
    ] {
        assert_eq!(
            JwksDocument::from_response(Vec::new(), cc, age).map(|_| ()),
            Err(VerifyError::Fetch)
        );
    }
}

#[test]
fn verification_cache_is_bounded() {
    let key = TestKey::ed();
    let mut cfg = VerifierConfig::new(ISS, AUD_A, key.alg, KeySource::Pinned(vec![key.jwk()]));
    cfg.verification_cache_entries = 2;
    let v = Verifier::new(cfg).unwrap();
    for i in 0..5 {
        let t = key.token(&with(payload(AUD_A), "jti", json!(format!("j{i}"))));
        assert!(check(&v, &t).is_ok());
        assert!(v.verified.lock().unwrap().entries.len() <= 2);
    }
}

/// Expired verifications leave the cache at the next insertion a minute or more later,
/// whatever its fill, so memory tracks the tokens in use (wave C review JT-05, applied to
/// the verifier as well as the issuer).
#[test]
fn verification_cache_drops_expired_entries() {
    let key = TestKey::ed();
    let v = verifier(&key, AUD_A);
    for i in 0..100 {
        let t = key.token(&with(payload(AUD_A), "jti", json!(format!("j{i}"))));
        assert!(check(&v, &t).is_ok());
    }
    assert_eq!(v.verified.lock().unwrap().entries.len(), 100);
    // An hour later, one new token: the hundred expired ones go.
    const LATER: u64 = NOW + 3600;
    let fresh = with(
        with(
            with(payload(AUD_A), "iat", json!(LATER)),
            "nbf",
            json!(LATER),
        ),
        "exp",
        json!(LATER + 60),
    );
    assert!(v.verify(&[key.token(&fresh).as_bytes()], LATER).is_ok());
    assert_eq!(v.verified.lock().unwrap().entries.len(), 1);
}

/// CX-JWT-03: a cache hit re-applies the clock checks of items 10 and 14. After the clock
/// steps backwards, a cached token that is not yet valid (`nbf`) or issued in the future
/// (`iat`) is refused with the error a fresh verifier gives; once the clock is back, the
/// cached verification serves again.
#[test]
fn cache_hit_rechecks_times_after_clock_steps_back() {
    for key in both() {
        let cached = verifier(&key, AUD_A);
        // `nbf` = `iat` = NOW: refused below NOW - 30.
        let t = key.token(&payload(AUD_A));
        // `nbf` 100 s earlier than `iat`: item 10 passes at NOW - 60, item 14 does not.
        let early_nbf = key.token(&with(payload(AUD_A), "nbf", json!(NOW - 100)));
        for (token, entries) in [(&t, 1), (&early_nbf, 2)] {
            assert!(cached.verify(&[token.as_bytes()], NOW).is_ok());
            assert_eq!(cached.verified.lock().unwrap().entries.len(), entries);
        }
        for (token, at, want) in [
            (&t, NOW - 120, Err(VerifyError::Time)),
            (&t, NOW - 31, Err(VerifyError::Time)),
            (&early_nbf, NOW - 60, Err(VerifyError::Lifetime)),
            (&t, NOW + 89, Ok(())),
            (&t, NOW + 90, Err(VerifyError::Time)),
        ] {
            let fresh = verifier(&key, AUD_A)
                .verify(&[token.as_bytes()], at)
                .map(|_| ());
            let hit = cached.verify(&[token.as_bytes()], at).map(|_| ());
            assert_eq!(fresh, want, "{:?} fresh at {at}", key.alg);
            assert_eq!(hit, want, "{:?} cached at {at}", key.alg);
        }
        // Back to the right time: still cached, still valid.
        assert!(cached.verify(&[t.as_bytes()], NOW + 1).is_ok());
    }
}

#[test]
fn header_fuzz_helper() {
    let key = TestKey::ed();
    let t = key.token(&payload(AUD_A));
    assert_eq!(
        fuzz_parse_header(t.as_bytes()),
        Some((key.kid(), "EdDSA".to_owned()))
    );
    assert_eq!(fuzz_parse_header(b"\xff"), None);
}
