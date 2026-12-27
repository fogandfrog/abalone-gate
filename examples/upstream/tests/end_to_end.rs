//! The example application against tokens issued by `abalone-jwt` and a lookup API served
//! by `abalone_jwt::lookup::LookupService` over real HTTP/1.1, the way the internal
//! listeners mount it: over TLS with the internal CA (the default), and over plain HTTP in
//! the explicit insecure mode (development only).

// Helpers outside `#[test]` functions are not covered by clippy.toml's test exemptions.
#![allow(
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    clippy::manual_async_fn
)]

mod support;

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use abalone_core::config::{Application, KeyState, SigningAlg};
use abalone_core::policy::{
    ClaimData, Principal, PrincipalKind, ProviderIdentity, SessionDigest, SessionView, UnixTime,
};
use abalone_core::secret::Key32;
use abalone_example_upstream::{App, LookupSettings, Settings, keys_from_jwks};
use abalone_jwt::lookup::{
    Channel, LookupBackend, LookupRequest, LookupResponse, LookupService, LookupSession,
    PictureError, StoreUnavailable,
};
use abalone_jwt::{Issuer, KeySet, LoadedKey, TokenIssuer, derive_subject, verify_alg};
use aws_lc_rs::signature::{Ed25519KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};

const ISS: &str = "https://auth.example.com";

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn keys() -> KeySet {
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let ed = Ed25519KeyPair::generate_pkcs8v1(&rng).unwrap();
    let ml = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING)
        .unwrap()
        .to_pkcs8v1()
        .unwrap();
    let ec = aws_lc_rs::signature::EcdsaKeyPair::generate_pkcs8(
        &aws_lc_rs::signature::ECDSA_P384_SHA384_FIXED_SIGNING,
        &rng,
    )
    .unwrap();
    KeySet::new(vec![
        LoadedKey::from_pkcs8(SigningAlg::Es384, KeyState::Active, ec.as_ref()).unwrap(),
        LoadedKey::from_pkcs8(SigningAlg::EdDSA, KeyState::Active, ed.as_ref()).unwrap(),
        LoadedKey::from_pkcs8(SigningAlg::MlDsa65, KeyState::Active, ml.as_ref()).unwrap(),
    ])
    .unwrap()
}

fn application(audience: &str, alg: &str) -> Application {
    serde_json::from_value(json!({
        "id": "app",
        "audience": audience,
        "algorithm": alg,
        "claims": [{"name": "email", "from": "id_token:email", "type": "string", "max_length": 254}],
        "lookup": {
            "enabled": true,
            "claims": [{"name": "name", "from": "userinfo:name", "type": "string", "max_length": 128}],
        },
    }))
    .unwrap()
}

fn session(n: u8) -> SessionView {
    let idp = ProviderIdentity {
        iss: "https://logto.example.com/oidc".into(),
        sub: format!("user-{n}"),
    };
    SessionView {
        central: SessionDigest([n; 32]),
        provider: serde_json::from_value(json!("logto")).unwrap(),
        principal: Principal {
            sub: derive_subject(&idp),
            idp,
            kind: PrincipalKind::User,
        },
        auth_time: UnixTime(now() - 60),
        auth_time_asserted: true,
        groups: vec![],
        claims: ClaimData {
            id_token: json!({"email": "ada@example.com"})
                .as_object()
                .unwrap()
                .clone(),
            userinfo: Some(json!({"name": "Ada Lovelace"}).as_object().unwrap().clone()),
        },
        absolute_expiry: UnixTime(now() + 3600),
    }
}

#[derive(Default)]
struct Store {
    sessions: Mutex<HashMap<(String, String), SessionView>>,
    calls: AtomicUsize,
}

struct Backend(Arc<Store>);

impl LookupBackend for Backend {
    fn session(
        &self,
        sid: &str,
        audience: &str,
        _now: UnixTime,
    ) -> impl Future<Output = Result<Option<LookupSession>, StoreUnavailable>> + Send {
        self.0.calls.fetch_add(1, Ordering::SeqCst);
        let s = self
            .0
            .sessions
            .lock()
            .unwrap()
            .get(&(sid.to_owned(), audience.to_owned()))
            .cloned()
            .map(|view| LookupSession {
                view,
                has_picture: false,
            });
        async move { Ok(s) }
    }

    fn picture(
        &self,
        _session: &LookupSession,
        _now: UnixTime,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, PictureError>> + Send {
        async { Ok(None) }
    }
}

/// The lookup service and the seconds its clock runs ahead of the system clock (tests
/// move time forward with it).
struct Lookup {
    service: LookupService<Backend>,
    skew: AtomicU64,
}

impl Lookup {
    fn now(&self) -> UnixTime {
        UnixTime(now() + self.skew.load(Ordering::SeqCst))
    }
}

/// Serves the lookup API on an ephemeral port, as the plain internal listener does under
/// `[development] allow_insecure`; returns its `http://` origin.
async fn serve_lookup_plain(lookup: Arc<Lookup>) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let lookup = Arc::clone(&lookup);
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                    let lookup = Arc::clone(&lookup);
                    async move {
                        let auth: Vec<&[u8]> = req
                            .headers()
                            .get_all("authorization")
                            .iter()
                            .map(|v| v.as_bytes())
                            .collect();
                        let lreq = LookupRequest {
                            method: req.method().as_str(),
                            path: req.uri().path(),
                            authorization: &auth,
                            channel: Channel::Plain,
                        };
                        let r = lookup
                            .service
                            .handle(&lreq, lookup.now(), Instant::now())
                            .await;
                        let mut resp = Response::new(Full::new(Bytes::from(r.body)));
                        *resp.status_mut() = hyper::StatusCode::from_u16(r.status).unwrap();
                        for (name, value) in r.headers {
                            resp.headers_mut().insert(name, value.parse().unwrap());
                        }
                        Ok::<_, std::convert::Infallible>(resp)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    format!("http://{addr}")
}

/// Serves the lookup API over TLS 1.3 with a certificate of the internal CA, as the
/// internal TLS listener does; returns its `https://` origin.
fn serve_lookup_tls(lookup: Arc<Lookup>) -> String {
    let addr = support::tls_server(support::INTERNAL, move |head| {
        let auth: Vec<&[u8]> = head
            .headers
            .iter()
            .filter(|(name, _)| name == "authorization")
            .map(|(_, value)| value.as_slice())
            .collect();
        let lreq = LookupRequest {
            method: &head.method,
            path: &head.path,
            authorization: &auth,
            channel: Channel::Tls { client_sans: &[] },
        };
        let r: LookupResponse =
            support::block_on(lookup.service.handle(&lreq, lookup.now(), Instant::now()));
        let headers = r
            .headers
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value))
            .collect();
        (r.status, headers, r.body)
    });
    format!("https://{addr}")
}

struct World {
    issuer: TokenIssuer,
    store: Arc<Store>,
    lookup: Arc<Lookup>,
    wiki: Application,
    wiki_app: App,
}

impl World {
    /// With the lookup API over TLS (`tls`) or in the explicit insecure mode.
    async fn new(alg: &str, tls: bool) -> Self {
        let keys = keys();
        let wiki = application("https://wiki.example.com", alg);
        let other = application("https://other.example.com", alg);
        let store = Arc::new(Store::default());
        let service = LookupService::new(
            ISS,
            &[wiki.clone(), other],
            &keys,
            1,
            Backend(Arc::clone(&store)),
            Instant::now(),
        )
        .unwrap();
        let lookup = Arc::new(Lookup {
            service,
            skew: AtomicU64::new(0),
        });
        let settings = if tls {
            LookupSettings::Tls {
                url: serve_lookup_tls(Arc::clone(&lookup)),
                ca_pem: support::ca_pem(support::INTERNAL),
            }
        } else {
            LookupSettings::Insecure {
                url: serve_lookup_plain(Arc::clone(&lookup)).await,
            }
        };
        let algorithm = verify_alg(wiki.algorithm);
        let wiki_app = App::new(Settings {
            issuer: ISS.into(),
            audience: wiki.audience.clone(),
            algorithm,
            keys: keys_from_jwks(&keys.jwks_json().unwrap(), algorithm).unwrap(),
            lookup: Some(settings),
        })
        .unwrap();
        Self {
            issuer: TokenIssuer::new(Arc::new(keys), ISS, Key32::new([3; 32])),
            store,
            lookup,
            wiki,
            wiki_app,
        }
    }

    /// Issues a token for `app` at `at` and records its `sid` as the session store would.
    fn token_at(&self, app: &Application, s: &SessionView, at: u64) -> String {
        let a = self.issuer.issue(app, s, UnixTime(at)).unwrap();
        self.store
            .sessions
            .lock()
            .unwrap()
            .insert((a.sid, app.audience.clone()), s.clone());
        a.compact
    }

    fn token(&self, app: &Application, s: &SessionView) -> String {
        self.token_at(app, s, now())
    }

    async fn get_at(&self, assertions: &[&str], at: u64) -> (u16, Value) {
        let mut req = Request::get("/");
        for a in assertions {
            req = req.header("abalone-assertion", *a);
        }
        let resp = self.wiki_app.handle_at(req.body(()).unwrap(), at).await;
        let status = resp.status().as_u16();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap())
    }

    async fn get(&self, assertions: &[&str]) -> (u16, Value) {
        self.get_at(assertions, now()).await
    }

    fn lookups(&self) -> usize {
        self.store.calls.load(Ordering::SeqCst)
    }
}

#[tokio::test]
async fn verifies_and_looks_up_once_per_sid() {
    for (alg, tls) in [
        ("EdDSA", true),
        ("ML-DSA-65", true),
        ("ES384+ML-DSA-65", true),
        ("ES384+ML-DSA-65", false),
        ("EdDSA", false),
        ("ML-DSA-65", false),
    ] {
        let w = World::new(alg, tls).await;
        let t = w.token(&w.wiki, &session(1));
        let (status, body) = w.get(&[&t]).await;
        assert_eq!(status, 200, "{alg} tls={tls} {body}");
        assert_eq!(body["claims"]["email"], "ada@example.com");
        assert_eq!(body["profile"]["name"], "Ada Lovelace", "{alg} tls={tls}");
        assert_eq!(body["sub"], session(1).principal.sub.0);
        // Same sid: served from the application's cache, no second lookup.
        let (status, _) = w.get(&[&t]).await;
        assert_eq!(status, 200);
        assert_eq!(w.lookups(), 1);
    }
}

/// lookup-api.md §7 and JT-01: a cached answer serves while tokens of its `sid` keep
/// arriving (each extends it to its own `exp` plus leeway), and is looked up again once
/// no valid token has been seen since the last one expired.
#[tokio::test]
async fn cached_answer_is_bounded_by_the_tokens() {
    let w = World::new("EdDSA", true).await;
    let s = session(3);
    let t0 = now();
    let first = w.token_at(&w.wiki, &s, t0);
    assert_eq!(
        w.get_at(&[&first], t0).await.1["profile"]["name"],
        "Ada Lovelace"
    );
    assert_eq!(w.lookups(), 1);
    // 50 s later, a newer token of the same `sid` (exp t0 + 110): still the cached answer.
    let second = w.token_at(&w.wiki, &s, t0 + 50);
    assert_eq!(
        w.get_at(&[&second], t0 + 50).await.1["profile"]["name"],
        "Ada Lovelace"
    );
    assert_eq!(w.lookups(), 1);
    // The last token's validity (exp + 30 s leeway = t0 + 140) passed with no newer one:
    // the next token of that `sid` triggers a new lookup.
    w.lookup.skew.store(200, Ordering::SeqCst);
    let third = w.token_at(&w.wiki, &s, t0 + 200);
    let (status, body) = w.get_at(&[&third], t0 + 200).await;
    assert_eq!(
        (status, &body["profile"]["name"]),
        (200, &json!("Ada Lovelace")),
        "{body}"
    );
    assert_eq!(w.lookups(), 2);
}

/// The lookup client is configured explicitly: TLS needs an `https` URL and a CA; plain
/// HTTP needs the insecure mode.
#[test]
fn lookup_settings_are_checked() {
    let keys = keys();
    let wiki = application("https://wiki.example.com", "EdDSA");
    let algorithm = verify_alg(wiki.algorithm);
    let app = |lookup: LookupSettings| {
        App::new(Settings {
            issuer: ISS.into(),
            audience: wiki.audience.clone(),
            algorithm,
            keys: keys_from_jwks(&keys.jwks_json().unwrap(), algorithm).unwrap(),
            lookup: Some(lookup),
        })
    };
    let ca = support::ca_pem(support::INTERNAL);
    let tls = |url: &str, ca_pem: &[u8]| LookupSettings::Tls {
        url: url.into(),
        ca_pem: ca_pem.to_vec(),
    };
    assert!(app(tls("https://abalone-internal.auth.svc:8443", &ca)).is_ok());
    assert!(app(tls("https://abalone-internal.auth.svc:8443/", &ca)).is_ok());
    for (what, settings) in [
        (
            "plaintext URL in TLS mode",
            tls("http://abalone-internal:8081", &ca),
        ),
        ("no CA", tls("https://abalone-internal:8443", b"")),
        (
            "not a CA PEM",
            tls(
                "https://abalone-internal:8443",
                b"-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----\n",
            ),
        ),
        (
            "a path",
            tls("https://abalone-internal:8443/v1/identity", &ca),
        ),
        ("userinfo", tls("https://u:p@abalone-internal:8443", &ca)),
        ("not a URL", tls("abalone internal", &ca)),
        (
            "TLS URL in insecure mode",
            LookupSettings::Insecure {
                url: "https://abalone-internal:8443".into(),
            },
        ),
    ] {
        assert!(app(settings).is_err(), "{what}");
    }
    assert!(
        app(LookupSettings::Insecure {
            url: "http://127.0.0.1:8081".into()
        })
        .is_ok()
    );
}

#[tokio::test]
async fn rejections() {
    let w = World::new("EdDSA", true).await;
    let good = w.token(&w.wiki, &session(1));
    // A token for another application.
    let other = application("https://other.example.com", "EdDSA");
    let for_other = w.token(&other, &session(1));
    // An EdDSA-valid token at an ML-DSA application is covered by the verifier tests;
    // here: tampered payload, missing and duplicated headers.
    let parts: Vec<&str> = good.split('.').collect();
    let tampered = format!("{}.eyJ2ZXIiOjF9.{}", parts[0], parts[2]);
    for (name, headers) in [
        ("no header", vec![]),
        ("two headers", vec![good.as_str(), good.as_str()]),
        ("other audience", vec![for_other.as_str()]),
        ("tampered", vec![tampered.as_str()]),
        ("garbage", vec!["not-a-token"]),
    ] {
        let (status, body) = w.get(&headers).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (401, Some("unauthenticated")),
            "{name}"
        );
    }
}

#[tokio::test]
async fn ended_session_is_refused() {
    for tls in [true, false] {
        let w = World::new("EdDSA", tls).await;
        let t = w.token(&w.wiki, &session(2));
        // Logged out at Abalone before the application's first lookup for this sid.
        w.store.sessions.lock().unwrap().clear();
        let (status, body) = w.get(&[&t]).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (401, Some("session_ended")),
            "tls={tls}"
        );
    }
}
