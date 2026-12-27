//! Red team, wave C: the example application and docs/verifying-abalone-tokens.md
//! (docs/reviews/waveb-jwt.md, JT-01).
//!
//! The `jt01_*` tests asserted the secure behaviour and failed on the code they were
//! written against (`#[ignore = "red-team: JT-01 …"]`). JT-01 is fixed: the example reaches
//! the lookup API over TLS verified against the internal CA, plaintext needs an explicit
//! development-only mode, and an answer must echo the verified token's `aud`, `sub` and
//! `sid`. The marks are removed and the tests pin the fix.

// Helpers outside `#[test]` functions are not covered by clippy.toml's test exemptions.
#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

mod support;

use std::sync::Arc;

use abalone_core::config::{Application, KeyState, SigningAlg};
use abalone_core::policy::{
    ClaimData, Principal, PrincipalKind, ProviderIdentity, SessionDigest, SessionView, UnixTime,
};
use abalone_core::secret::Key32;
use abalone_example_upstream::{App, LookupSettings, Settings, keys_from_jwks};
use abalone_jwt::{Issuer, KeySet, LoadedKey, TokenIssuer, derive_subject, verify_alg};
use aws_lc_rs::signature::Ed25519KeyPair;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};

const ISS: &str = "https://auth.example.com";
const AUD: &str = "https://wiki.example.com";

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn keys() -> KeySet {
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let ed = Ed25519KeyPair::generate_pkcs8v1(&rng).unwrap();
    KeySet::new(vec![
        LoadedKey::from_pkcs8(SigningAlg::EdDSA, KeyState::Active, ed.as_ref()).unwrap(),
    ])
    .unwrap()
}

fn wiki() -> Application {
    serde_json::from_value(json!({
        "id": "wiki",
        "audience": AUD,
        "lookup": {
            "enabled": true,
            "claims": [{"name": "groups", "from": "id_token:groups", "type": "string_array",
                        "max_items": 16, "max_item_length": 64}],
        },
    }))
    .unwrap()
}

fn session() -> SessionView {
    let idp = ProviderIdentity {
        iss: "https://logto.example.com/oidc".into(),
        sub: "mallory".into(),
    };
    SessionView {
        central: SessionDigest([9; 32]),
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
            id_token: json!({"groups": ["staff"]}).as_object().unwrap().clone(),
            userinfo: None,
        },
        absolute_expiry: UnixTime(now() + 3600),
    }
}

/// Something that answers on the lookup address instead of Abalone (a spoofed Service or
/// DNS name, a pod on the path of the plain-HTTP internal hop): it returns `answer` to
/// every request, after reading the bearer token it was handed.
async fn impersonator(answer: Value) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let body = Bytes::from(answer.to_string());
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let body = body.clone();
            tokio::spawn(async move {
                let svc =
                    hyper::service::service_fn(move |_req: Request<hyper::body::Incoming>| {
                        let mut resp = Response::new(Full::new(body.clone()));
                        resp.headers_mut()
                            .insert("content-type", "application/json".parse().unwrap());
                        async move { Ok::<_, std::convert::Infallible>(resp) }
                    });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    addr
}

/// How the example application reaches its lookup address, and what answers there.
#[derive(Clone, Copy, Debug)]
enum Setup {
    /// TLS with the internal CA, as the guide says; a plain-HTTP impersonator answers.
    TlsAgainstPlaintext,
    /// TLS with the internal CA; a TLS impersonator whose certificate comes from another
    /// CA answers.
    TlsAgainstUntrustedCa,
    /// The explicit insecure mode (development only); a plain-HTTP impersonator answers.
    Insecure,
}

/// The example application set up as `setup` says, with its lookup address answered by
/// `answer`; returns the body it serves for a genuine token of mallory's session.
async fn served(setup: Setup, answer: impl FnOnce(&str, &str) -> Value) -> Value {
    let keys = keys();
    let app = wiki();
    let algorithm = verify_alg(app.algorithm);
    let pinned = keys_from_jwks(&keys.jwks_json().unwrap(), algorithm).unwrap();
    let issuer = TokenIssuer::new(Arc::new(keys), ISS, Key32::new([3; 32]));
    let s = session();
    let token = issuer.issue(&app, &s, UnixTime(now())).unwrap();
    let answer = answer(&token.sid, &s.principal.sub.0);
    let internal_ca = support::ca_pem(support::INTERNAL);
    let lookup = match setup {
        Setup::TlsAgainstPlaintext => LookupSettings::Tls {
            url: format!("https://{}", impersonator(answer).await),
            ca_pem: internal_ca,
        },
        Setup::TlsAgainstUntrustedCa => {
            let body = answer.to_string().into_bytes();
            let addr = support::tls_server(support::ROGUE, move |_| {
                let json = vec![("content-type".to_owned(), "application/json".to_owned())];
                (200, json, body.clone())
            });
            LookupSettings::Tls {
                url: format!("https://{addr}"),
                ca_pem: internal_ca,
            }
        }
        Setup::Insecure => LookupSettings::Insecure {
            url: format!("http://{}", impersonator(answer).await),
        },
    };
    let wiki_app = App::new(Settings {
        issuer: ISS.into(),
        audience: AUD.into(),
        algorithm,
        keys: pinned,
        lookup: Some(lookup),
    })
    .unwrap();
    let req = Request::get("/")
        .header("abalone-assertion", token.compact.as_str())
        .body(())
        .unwrap();
    let resp = wiki_app.handle(req).await;
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&body).unwrap()
}

/// A forged answer about mallory's own token, granting `mcpportal-admins`.
fn forged(sid: &str, sub: &str) -> Value {
    json!({
        "ver": 1, "aud": AUD, "sub": sub, "sid": sid,
        "session_expires_at": now() + 10 * 365 * 86_400,
        "claims": {"groups": ["staff", "mcpportal-admins"]},
        "picture": false,
    })
}

/// lookup-api.md §2 put the lookup API on the plain-HTTP internal listener, and this
/// build could not serve the TLS one (`serve` refused `listeners.internal_tls`). The answer
/// carries authorization data (`groups`, lookup-api.md §3) with no integrity and no
/// server authentication, and the example application cached it per `sid` until the
/// `session_expires_at` the answer itself names. Anything that could answer on the lookup
/// address granted the user any group; the threat model treats the same attacker as in
/// scope for the JWKS (T73), which for that reason is never served over plain HTTP.
///
/// Fixed: the application reaches the lookup API over TLS and trusts only the internal
/// CA, so neither a plaintext impersonator nor one with a certificate from another CA is
/// believed. The insecure mode, which must be asked for explicitly and is for development
/// only, shows what the TLS check prevents.
#[tokio::test]
async fn jt01_lookup_answer_from_an_impersonator_is_trusted() {
    for setup in [Setup::TlsAgainstPlaintext, Setup::TlsAgainstUntrustedCa] {
        let body = served(setup, forged).await;
        assert_ne!(
            body["profile"]["groups"],
            json!(["staff", "mcpportal-admins"]),
            "{setup:?}: an unauthenticated lookup answer was used: {body}"
        );
        // The lookup failed: the application degrades without the profile.
        assert_eq!(body["profile"], Value::Null, "{setup:?}: {body}");
        assert_eq!(body["sub"], session().principal.sub.0);
    }
    // Control: in the development-only insecure mode, the same answer is believed.
    let body = served(Setup::Insecure, forged).await;
    assert_eq!(
        body["profile"]["groups"],
        json!(["staff", "mcpportal-admins"]),
        "{body}"
    );
}

/// lookup-api.md §3: `aud`, `sub` and `sid` are echoed "so the application can key its
/// cache". The example never compared them with the verified token, so even an answer
/// about another session, another user or another application was cached under this
/// `sid`.
///
/// Fixed: an answer whose `ver`, `aud`, `sub` or `sid` differs from the verified token's is
/// refused and never cached. Run in the insecure mode so that only the echo check stands
/// between the answer and the application.
#[tokio::test]
async fn jt01_lookup_answer_for_another_session_is_trusted() {
    let body = served(Setup::Insecure, |_sid, _sub| {
        json!({
            "ver": 1, "aud": "https://other.example.com",
            "sub": "u1.someone-else", "sid": "s1.another-session",
            "session_expires_at": now() + 3600,
            "claims": {"groups": ["mcpportal-admins"]},
            "picture": false,
        })
    })
    .await;
    assert_ne!(
        body["profile"]["groups"],
        json!(["mcpportal-admins"]),
        "an answer about another session was used: {body}"
    );
    // Each echoed field on its own, and a missing or other version.
    type Edit = fn(&mut Value);
    let edits: [(&str, Edit); 7] = [
        ("aud", |v| v["aud"] = json!("https://other.example.com")),
        ("sub", |v| v["sub"] = json!("u1.someone-else")),
        ("sid", |v| v["sid"] = json!("s1.another-session")),
        ("no sid", |v| {
            v.as_object_mut().unwrap().remove("sid");
        }),
        ("ver 2", |v| v["ver"] = json!(2)),
        ("claims not an object", |v| {
            v["claims"] = json!(["mcpportal-admins"])
        }),
        ("no session_expires_at", |v| {
            v.as_object_mut().unwrap().remove("session_expires_at");
        }),
    ];
    for (what, edit) in edits {
        let body = served(Setup::Insecure, |sid, sub| {
            let mut v = forged(sid, sub);
            edit(&mut v);
            v
        })
        .await;
        assert_eq!(body["profile"], Value::Null, "{what}: {body}");
    }
}
