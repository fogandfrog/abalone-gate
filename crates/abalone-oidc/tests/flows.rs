//! End-to-end flows against the in-process IdP: login, cross-origin hop, logout and
//! back-channel logout, and every attack in the "Login and sessions" rows of
//! docs/security-requirements.md that this track owns.
// Helpers outside #[test] fns panic on purpose when a fixture is broken.
#![allow(
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::type_complexity
)]

mod support;

use abalone_core::policy::{OriginHeader, SessionState, UnixTime};
use abalone_oidc::cookies::{self, FLOW, HOP, SESSION};
use abalone_oidc::endpoints::{Event, Handled, safe_return_path};
use abalone_oidc::pages::CSP;
use abalone_session::SessionId;
use serde_json::Value;
use support::*;

fn central_cookie(p: &str) -> String {
    cookies::central_name(p)
}

/// Steps 1–2: sign-in hop start on `app_host` and the first visit at the auth origin.
async fn start(w: &World, b: &mut Browser, app_host: &str, rd: &str, t: UnixTime) -> Handled {
    let url = format!(
        "https://{app_host}/.abalone/signin?rd={}",
        url::form_urlencoded::byte_serialize(rd.as_bytes()).collect::<String>()
    );
    let h = b.send(&w.svc, Req::get(&url), t).await;
    assert_eq!(status(&h), 302);
    let hop = location(&h);
    assert!(
        hop.starts_with("https://auth.test/.abalone/hop?h="),
        "{hop}"
    );
    assert!(b.cookie(app_host, HOP).is_some());
    b.send(&w.svc, Req::get(&hop), t).await
}

/// The rest of a login at the IdP, through to the app callback. Returns the final response.
async fn finish(
    w: &World,
    b: &mut Browser,
    idp: &TestIdp,
    provider: &str,
    to_idp: &Handled,
    t: UnixTime,
) -> Handled {
    assert_eq!(status(to_idp), 302, "{:?}", to_idp.events);
    let cb_query = idp.authorize(&location(to_idp));
    let cb = b
        .send(
            &w.svc,
            Req::get(&format!(
                "{AUTH}/.abalone/oidc/callback/{provider}?{cb_query}"
            )),
            t,
        )
        .await;
    assert_eq!(status(&cb), 302, "{:?}", cb.events);
    assert!(b.cookie("auth.test", FLOW).is_none());
    let app_cb = location(&cb);
    b.send(&w.svc, Req::get(&app_cb), t).await
}

async fn login(w: &World, b: &mut Browser, t: UnixTime) -> String {
    let to_idp = start(w, b, "app.test", "/after?x=1", t).await;
    let done = finish(w, b, &w.idp_a, "idp-a", &to_idp, t).await;
    assert_eq!(status(&done), 302, "{:?}", done.events);
    assert_eq!(location(&done), "/after?x=1");
    assert_eq!(done.response.headers()["referrer-policy"], "no-referrer");
    b.cookie("app.test", SESSION).unwrap()
}

fn sid(v: &str) -> SessionId {
    SessionId::from_bytes(cookies::decode32(v).unwrap()).unwrap()
}

async fn state_of(w: &World, cookie: &str, origin: &str, t: UnixTime) -> SessionState {
    w.svc
        .sessions()
        .load_for_request(&sid(cookie), origin, t)
        .await
}

fn failed_reason(h: &Handled) -> Option<&'static str> {
    h.events.iter().find_map(|e| match e {
        Event::LoginFailed { reason, .. } => Some(*reason),
        Event::HopFailed { reason, .. } => Some(*reason),
        _ => None,
    })
}

// ---------------------------------------------------------------------------------------

#[tokio::test]
async fn full_login_then_second_origin_without_idp() {
    let w = world("");
    let mut b = Browser::default();
    let t = now();
    let s = login(&w, &mut b, t).await;
    let SessionState::Valid(v) = state_of(&w, &s, APP, t).await else {
        panic!()
    };
    assert_eq!(v.principal.idp.iss, "https://idp-a.test");
    assert_eq!(v.principal.idp.sub, "alice");
    assert!(b.cookie("auth.test", &central_cookie("idp-a")).is_some());
    assert!(b.cookie("app.test", HOP).is_none());
    // Second origin: the hop finds the central session, no IdP round trip.
    let before = w.idp_a.log.lock().unwrap().len();
    let to = start(&w, &mut b, "app2.test", "/", t).await;
    assert!(location(&to).starts_with("https://app2.test/.abalone/callback?code="));
    let done = b.send(&w.svc, Req::get(&location(&to)), t).await;
    assert_eq!(location(&done), "/");
    assert_eq!(w.idp_a.log.lock().unwrap().len(), before);
    let s2 = b.cookie("app2.test", SESSION).unwrap();
    assert!(matches!(
        state_of(&w, &s2, APP2, t).await,
        SessionState::Valid(_)
    ));
    // Each origin's cookie only works there.
    assert_eq!(state_of(&w, &s2, APP, t).await, SessionState::Absent);
}

#[tokio::test]
async fn rs256_provider_and_userinfo() {
    let w = world("fetch_userinfo = true\ngroups_claim = \"userinfo:groups\"");
    let mut b = Browser::default();
    let t = now();
    let s = login(&w, &mut b, t).await;
    let SessionState::Valid(v) = state_of(&w, &s, APP, t).await else {
        panic!()
    };
    assert_eq!(v.groups, vec!["from-userinfo".to_owned()]);
    // idp-b signs RS256.
    let to = start(&w, &mut b, "b.test", "/", t).await;
    let done = finish(&w, &mut b, &w.idp_b, "idp-b", &to, t).await;
    assert_eq!(status(&done), 302);
    let sb = b.cookie("b.test", SESSION).unwrap();
    let SessionState::Valid(vb) = state_of(&w, &sb, APP_B, t).await else {
        panic!()
    };
    assert_eq!(vb.provider.as_str(), "idp-b");
}

#[tokio::test]
async fn userinfo_subject_mismatch_fails() {
    let w = world("fetch_userinfo = true");
    w.idp_a.knobs().userinfo_sub = Some("mallory".into());
    let mut b = Browser::default();
    let t = now();
    let to = start(&w, &mut b, "app.test", "/", t).await;
    let cb_query = w.idp_a.authorize(&location(&to));
    let cb = b
        .send(
            &w.svc,
            Req::get(&format!("{AUTH}/.abalone/oidc/callback/idp-a?{cb_query}")),
            t,
        )
        .await;
    assert_eq!(status(&cb), 400);
    assert_eq!(failed_reason(&cb), Some("userinfo_subject_mismatch"));
}

#[tokio::test]
async fn provider_strings_with_control_characters_are_refused() {
    // identity-jwt.md §9: refused, not stripped, and no central session is created.
    for bad in ["alice\u{1}", "alice\nadmin", "alice\u{7f}", "alice\u{2028}"] {
        let w = world("");
        w.idp_a.knobs().sub = Some(bad.into());
        let mut b = Browser::default();
        let t = now();
        let to = start(&w, &mut b, "app.test", "/", t).await;
        let cb_query = w.idp_a.authorize(&location(&to));
        let cb = b
            .send(
                &w.svc,
                Req::get(&format!("{AUTH}/.abalone/oidc/callback/idp-a?{cb_query}")),
                t,
            )
            .await;
        assert_eq!(status(&cb), 400, "{bad:?}");
        assert_eq!(failed_reason(&cb), Some("provider_string_invalid"));
        assert!(b.cookie("auth.test", &central_cookie("idp-a")).is_none());
        assert!(b.cookie("auth.test", FLOW).is_none());
    }
}

#[tokio::test]
async fn callback_replay_csrf_and_mixup() {
    let w = world("");
    let t = now();
    let mut b = Browser::default();
    let to = start(&w, &mut b, "app.test", "/", t).await;
    let q = w.idp_a.authorize(&location(&to));
    let cb_url = format!("{AUTH}/.abalone/oidc/callback/idp-a?{q}");
    let flow_cookie = b.cookie("auth.test", FLOW).unwrap();

    // Login CSRF: the attacker's callback in a victim browser with another flow cookie.
    let mut victim = Browser::default();
    victim.set("auth.test", FLOW, &b64(&rand32()));
    let h = victim.send(&w.svc, Req::get(&cb_url), t).await;
    assert_eq!(failed_reason(&h), Some("state_mismatch"));
    // No cookie at all.
    let h = Browser::default().send(&w.svc, Req::get(&cb_url), t).await;
    assert_eq!(failed_reason(&h), Some("state_mismatch"));

    // Mix-up: the response delivered to idp-b's callback path.
    let mut c = b.clone();
    let h = c
        .send(
            &w.svc,
            Req::get(&format!("{AUTH}/.abalone/oidc/callback/idp-b?{q}")),
            t,
        )
        .await;
    assert_eq!(failed_reason(&h), Some("provider_mismatch"));
    // The flow was consumed by that attempt: a replay finds nothing.
    let h = b.send(&w.svc, Req::get(&cb_url), t).await;
    assert_eq!(failed_reason(&h), Some("flow_replayed"));
    assert_eq!(status(&h), 400);

    // Successful login, then replay of the same callback.
    let mut b = Browser::default();
    let to = start(&w, &mut b, "app.test", "/", t).await;
    let q = w.idp_a.authorize(&location(&to));
    let cb_url = format!("{AUTH}/.abalone/oidc/callback/idp-a?{q}");
    let saved = b.cookie("auth.test", FLOW).unwrap();
    assert_eq!(status(&b.send(&w.svc, Req::get(&cb_url), t).await), 302);
    b.set("auth.test", FLOW, &saved);
    let h = b.send(&w.svc, Req::get(&cb_url), t).await;
    assert_eq!(failed_reason(&h), Some("flow_replayed"));
    let _ = flow_cookie;
}

#[tokio::test]
async fn iss_parameter_rules_implicit_and_error_responses() {
    let w = world("");
    let t = now();
    let cases: Vec<(Box<dyn Fn(String) -> String>, &str)> = vec![
        // Missing iss from a provider that advertises RFC 9207.
        (
            Box::new(|q: String| {
                q.split('&')
                    .filter(|p| !p.starts_with("iss="))
                    .collect::<Vec<_>>()
                    .join("&")
            }),
            "iss_missing",
        ),
        (
            Box::new(|q: String| {
                q.replace(
                    "iss=https%3A%2F%2Fidp-a.test",
                    "iss=https%3A%2F%2Fidp-b.test",
                )
            }),
            "iss_mismatch",
        ),
        (
            Box::new(|q: String| format!("{q}&access_token=x")),
            "implicit_response",
        ),
        (
            Box::new(|q: String| {
                format!(
                    "{}&error=access_denied&error_description=%3Cscript%3E",
                    q.split('&')
                        .filter(|p| !p.starts_with("code="))
                        .collect::<Vec<_>>()
                        .join("&")
                )
            }),
            "provider_error",
        ),
        (
            Box::new(|q: String| format!("{q}&state=dup")),
            "state_mismatch",
        ),
    ];
    for (mutate, reason) in cases {
        let mut b = Browser::default();
        let to = start(&w, &mut b, "app.test", "/", t).await;
        let q = mutate(w.idp_a.authorize(&location(&to)));
        let h = b
            .send(
                &w.svc,
                Req::get(&format!("{AUTH}/.abalone/oidc/callback/idp-a?{q}")),
                t,
            )
            .await;
        assert_eq!(failed_reason(&h), Some(reason), "{q}");
        assert_eq!(status(&h), 400);
        let body = std::str::from_utf8(h.response.body()).unwrap();
        assert!(
            !body.contains("script"),
            "nothing from the request is echoed"
        );
        assert_eq!(h.response.headers()["content-security-policy"], CSP);
    }
    // Without RFC 9207 support a missing iss is accepted.
    w.idp_a.knobs().iss_supported = false;
    let mut b = Browser::default();
    let to = start(&w, &mut b, "app.test", "/", t).await;
    // Discovery is cached; this provider instance still requires iss. A fresh world shows
    // the relaxed rule.
    let _ = to;
    let w2 = world("");
    w2.idp_a.knobs().iss_supported = false;
    let mut b = Browser::default();
    let to = start(&w2, &mut b, "app.test", "/", t).await;
    let done = finish(&w2, &mut b, &w2.idp_a, "idp-a", &to, t).await;
    assert_eq!(status(&done), 302);
}

type Mut = fn(&mut serde_json::Map<String, Value>, &mut serde_json::Map<String, Value>);

#[tokio::test]
async fn malformed_id_token_classes_fail() {
    let t = now().0;
    let cases: Vec<(&str, Mut, &str)> = vec![
        (
            "wrong issuer",
            |_, c| {
                c.insert("iss".into(), "https://idp-b.test".into());
            },
            "id_token_invalid",
        ),
        (
            "wrong audience",
            |_, c| {
                c.insert("aud".into(), "other".into());
            },
            "id_token_invalid",
        ),
        (
            "extra audience",
            |_, c| {
                c.insert("aud".into(), serde_json::json!(["client-1", "other"]));
            },
            "id_token_invalid",
        ),
        (
            "azp mismatch",
            |_, c| {
                c.insert("azp".into(), "other".into());
            },
            "id_token_invalid",
        ),
        (
            "expired",
            |_, c| {
                let t = now().0;
                c.insert("exp".into(), (t - 120).into());
                c.insert("iat".into(), (t - 200).into());
            },
            "id_token_invalid",
        ),
        (
            "iat too old",
            |_, c| {
                c.insert("iat".into(), (now().0 - 1000).into());
            },
            "id_token_invalid",
        ),
        (
            "iat in future",
            |_, c| {
                c.insert("iat".into(), (now().0 + 1000).into());
            },
            "id_token_invalid",
        ),
        (
            "nonce mismatch",
            |_, c| {
                c.insert("nonce".into(), "x".repeat(43).into());
            },
            "nonce_mismatch",
        ),
        (
            "nonce missing",
            |_, c| {
                c.remove("nonce");
            },
            "nonce_mismatch",
        ),
        (
            "sub missing",
            |_, c| {
                c.remove("sub");
            },
            "id_token_invalid",
        ),
        (
            "sub too long",
            |_, c| {
                c.insert("sub".into(), "s".repeat(300).into());
            },
            "identifier_too_long",
        ),
        (
            "sub with NUL",
            |_, c| {
                c.insert("sub".into(), "a\u{0}b".into());
            },
            "provider_string_invalid",
        ),
        (
            "unknown kid",
            |h, _| {
                h.insert("kid".into(), "nope".into());
            },
            "id_token_invalid",
        ),
        (
            "RS256 outside allowlist",
            |h, _| {
                h.insert("alg".into(), "RS256".into());
                h.insert("kid".into(), "rs-1".into());
            },
            "id_token_invalid",
        ),
        (
            "ES384 header on the RSA key",
            |h, _| {
                h.insert("kid".into(), "rs-1".into());
            },
            "id_token_invalid",
        ),
    ];
    let _ = t;
    for (name, m, reason) in cases {
        let w = world("");
        w.idp_a.knobs().mutate = Some(Box::new(m));
        let mut b = Browser::default();
        let to = start(&w, &mut b, "app.test", "/", now()).await;
        let q = w.idp_a.authorize(&location(&to));
        let h = b
            .send(
                &w.svc,
                Req::get(&format!("{AUTH}/.abalone/oidc/callback/idp-a?{q}")),
                now(),
            )
            .await;
        assert_eq!(failed_reason(&h), Some(reason), "{name}");
        assert!(
            b.cookie("auth.test", &central_cookie("idp-a")).is_none(),
            "{name}"
        );
    }
}

/// One login through the callback with the ID token rewritten by `m` and the JWKS by `j`:
/// the `auth.login.failed` reason, or `None` when the callback signs in.
async fn callback_outcome(m: Option<Mut>, j: Option<fn(&mut Value)>) -> Option<&'static str> {
    let w = world("");
    if let Some(m) = m {
        w.idp_a.knobs().mutate = Some(Box::new(m));
    }
    if let Some(j) = j {
        w.idp_a.knobs().jwks_mutate = Some(Box::new(j));
    }
    let mut b = Browser::default();
    let to = start(&w, &mut b, "app.test", "/", now()).await;
    let q = w.idp_a.authorize(&location(&to));
    let h = b
        .send(
            &w.svc,
            Req::get(&format!("{AUTH}/.abalone/oidc/callback/idp-a?{q}")),
            now(),
        )
        .await;
    let reason = failed_reason(&h);
    assert_eq!(
        b.cookie("auth.test", &central_cookie("idp-a")).is_some(),
        reason.is_none(),
        "{:?}",
        h.events
    );
    reason
}

/// endpoints.md §3.3 and resolution F5: each ID-token rule, at both sides of its
/// boundary where it has one (30 s leeway, 5-minute `iat` window).
#[tokio::test]
async fn id_token_rules_one_by_one() {
    const INVALID: Option<&str> = Some("id_token_invalid");
    let cases: Vec<(&str, Mut, Option<&str>)> = vec![
        (
            "exp 20 s ago (leeway)",
            |_, c| {
                c.insert("exp".into(), (now().0 - 20).into());
            },
            None,
        ),
        (
            "exp 40 s ago",
            |_, c| {
                c.insert("exp".into(), (now().0 - 40).into());
            },
            INVALID,
        ),
        (
            "exp as a fraction",
            |_, c| {
                let exp = format!("{}.5", now().0 + 300);
                c.insert("exp".into(), serde_json::from_str(&exp).unwrap());
            },
            INVALID,
        ),
        (
            "iat 20 s ahead (leeway)",
            |_, c| {
                c.insert("iat".into(), (now().0 + 20).into());
            },
            None,
        ),
        (
            "iat 40 s ahead",
            |_, c| {
                c.insert("iat".into(), (now().0 + 40).into());
            },
            INVALID,
        ),
        (
            "iat 320 s old (window and leeway)",
            |_, c| {
                c.insert("iat".into(), (now().0 - 320).into());
                c.insert("auth_time".into(), (now().0 - 320).into());
            },
            None,
        ),
        (
            "iat 340 s old",
            |_, c| {
                c.insert("iat".into(), (now().0 - 340).into());
                c.insert("auth_time".into(), (now().0 - 340).into());
            },
            INVALID,
        ),
        (
            "nbf 20 s ahead (leeway)",
            |_, c| {
                c.insert("nbf".into(), (now().0 + 20).into());
            },
            None,
        ),
        (
            "nbf 40 s ahead",
            |_, c| {
                c.insert("nbf".into(), (now().0 + 40).into());
            },
            INVALID,
        ),
        (
            "nbf as a string",
            |_, c| {
                c.insert("nbf".into(), now().0.to_string().into());
            },
            INVALID,
        ),
        (
            "exp missing",
            |_, c| {
                c.remove("exp");
            },
            INVALID,
        ),
        (
            "iat missing",
            |_, c| {
                c.remove("iat");
            },
            INVALID,
        ),
        (
            "iss missing",
            |_, c| {
                c.remove("iss");
            },
            INVALID,
        ),
        (
            "aud missing",
            |_, c| {
                c.remove("aud");
            },
            INVALID,
        ),
        (
            "iss as an array holding the issuer",
            |_, c| {
                c.insert("iss".into(), serde_json::json!(["https://idp-a.test"]));
            },
            INVALID,
        ),
        (
            "aud as a one-element array",
            |_, c| {
                c.insert("aud".into(), serde_json::json!(["client-1"]));
            },
            None,
        ),
        (
            "azp equal to client_id",
            |_, c| {
                c.insert("azp".into(), "client-1".into());
            },
            None,
        ),
        (
            "azp null",
            |_, c| {
                c.insert("azp".into(), Value::Null);
            },
            INVALID,
        ),
        (
            "nonce as a number",
            |_, c| {
                c.insert("nonce".into(), 7.into());
            },
            INVALID,
        ),
        (
            "nonce null",
            |_, c| {
                c.insert("nonce".into(), Value::Null);
            },
            INVALID,
        ),
        (
            "auth_time as a string",
            |_, c| {
                c.insert("auth_time".into(), now().0.to_string().into());
            },
            INVALID,
        ),
        (
            "auth_time 40 s after iat",
            |_, c| {
                c.insert("iat".into(), (now().0 - 60).into());
                c.insert("auth_time".into(), (now().0 - 20).into());
            },
            INVALID,
        ),
        (
            "sid as a number",
            |_, c| {
                c.insert("sid".into(), 7.into());
            },
            INVALID,
        ),
        (
            "unknown claims of any type",
            |_, c| {
                c.insert("x-custom".into(), serde_json::json!({"a": [1, null]}));
            },
            None,
        ),
        (
            "no kid while the JWKS has two keys",
            |h, _| {
                h.remove("kid");
            },
            INVALID,
        ),
        // configuration.md §2.11.1: a verified email whose domain fails UTS #46.
        (
            "verified email with an invalid domain",
            |_, c| {
                c.insert("email".into(), "alice@exa_mple.com".into());
            },
            Some("provider_string_invalid"),
        ),
        (
            "verified email with an empty label",
            |_, c| {
                c.insert("email".into(), "alice@example..com".into());
            },
            Some("provider_string_invalid"),
        ),
        (
            "unverified email with an invalid domain",
            |_, c| {
                c.insert("email".into(), "alice@exa_mple.com".into());
                c.insert("email_verified".into(), false.into());
            },
            None,
        ),
        (
            "verified email with a Unicode domain",
            |_, c| {
                c.insert("email".into(), "alice@b\u{fc}cher.example".into());
            },
            None,
        ),
    ];
    for (name, m, reason) in cases {
        assert_eq!(callback_outcome(Some(m), None).await, reason, "{name}");
    }
}

/// endpoints.md §3.3: the key is the JWKS entry with the token's `kid`, whose own `alg`,
/// `use` and `key_ops`, when present, must allow it and are never `null`; without `kid`,
/// only a one-key JWKS.
#[tokio::test]
async fn jwk_selection_rules() {
    const INVALID: Option<&str> = Some("id_token_invalid");
    let cases: Vec<(&str, Option<Mut>, fn(&mut Value), Option<&str>)> = vec![
        ("published as is", None, |_| {}, None),
        (
            "JWK alg differs from the header's",
            None,
            |s| s["keys"][0]["alg"] = "ES256".into(),
            INVALID,
        ),
        (
            "JWK alg unknown",
            None,
            |s| s["keys"][0]["alg"] = "ES384+".into(),
            INVALID,
        ),
        (
            "JWK without alg",
            None,
            |s| {
                s["keys"][0].as_object_mut().unwrap().remove("alg");
            },
            None,
        ),
        (
            "JWK for encryption",
            None,
            |s| s["keys"][0]["use"] = "enc".into(),
            INVALID,
        ),
        (
            "JWK key_ops with verify",
            None,
            |s| s["keys"][0]["key_ops"] = serde_json::json!(["verify"]),
            None,
        ),
        (
            "JWK key_ops without verify",
            None,
            |s| s["keys"][0]["key_ops"] = serde_json::json!(["encrypt"]),
            INVALID,
        ),
        // CX-VAL-01: `null` is not absent.
        (
            "JWK alg null",
            None,
            |s| s["keys"][0]["alg"] = Value::Null,
            INVALID,
        ),
        (
            "JWK use null",
            None,
            |s| s["keys"][0]["use"] = Value::Null,
            INVALID,
        ),
        (
            "JWK key_ops null",
            None,
            |s| s["keys"][0]["key_ops"] = Value::Null,
            INVALID,
        ),
        (
            "two JWKs with the token's kid",
            None,
            |s| {
                let k = s["keys"][0].clone();
                s["keys"].as_array_mut().unwrap().push(k);
            },
            INVALID,
        ),
        (
            "no kid, one-key JWKS",
            Some(|h, _| {
                h.remove("kid");
            }),
            |s| {
                s["keys"].as_array_mut().unwrap().truncate(1);
            },
            None,
        ),
    ];
    for (name, m, j, reason) in cases {
        assert_eq!(callback_outcome(m, Some(j)).await, reason, "{name}");
    }
}

#[tokio::test]
async fn none_and_hs256_tokens_fail() {
    let w = world("");
    let jwks = w.idp_a.keys.jwks();
    let x = jwks["keys"][0]["x"].as_str().unwrap().to_owned();
    let claims = |nonce: &str| {
        b64(
            serde_json::json!({"iss": "https://idp-a.test", "sub": "alice", "aud": "client-1",
            "exp": now().0 + 300, "iat": now().0, "nonce": nonce})
            .to_string()
            .as_bytes(),
        )
    };
    // alg none, unsigned.
    let none = format!("{}.{}.", b64(br#"{"alg":"none"}"#), claims("n"));
    // HS256 keyed with the public key material.
    let input = format!(
        "{}.{}",
        b64(br#"{"alg":"HS256","kid":"es-1"}"#),
        claims("n")
    );
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, x.as_bytes());
    let hs = format!(
        "{input}.{}",
        b64(aws_lc_rs::hmac::sign(&key, input.as_bytes()).as_ref())
    );
    for raw in [none, hs] {
        w.idp_a.knobs().raw_id_token = Some(raw);
        let mut b = Browser::default();
        let to = start(&w, &mut b, "app.test", "/", now()).await;
        let q = w.idp_a.authorize(&location(&to));
        let h = b
            .send(
                &w.svc,
                Req::get(&format!("{AUTH}/.abalone/oidc/callback/idp-a?{q}")),
                now(),
            )
            .await;
        assert_eq!(failed_reason(&h), Some("id_token_invalid"));
    }
}

#[tokio::test]
async fn required_claims_and_google_hd() {
    let w = world("required_claims = { email_verified = true, tenant = \"t1\" }");
    let mut b = Browser::default();
    let to = start(&w, &mut b, "app.test", "/", now()).await;
    let q = w.idp_a.authorize(&location(&to));
    let h = b
        .send(
            &w.svc,
            Req::get(&format!("{AUTH}/.abalone/oidc/callback/idp-a?{q}")),
            now(),
        )
        .await;
    assert_eq!(failed_reason(&h), Some("required_claim_mismatch"));
    w.idp_a.knobs().mutate = Some(Box::new(|_, c| {
        c.insert("tenant".into(), "t1".into());
    }));
    let to = start(&w, &mut b, "app.test", "/", now()).await;
    assert_eq!(
        status(&finish(&w, &mut b, &w.idp_a, "idp-a", &to, now()).await),
        302
    );
    // `"true"` is not `true`.
    w.idp_a.knobs().mutate = Some(Box::new(|_, c| {
        c.insert("tenant".into(), "t1".into());
        c.insert("email_verified".into(), "true".into());
    }));
    let mut b = Browser::default();
    let to = start(&w, &mut b, "app.test", "/", now()).await;
    let q = w.idp_a.authorize(&location(&to));
    let h = b
        .send(
            &w.svc,
            Req::get(&format!("{AUTH}/.abalone/oidc/callback/idp-a?{q}")),
            now(),
        )
        .await;
    assert_eq!(failed_reason(&h), Some("required_claim_mismatch"));

    // Google: the hd authorization parameter is only a hint; the claim must match.
    let w = world(
        "kind = \"google\"\nextra_authorize_params = { hd = \"example.com\" }\nend_session = false",
    );
    let mut b = Browser::default();
    let to = start(&w, &mut b, "app.test", "/", now()).await;
    assert!(location(&to).contains("hd=example.com"));
    let q = w.idp_a.authorize(&location(&to));
    let h = b
        .send(
            &w.svc,
            Req::get(&format!("{AUTH}/.abalone/oidc/callback/idp-a?{q}")),
            now(),
        )
        .await;
    assert_eq!(failed_reason(&h), Some("required_claim_mismatch"));
    w.idp_a.knobs().mutate = Some(Box::new(|_, c| {
        c.insert("hd".into(), "example.com".into());
    }));
    let to = start(&w, &mut b, "app.test", "/", now()).await;
    assert_eq!(
        status(&finish(&w, &mut b, &w.idp_a, "idp-a", &to, now()).await),
        302
    );
}

#[tokio::test]
async fn email_verified_helper_is_strict() {
    use abalone_oidc::rp::verified_email;
    let m = |v: Value| v.as_object().unwrap().clone();
    assert_eq!(
        verified_email(&m(
            serde_json::json!({"email": "a@b.c", "email_verified": true})
        )),
        Some("a@b.c")
    );
    assert_eq!(
        verified_email(&m(
            serde_json::json!({"email": "a@b.c", "email_verified": "true"})
        )),
        None
    );
    assert_eq!(
        verified_email(&m(serde_json::json!({"email": "a@b.c"}))),
        None
    );
    assert_eq!(
        verified_email(&m(
            serde_json::json!({"email": "a@x@b.c", "email_verified": true})
        )),
        None
    );
    assert_eq!(
        verified_email(&m(
            serde_json::json!({"email": "@b.c", "email_verified": true})
        )),
        None
    );
}

#[tokio::test]
async fn reauthentication_requires_fresh_auth_time() {
    let w = world("");
    let t = now();
    let mut b = Browser::default();
    login(&w, &mut b, t).await;
    // A hop with max_auth_age forces prompt=login and checks auth_time.
    // Within max_auth_age the existing session is used without the provider.
    let h = sign_in(&w.svc, "app.test", "/", false, Some(60), t)
        .await
        .unwrap();
    let set = abalone_oidc::endpoints::set_cookies(h.response.headers());
    let v = set[0]
        .split_once('=')
        .unwrap()
        .1
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    b.set("app.test", HOP, &v);
    let to = b.send(&w.svc, Req::get(&location(&h)), t).await;
    assert!(location(&to).starts_with("https://app.test/.abalone/callback?code="));
    // Past it, the hop goes to the provider with prompt=login.
    let t = UnixTime(t.0 + 120);
    let h = sign_in(&w.svc, "app.test", "/", false, Some(60), t)
        .await
        .unwrap();
    // Install the hop cookie as the browser would.
    let set = abalone_oidc::endpoints::set_cookies(h.response.headers());
    let v = set[0]
        .split_once('=')
        .unwrap()
        .1
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    b.set("app.test", HOP, &v);
    let to = b.send(&w.svc, Req::get(&location(&h)), t).await;
    let loc = location(&to);
    assert!(
        loc.contains("prompt=login") && loc.contains("max_age=0"),
        "{loc}"
    );
    w.idp_a.knobs().mutate = Some(Box::new(|_, c| {
        c.insert("auth_time".into(), (now().0 - 3600).into());
    }));
    let q = w.idp_a.authorize(&loc);
    let r = b
        .send(
            &w.svc,
            Req::get(&format!("{AUTH}/.abalone/oidc/callback/idp-a?{q}")),
            t,
        )
        .await;
    assert_eq!(failed_reason(&r), Some("stale_authentication"));
    // Missing auth_time after a re-authentication request.
    w.idp_a.knobs().mutate = Some(Box::new(|_, c| {
        c.remove("auth_time");
    }));
    let h = sign_in(&w.svc, "app.test", "/", true, None, t)
        .await
        .unwrap();
    let to = b.send(&w.svc, Req::get(&location(&h)), t).await;
    let q = w.idp_a.authorize(&location(&to));
    let r = b
        .send(
            &w.svc,
            Req::get(&format!("{AUTH}/.abalone/oidc/callback/idp-a?{q}")),
            t,
        )
        .await;
    assert_eq!(failed_reason(&r), Some("stale_authentication"));
}

#[tokio::test]
async fn open_redirects_are_refused() {
    for (rd, want) in [
        ("//evil.example", "/"),
        ("https://evil.example/", "/"),
        ("/\\evil.example", "/"),
        ("/a\\b", "/"),
        ("evil", "/"),
        ("/ok?q=1", "/ok?q=1"),
        ("/sp ace", "/"),
    ] {
        assert_eq!(safe_return_path(rd), want, "{rd}");
    }
    assert_eq!(safe_return_path(&format!("/{}", "a".repeat(3000))), "/");
    let w = world("");
    let mut b = Browser::default();
    let t = now();
    let to = start(&w, &mut b, "app.test", "//evil.example/x", t).await;
    let done = finish(&w, &mut b, &w.idp_a, "idp-a", &to, t).await;
    assert_eq!(location(&done), "/");
    // Post-logout redirect never comes from the request.
    let mut b = Browser::default();
    login(&w, &mut b, t).await;
    let h = b
        .send(
            &w.svc,
            Req::post(
                "https://app.test/.abalone/logout?post_logout_redirect_uri=https://evil",
                OriginHeader::Value(APP.into()),
                "",
            ),
            t,
        )
        .await;
    assert!(!location(&h).contains("evil"));
}

#[tokio::test]
async fn hop_rules() {
    let w = world("");
    let t = now();
    let mut b = Browser::default();
    let h = b
        .send(&w.svc, Req::get("https://app.test/.abalone/signin"), t)
        .await;
    let hop = location(&h);
    // First visit after 30 s fails.
    let late = b.send(&w.svc, Req::get(&hop), UnixTime(t.0 + 31)).await;
    assert_eq!(status(&late), 400);
    assert_eq!(failed_reason(&late), Some("hop_expired"));
    // A second visit fails.
    let h = b
        .send(&w.svc, Req::get("https://app.test/.abalone/signin"), t)
        .await;
    let hop = location(&h);
    assert_eq!(status(&b.send(&w.svc, Req::get(&hop), t).await), 302);
    let again = b.send(&w.svc, Req::get(&hop), t).await;
    assert_eq!(failed_reason(&again), Some("hop_revisited"));
    // Unknown hop id.
    let u = b
        .send(
            &w.svc,
            Req::get(&format!("{AUTH}/.abalone/hop?h={}", b64(&[0; 16]))),
            t,
        )
        .await;
    assert_eq!(failed_reason(&u), Some("hop_unknown"));
    // A hop whose target is not an app origin of its provider.
    use abalone_session::{HopId, HopRecord};
    for (target, provider) in [("https://evil.test", "idp-a"), (APP_B, "idp-a")] {
        let id = HopId::generate().unwrap();
        w.svc
            .sessions()
            .create_hop(HopRecord {
                hop_id: id.clone(),
                provider: provider.parse().unwrap(),
                target_origin: target.into(),
                return_path: "/".into(),
                state_digest: [0; 32],
                created_at: t,
                reauth: false,
                max_auth_age: None,
                visited: false,
            })
            .await
            .unwrap();
        let r = b
            .send(
                &w.svc,
                Req::get(&format!("{AUTH}/.abalone/hop?h={}", b64(&id.0))),
                t,
            )
            .await;
        assert_eq!(failed_reason(&r), Some("provider_mismatch"), "{target}");
    }
}

#[tokio::test]
async fn provider_binding_across_hosts() {
    // A session from provider B never satisfies a host whose provider is A; the hop
    // starts a login with A.
    let w = world("");
    let t = now();
    let mut b = Browser::default();
    let to = start(&w, &mut b, "b.test", "/", t).await;
    finish(&w, &mut b, &w.idp_b, "idp-b", &to, t).await;
    let sb = b.cookie("b.test", SESSION).unwrap();
    assert_eq!(state_of(&w, &sb, APP, t).await, SessionState::Absent);
    let to = start(&w, &mut b, "app.test", "/", t).await;
    assert!(location(&to).starts_with("https://idp-a.test/authorize"));
}

#[tokio::test]
async fn app_callback_code_attacks() {
    let w = world("");
    let t = now();
    let mut b = Browser::default();
    login(&w, &mut b, t).await;
    // Fresh code for app2, then attack it in various ways.
    let next = |b: &mut Browser| {
        let w = &w;
        let mut b = b.clone();
        async move {
            let to = start(w, &mut b, "app2.test", "/", t).await;
            (b, location(&to))
        }
    };
    // Code moved to another origin.
    let (mut b1, url) = next(&mut b).await;
    let moved = url.replace("https://app2.test", "https://app.test");
    let hop = b1.cookie("app2.test", HOP).unwrap();
    b1.set("app.test", HOP, &hop);
    let r = b1.send(&w.svc, Req::get(&moved), t).await;
    assert_eq!(failed_reason(&r), Some("origin_mismatch"));
    // Replay after use.
    let (mut b2, url) = next(&mut b).await;
    assert_eq!(status(&b2.send(&w.svc, Req::get(&url), t).await), 302);
    let hop_after = b2.cookie("app2.test", HOP);
    assert!(hop_after.is_none());
    let r = b2.send(&w.svc, Req::get(&url), t).await;
    assert_eq!(failed_reason(&r), Some("hop_unknown"));
    // Session swapping: the code redeemed in another browser (no hop cookie), and it is
    // consumed by that attempt.
    let (mut b3, url) = next(&mut b).await;
    let r = Browser::default().send(&w.svc, Req::get(&url), t).await;
    assert_eq!(failed_reason(&r), Some("state_mismatch"));
    let r = b3.send(&w.svc, Req::get(&url), t).await;
    assert_eq!(failed_reason(&r), Some("hop_unknown"));
    // 30-second code expiry.
    let (mut b4, url) = next(&mut b).await;
    let r = b4.send(&w.svc, Req::get(&url), UnixTime(t.0 + 31)).await;
    assert_eq!(failed_reason(&r), Some("code_expired"));
    // Garbage parameters.
    let r = b
        .send(
            &w.svc,
            Req::get("https://app.test/.abalone/callback?code=x&h=y"),
            t,
        )
        .await;
    assert_eq!(status(&r), 400);
}

#[tokio::test]
async fn fixation_and_subject_change() {
    let w = world("");
    let t = now();
    // A planted origin cookie is never valid and is replaced at login.
    let mut b = Browser::default();
    let planted = b64(&rand32());
    b.set("app.test", SESSION, &planted);
    let s = login(&w, &mut b, t).await;
    assert_ne!(s, planted);
    assert_eq!(state_of(&w, &planted, APP, t).await, SessionState::Absent);

    // Mallory's central cookie planted on the auth origin: the victim's login as alice
    // revokes it rather than reusing it (I14).
    let mut m = Browser::default();
    w.idp_a.knobs().sub = Some("mallory".into());
    let ms = login(&w, &mut m, t).await;
    let mc = m.cookie("auth.test", &central_cookie("idp-a")).unwrap();
    w.idp_a.knobs().sub = None;
    let mut v = Browser::default();
    v.set("auth.test", &central_cookie("idp-a"), &mc);
    // The hop would use mallory's central session; re-authentication is how the victim
    // gets their own: simulate with reauth.
    let h = sign_in(&w.svc, "app.test", "/", true, None, t)
        .await
        .unwrap();
    let set = abalone_oidc::endpoints::set_cookies(h.response.headers());
    v.set(
        "app.test",
        HOP,
        set[0].split_once('=').unwrap().1.split(';').next().unwrap(),
    );
    let to = v.send(&w.svc, Req::get(&location(&h)), t).await;
    let done = finish(&w, &mut v, &w.idp_a, "idp-a", &to, t).await;
    assert_eq!(status(&done), 302);
    assert_ne!(v.cookie("auth.test", &central_cookie("idp-a")).unwrap(), mc);
    assert_eq!(state_of(&w, &ms, APP, t).await, SessionState::Absent);
}

#[tokio::test]
async fn logout_rules() {
    let w = world("");
    let t = now();
    let mut b = Browser::default();
    let s = login(&w, &mut b, t).await;
    let url = "https://app.test/.abalone/logout";
    // GET never logs out; it renders the form with a CSRF token.
    let page = b.send(&w.svc, Req::get(url), t).await;
    assert_eq!(status(&page), 200);
    let body = std::str::from_utf8(page.response.body())
        .unwrap()
        .to_owned();
    let csrf = body
        .split("name=\"csrf\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_owned();
    assert!(matches!(
        state_of(&w, &s, APP, t).await,
        SessionState::Valid(_)
    ));
    // Missing or foreign Origin: 403.
    for origin in [
        OriginHeader::Absent,
        OriginHeader::Null,
        OriginHeader::Value("https://evil.test".into()),
        OriginHeader::Value(APP2.into()),
    ] {
        let r = b
            .send(&w.svc, Req::post(url, origin, &format!("csrf={csrf}")), t)
            .await;
        assert_eq!(status(&r), 403);
    }
    // Wrong CSRF token: 403.
    let r = b
        .send(
            &w.svc,
            Req::post(url, OriginHeader::Value(APP.into()), "csrf=AAAA"),
            t,
        )
        .await;
    assert_eq!(status(&r), 403);
    // No token and a cross-site Fetch Metadata: 403.
    let mut req = Req::post(url, OriginHeader::Value(APP.into()), "");
    req.site = Some("cross-site");
    assert_eq!(status(&b.send(&w.svc, req, t).await), 403);
    assert!(matches!(
        state_of(&w, &s, APP, t).await,
        SessionState::Valid(_)
    ));
    // Valid: revoked, cookie cleared, Clear-Site-Data, end-session with id_token_hint.
    let r = b
        .send(
            &w.svc,
            Req::post(
                url,
                OriginHeader::Value(APP.into()),
                &format!("csrf={csrf}"),
            ),
            t,
        )
        .await;
    assert_eq!(status(&r), 302);
    let loc = location(&r);
    assert!(loc.starts_with("https://idp-a.test/session/end?id_token_hint="));
    assert!(
        loc.contains("post_logout_redirect_uri=https%3A%2F%2Fauth.test%2F.abalone%2Flogged-out")
    );
    assert_eq!(
        r.response.headers()["clear-site-data"],
        "\"cache\", \"storage\""
    );
    assert!(b.cookie("app.test", SESSION).is_none());
    assert_eq!(state_of(&w, &s, APP, t).await, SessionState::Absent);
    assert!(
        r.events
            .iter()
            .any(|e| matches!(e, Event::SessionRevoked { count: 2, .. }))
    );
    // Only the GET carrying the provider's state clears the revoked cookie.
    let state = url::Url::parse(&loc)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    let callback = format!("{AUTH}/.abalone/logged-out?state={state}");
    let mut head = Req::get(&callback);
    head.method = http::Method::HEAD;
    for req in [Req::get("https://auth.test/.abalone/logged-out"), head] {
        let res = b.send(&w.svc, req, t).await;
        assert!(!res.response.headers().contains_key("set-cookie"));
        assert!(b.cookie("auth.test", &central_cookie("idp-a")).is_some());
    }
    let lo = b.send(&w.svc, Req::get(&callback), t).await;
    assert_eq!(status(&lo), 200);
    assert!(b.cookie("auth.test", &central_cookie("idp-a")).is_none());
}

/// endpoints.md §3.5: a GET to the logged-out page (reachable cross-site) keeps a central
/// cookie whose session is live, so it neither signs the browser out of single sign-on
/// nor orphans the session.
#[tokio::test]
async fn logged_out_keeps_live_central_cookie() {
    let w = world("");
    let t = now();
    let mut b = Browser::default();
    let s = login(&w, &mut b, t).await;
    let lo = b
        .send(&w.svc, Req::get(&format!("{AUTH}/.abalone/logged-out")), t)
        .await;
    assert_eq!(status(&lo), 403);
    assert!(b.cookie("auth.test", &central_cookie("idp-a")).is_some());
    assert!(matches!(
        state_of(&w, &s, APP, t).await,
        SessionState::Valid(_)
    ));
}

/// endpoints.md §3.3, §3.4: a back-channel logout that arrives while a login is between the
/// provider and the callback finds no session to revoke; the login, whose ID token was
/// issued before the logout, is then refused and leaves no session behind. A login whose
/// ID token postdates the logout succeeds.
#[tokio::test]
async fn backchannel_logout_during_login_refuses_it() {
    let w = world("");
    let t = now();
    let url = format!("{AUTH}/.abalone/oidc/backchannel-logout/idp-a");
    // The ID token was issued 5 s before the logout token.
    w.idp_a.knobs().mutate = Some(Box::new(|_, c| {
        let iat = c["iat"].as_u64().unwrap() - 5;
        c.insert("iat".into(), iat.into());
    }));
    let mut b = Browser::default();
    let to_idp = start(&w, &mut b, "app.test", "/", t).await;
    let token = w.idp_a.logout_token(|_, c| {
        c.insert("sub".into(), "alice".into());
    });
    let logout = Browser::default()
        .send(
            &w.svc,
            Req::post(&url, OriginHeader::Absent, &format!("logout_token={token}")),
            now(),
        )
        .await;
    assert_eq!(status(&logout), 200);
    let cb_query = w.idp_a.authorize(&location(&to_idp));
    let done = b
        .send(
            &w.svc,
            Req::get(&format!("{AUTH}/.abalone/oidc/callback/idp-a?{cb_query}")),
            t,
        )
        .await;
    assert_eq!(status(&done), 400);
    assert_eq!(
        failed_reason(&done),
        Some("logged_out_during_login"),
        "{:?}",
        done.events
    );
    assert!(b.cookie("auth.test", &central_cookie("idp-a")).is_none());
    assert!(
        w.svc
            .sessions()
            .list_central(100, now())
            .await
            .unwrap()
            .is_empty()
    );
    // A new login at the provider, after the logout, is a new session.
    w.idp_a.knobs().mutate = Some(Box::new(|_, c| {
        let iat = c["iat"].as_u64().unwrap() + 1;
        c.insert("iat".into(), iat.into());
    }));
    let mut b = Browser::default();
    login(&w, &mut b, t).await;
}

#[tokio::test]
async fn backchannel_logout_by_sid_and_sub() {
    let w = world("");
    let t = now();
    w.idp_a.knobs().sid = Some("psid-1".into());
    let mut b1 = Browser::default();
    let s1 = login(&w, &mut b1, t).await;
    w.idp_a.knobs().sid = Some("psid-2".into());
    let mut b2 = Browser::default();
    let s2 = login(&w, &mut b2, t).await;
    let url = format!("{AUTH}/.abalone/oidc/backchannel-logout/idp-a");
    let send = |token: String| {
        let w = &w;
        let url = url.clone();
        async move {
            let mut b = Browser::default();
            b.send(
                &w.svc,
                Req::post(&url, OriginHeader::Absent, &format!("logout_token={token}")),
                now(),
            )
            .await
        }
    };
    // Rejections.
    let bad: Vec<(&str, String)> = vec![
        (
            "wrong typ",
            w.idp_a.logout_token(|h, c| {
                h.insert("typ".into(), "JWT".into());
                c.insert("sid".into(), "psid-1".into());
            }),
        ),
        (
            "nonce",
            w.idp_a.logout_token(|_, c| {
                c.insert("nonce".into(), "n".into());
                c.insert("sid".into(), "psid-1".into());
            }),
        ),
        (
            "no events",
            w.idp_a.logout_token(|_, c| {
                c.remove("events");
                c.insert("sid".into(), "psid-1".into());
            }),
        ),
        ("no sub or sid", w.idp_a.logout_token(|_, _| {})),
        (
            "wrong aud",
            w.idp_a.logout_token(|_, c| {
                c.insert("aud".into(), "x".into());
                c.insert("sid".into(), "psid-1".into());
            }),
        ),
        (
            "other issuer's key",
            w.idp_b.logout_token(|_, c| {
                c.insert("iss".into(), "https://idp-a.test".into());
                c.insert("sid".into(), "psid-1".into());
            }),
        ),
        (
            "old iat",
            w.idp_a.logout_token(|_, c| {
                c.insert("iat".into(), (now().0 - 1000).into());
                c.insert("sid".into(), "psid-1".into());
            }),
        ),
        // Resolution F5: typed fields and the remaining rules.
        (
            "nonce null",
            w.idp_a.logout_token(|_, c| {
                c.insert("nonce".into(), Value::Null);
                c.insert("sid".into(), "psid-1".into());
            }),
        ),
        (
            "events not an object",
            w.idp_a.logout_token(|_, c| {
                c.insert("events".into(), serde_json::json!([]));
                c.insert("sid".into(), "psid-1".into());
            }),
        ),
        (
            "event member not an object",
            w.idp_a.logout_token(|_, c| {
                c.insert(
                    "events".into(),
                    serde_json::json!({"http://schemas.openid.net/event/backchannel-logout": "x"}),
                );
                c.insert("sid".into(), "psid-1".into());
            }),
        ),
        (
            "jti missing",
            w.idp_a.logout_token(|_, c| {
                c.remove("jti");
                c.insert("sid".into(), "psid-1".into());
            }),
        ),
        (
            "jti a number",
            w.idp_a.logout_token(|_, c| {
                c.insert("jti".into(), 7.into());
                c.insert("sid".into(), "psid-1".into());
            }),
        ),
        (
            "sub a number",
            w.idp_a.logout_token(|_, c| {
                c.insert("sub".into(), 7.into());
                c.insert("sid".into(), "psid-1".into());
            }),
        ),
        (
            "sid null",
            w.idp_a.logout_token(|_, c| {
                c.insert("sid".into(), Value::Null);
                c.insert("sub".into(), "alice".into());
            }),
        ),
        (
            "exp 40 s ago",
            w.idp_a.logout_token(|_, c| {
                c.insert("exp".into(), (now().0 - 40).into());
                c.insert("sid".into(), "psid-1".into());
            }),
        ),
        // CX-VAL-02: Back-Channel Logout 1.0 incorporating errata set 1, §2.4.
        (
            "exp missing",
            w.idp_a.logout_token(|_, c| {
                c.remove("exp");
                c.insert("sid".into(), "psid-1".into());
            }),
        ),
        (
            "exp null",
            w.idp_a.logout_token(|_, c| {
                c.insert("exp".into(), Value::Null);
                c.insert("sid".into(), "psid-1".into());
            }),
        ),
        (
            "iat missing",
            w.idp_a.logout_token(|_, c| {
                c.remove("iat");
                c.insert("sid".into(), "psid-1".into());
            }),
        ),
        (
            "iat 40 s ahead",
            w.idp_a.logout_token(|_, c| {
                c.insert("iat".into(), (now().0 + 40).into());
                c.insert("sid".into(), "psid-1".into());
            }),
        ),
        (
            "nbf 40 s ahead",
            w.idp_a.logout_token(|_, c| {
                c.insert("nbf".into(), (now().0 + 40).into());
                c.insert("sid".into(), "psid-1".into());
            }),
        ),
        (
            "iss as an array holding the issuer",
            w.idp_a.logout_token(|_, c| {
                c.insert("iss".into(), serde_json::json!(["https://idp-a.test"]));
                c.insert("sid".into(), "psid-1".into());
            }),
        ),
        (
            "azp mismatch",
            w.idp_a.logout_token(|_, c| {
                c.insert("azp".into(), "other".into());
                c.insert("sid".into(), "psid-1".into());
            }),
        ),
        (
            "no kid while the JWKS has two keys",
            w.idp_a.logout_token(|h, c| {
                h.remove("kid");
                c.insert("sid".into(), "psid-1".into());
            }),
        ),
    ];
    for (name, token) in bad {
        let r = send(token).await;
        assert_eq!(status(&r), 400, "{name}");
    }
    // Accepted shapes, for a session nobody holds: the `application/` media type
    // prefix in any case, `exp` within the leeway, `aud` as a one-element array.
    let accepted: Vec<(&str, String)> = vec![
        (
            "typ application/logout+jwt",
            w.idp_a.logout_token(|h, c| {
                h.insert("typ".into(), "Application/Logout+JWT".into());
                c.insert("sid".into(), "psid-none".into());
            }),
        ),
        (
            "exp 20 s ago",
            w.idp_a.logout_token(|_, c| {
                c.insert("exp".into(), (now().0 - 20).into());
                c.insert("sid".into(), "psid-none".into());
            }),
        ),
        (
            "aud array",
            w.idp_a.logout_token(|_, c| {
                c.insert("aud".into(), serde_json::json!(["client-1"]));
                c.insert("sub".into(), "nobody".into());
            }),
        ),
    ];
    for (name, token) in accepted {
        let r = send(token).await;
        assert_eq!(status(&r), 200, "{name}");
    }
    assert!(matches!(
        state_of(&w, &s1, APP, t).await,
        SessionState::Valid(_)
    ));
    // By sid: only that session.
    let token = w.idp_a.logout_token(|_, c| {
        c.insert("sid".into(), "psid-1".into());
    });
    let r = send(token.clone()).await;
    assert_eq!(status(&r), 200);
    assert_eq!(r.response.headers()["cache-control"], "no-store");
    assert_eq!(state_of(&w, &s1, APP, t).await, SessionState::Absent);
    assert!(matches!(
        state_of(&w, &s2, APP, t).await,
        SessionState::Valid(_)
    ));
    // jti replay.
    assert_eq!(status(&send(token).await), 400);
    // By sub at another issuer: nothing (scoping).
    let other = w.idp_b.logout_token(|_, c| {
        c.insert("sub".into(), "alice".into());
    });
    let r = {
        let mut b = Browser::default();
        b.send(
            &w.svc,
            Req::post(
                &format!("{AUTH}/.abalone/oidc/backchannel-logout/idp-b"),
                OriginHeader::Absent,
                &format!("logout_token={other}"),
            ),
            now(),
        )
        .await
    };
    assert_eq!(status(&r), 200);
    assert!(matches!(
        state_of(&w, &s2, APP, t).await,
        SessionState::Valid(_)
    ));
    // By sub at idp-a.
    let r = send(w.idp_a.logout_token(|_, c| {
        c.insert("sub".into(), "alice".into());
    }))
    .await;
    assert_eq!(status(&r), 200);
    assert_eq!(state_of(&w, &s2, APP, t).await, SessionState::Absent);
}

#[tokio::test]
async fn store_unavailable_fails_closed_and_idp_outage_keeps_sessions() {
    let w = world("");
    let t = now();
    let mut b = Browser::default();
    let s = login(&w, &mut b, t).await;
    // IdP down: existing sessions continue, new logins fail cleanly with 502.
    w.idp_a.knobs().down = true;
    assert!(matches!(
        state_of(&w, &s, APP, t).await,
        SessionState::Valid(_)
    ));
    let mut fresh = Browser::default();
    // Discovery is cached for 24 h, so the start succeeds; the token exchange does not.
    let to = start(&w, &mut fresh, "app.test", "/", t).await;
    w.idp_a.knobs().down = false;
    let q = w.idp_a.authorize(&location(&to));
    w.idp_a.knobs().down = true;
    let r = fresh
        .send(
            &w.svc,
            Req::get(&format!("{AUTH}/.abalone/oidc/callback/idp-a?{q}")),
            t,
        )
        .await;
    assert_eq!(status(&r), 502);
    assert_eq!(failed_reason(&r), Some("provider_unavailable"));
    // Cold start with the IdP down: 502 at the hop.
    let w2 = world("");
    w2.idp_a.knobs().down = true;
    let r = start(&w2, &mut Browser::default(), "app.test", "/", t).await;
    assert_eq!(status(&r), 502);
    // Store down: 503 everywhere, sessions unavailable (never valid).
    w.svc
        .sessions()
        .backend()
        .set_failure(Some(abalone_session::StoreError::Connection));
    assert_eq!(
        state_of(&w, &s, APP, t).await,
        SessionState::StoreUnavailable
    );
    let r = b
        .send(&w.svc, Req::get("https://app.test/.abalone/signin"), t)
        .await;
    assert_eq!(status(&r), 503);
    assert!(
        r.events
            .iter()
            .any(|e| matches!(e, Event::StoreUnavailable { .. }))
    );
}

#[tokio::test]
async fn flow_expiry() {
    let w = world("");
    let t = now();
    let mut b = Browser::default();
    let to = start(&w, &mut b, "app.test", "/", t).await;
    let q = w.idp_a.authorize(&location(&to));
    let r = b
        .send(
            &w.svc,
            Req::get(&format!("{AUTH}/.abalone/oidc/callback/idp-a?{q}")),
            UnixTime(t.0 + 601),
        )
        .await;
    assert_eq!(failed_reason(&r), Some("flow_expired"));
}

#[tokio::test]
async fn outbound_requests_stay_on_configured_hosts() {
    let w = world("");
    w.idp_a.knobs().token_host = Some("evil.test".into());
    let r = start(&w, &mut Browser::default(), "app.test", "/", now()).await;
    assert_eq!(status(&r), 502);
    for line in w.idp_a.log.lock().unwrap().iter() {
        assert!(line.contains("https://idp-a.test/"), "{line}");
    }
}

#[tokio::test]
async fn endpoints_404_off_browser_hosts_and_unknown_paths() {
    let w = world("");
    let t = now();
    let mut b = Browser::default();
    for url in [
        "https://other.test/.abalone/logout",
        "https://app.test/.abalone/hop?h=x",
        "https://app.test/.abalone/nope",
        "https://auth.test/.abalone/oidc/callback/unknown",
    ] {
        assert_eq!(
            status(&b.send(&w.svc, Req::get(url), t).await),
            404,
            "{url}"
        );
    }
    assert_eq!(
        status(
            &b.send(
                &w.svc,
                Req::get("https://app.test/.abalone/assets/abalone.css"),
                t
            )
            .await
        ),
        200
    );
}

fn token_request(body: &str) -> Req<'static> {
    let mut req = Req::post(
        "https://app.test/.abalone/logout/token",
        OriginHeader::Value(APP.into()),
        body,
    )
    .fetch();
    req.content_type = Some("application/json; charset=utf-8");
    req
}

#[tokio::test]
async fn logout_tokens_require_active_same_origin_session_and_strict_json() {
    let w = world("");
    let t = now();
    let mut b = Browser::default();
    assert_eq!(status(&b.send(&w.svc, token_request("{}"), t).await), 401);
    login(&w, &mut b, t).await;
    for origin in [
        OriginHeader::Absent,
        OriginHeader::Null,
        OriginHeader::Value(APP2.into()),
    ] {
        let mut req = token_request("{}");
        req.origin = origin;
        assert_eq!(status(&b.send(&w.svc, req, t).await), 403);
    }
    let mut req = token_request("{}");
    req.site = Some("cross-site");
    assert_eq!(status(&b.send(&w.svc, req, t).await), 403);
    let mut req = token_request("{}");
    req.content_type = Some("text/plain");
    assert_eq!(status(&b.send(&w.svc, req, t).await), 415);
    for bad in [
        "[300,null]",
        "[]",
        r#"{"expires_in":1801}"#,
        r#"{"expires_in":0}"#,
        r#"{"expires_in":-1}"#,
        r#"{"expires_in":5,"expires_in":10}"#,
        r#"{"expires_in":"10"}"#,
        r#"{"unknown":true}"#,
        r#"{"redirect_uri":"https://evil.test/"}"#,
        "!",
    ] {
        assert_eq!(status(&b.send(&w.svc, token_request(bad), t).await), 400);
    }
    for (body, seconds) in [
        ("{}", 300),
        (r#"{"expires_in":1800}"#, 1800),
        (r#"{"expires_in":600}"#, 600),
    ] {
        let h = b.send(&w.svc, token_request(body), t).await;
        assert_eq!(status(&h), 200);
        assert_eq!(h.response.headers()["cache-control"], "no-store");
        assert_eq!(h.response.headers()["content-type"], "application/json");
        let json: Value = serde_json::from_slice(h.response.body()).unwrap();
        assert_eq!(json["expires_in"], seconds);
        assert!(json["csrf_token"].as_str().unwrap().starts_with("v2."));
    }
}

#[tokio::test]
async fn logout_tokens_bind_session_expiry_and_payload() {
    let w = world("");
    let t = now();
    let mut b = Browser::default();
    let session = login(&w, &mut b, t).await;
    let logout = |value: &str| {
        Req::post(
            "https://app.test/.abalone/logout",
            OriginHeader::Value(APP.into()),
            &format!("csrf={value}"),
        )
        .fetch()
    };
    let r = b
        .send(&w.svc, token_request(r#"{"expires_in":1}"#), t)
        .await;
    let j: Value = serde_json::from_slice(r.response.body()).unwrap();
    let token = j["csrf_token"].as_str().unwrap();
    let mut other = Browser::default();
    login(&w, &mut other, t).await;
    assert_eq!(status(&other.send(&w.svc, logout(token), t).await), 403);
    let tampered = token.replacen("..", ".L2JhZA.", 1);
    assert_ne!(tampered, token);
    assert_eq!(status(&b.send(&w.svc, logout(&tampered), t).await), 403);
    let later = UnixTime(t.0 + 1);
    assert_eq!(status(&b.send(&w.svc, logout(token), later).await), 403);
    let cookie = format!("{SESSION}={}", b.cookie("app.test", SESSION).unwrap());
    let (mut meta, head) = request_meta(
        http::Method::POST,
        "https://app.test/.abalone/logout",
        OriginHeader::Value(APP.into()),
        Some("same-origin"),
        true,
        DEFAULT_IP.parse().unwrap(),
        &[("cookie", cookie)],
    );
    meta.fetch.html_errors = Some(true);
    let expired = w
        .svc
        .handle_public(&meta, &head, &logout(token).body, later)
        .await
        .unwrap();
    assert_eq!(status(&expired), 303);
    assert_eq!(location(&expired), "/.abalone/logout");
    assert!(matches!(
        state_of(&w, &session, APP, later).await,
        SessionState::Valid(_)
    ));
    let r = b.send(&w.svc, token_request("{}"), later).await;
    let j: Value = serde_json::from_slice(r.response.body()).unwrap();
    let fresh = j["csrf_token"].as_str().unwrap();
    assert_eq!(status(&b.send(&w.svc, logout(fresh), later).await), 302);
    assert_eq!(
        state_of(&w, &session, APP, later).await,
        SessionState::Absent
    );
    let repeated = b.send(&w.svc, logout(fresh), later).await;
    assert_eq!(status(&repeated), 302);
    assert_eq!(location(&repeated), format!("{AUTH}/.abalone/logged-out"));
    assert_eq!(
        status(&b.send(&w.svc, token_request("{}"), later).await),
        401
    );
}
