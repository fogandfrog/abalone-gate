//! Red-team findings against the OIDC login, the sign-in hop and back-channel logout
//! (docs/reviews/waveb-oidc.md). Each `rt_` test reproduced a finding and failed before
//! its fix (they were marked `#[ignore = "red-team: <id>"]` until then); the `fix_` tests
//! cover the cases the review asked for beyond the reproduction, and the `held_` tests
//! document attacks that held.
#![allow(
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod support;

use std::sync::atomic::Ordering;

use abalone_core::policy::{ClaimData, OriginHeader, ProviderIdentity, SessionState, UnixTime};
use abalone_core::secret::SecretBytes;
use abalone_oidc::cookies::{self, HOP, SESSION};
use abalone_oidc::endpoints::{Event, Handled};
use abalone_session::{Backend, CentralRecord, RecordType, SessionId};
use serde_json::{Value, json};
use support::*;

fn failed_reason(h: &Handled) -> Option<&'static str> {
    h.events.iter().find_map(|e| match e {
        Event::LoginFailed { reason, .. } | Event::HopFailed { reason, .. } => Some(*reason),
        Event::BackchannelRejected { reason, .. } => Some(*reason),
        _ => None,
    })
}

fn sid(v: &str) -> SessionId {
    SessionId::from_bytes(cookies::decode32(v).unwrap()).unwrap()
}

async fn state_of<B: Backend>(
    w: &World<B>,
    cookie: &str,
    origin: &str,
    t: UnixTime,
) -> SessionState {
    w.svc
        .sessions()
        .load_for_request(&sid(cookie), origin, t)
        .await
}

/// `/.abalone/signin` on app.test, then the first hop visit. Returns the hop response.
async fn start<B: Backend>(w: &World<B>, b: &mut Browser, rd: &str, t: UnixTime) -> Handled {
    let url = format!(
        "https://app.test/.abalone/signin?rd={}",
        url::form_urlencoded::byte_serialize(rd.as_bytes()).collect::<String>()
    );
    let h = b.send(&w.svc, Req::get(&url), t).await;
    assert_eq!(status(&h), 302);
    b.send(&w.svc, Req::get(&location(&h)), t).await
}

/// IdP round trip and the provider callback. Returns the callback response.
async fn callback<B: Backend>(
    w: &World<B>,
    b: &mut Browser,
    to_idp: &Handled,
    t: UnixTime,
) -> Handled {
    assert_eq!(status(to_idp), 302, "{:?}", to_idp.events);
    let q = w.idp_a.authorize(&location(to_idp));
    b.send(
        &w.svc,
        Req::get(&format!("{AUTH}/.abalone/oidc/callback/idp-a?{q}")),
        t,
    )
    .await
}

/// A full login on app.test through idp-a; returns the origin session cookie.
async fn login<B: Backend>(w: &World<B>, b: &mut Browser, t: UnixTime) -> String {
    let to = start(w, b, "/", t).await;
    let cb = callback(w, b, &to, t).await;
    assert_eq!(status(&cb), 302, "{:?}", cb.events);
    let done = b.send(&w.svc, Req::get(&location(&cb)), t).await;
    assert_eq!(status(&done), 302, "{:?}", done.events);
    b.cookie("app.test", SESSION).unwrap()
}

async fn backchannel<B: Backend>(w: &World<B>, provider: &str, token: &str) -> Handled {
    Browser::default()
        .send(
            &w.svc,
            Req::post(
                &format!("{AUTH}/.abalone/oidc/backchannel-logout/{provider}"),
                OriginHeader::Absent,
                &format!("logout_token={token}"),
            ),
            now(),
        )
        .await
}

// ---- RT-OIDC-1: the jti is burned before the revocation succeeds ----------------------

/// endpoints.md §3.4: a logout token whose revocation could not be applied (store timeout,
/// `WAIT` short) is answered 503, so the provider retries it. The retry must revoke; today
/// the `jti` was recorded before the revocation failed, so the retry is refused as a
/// replay and the session survives the provider's logout.
#[tokio::test]
async fn rt_backchannel_retry_after_store_failure_is_refused_as_replay() {
    let w = world_on("", FlakyBackend::default());
    let t = now();
    w.idp_a.knobs().sid = Some("psid-1".into());
    let mut b = Browser::default();
    let s = login(&w, &mut b, t).await;
    let token = w.idp_a.logout_token(|_, c| {
        c.insert("sid".into(), "psid-1".into());
    });
    // The store times out on reads while the logout is processed: 503, provider retries.
    w.svc
        .sessions()
        .backend()
        .fail_reads
        .store(true, Ordering::SeqCst);
    let first = backchannel(&w, "idp-a", &token).await;
    assert_eq!(status(&first), 503);
    w.svc
        .sessions()
        .backend()
        .fail_reads
        .store(false, Ordering::SeqCst);
    // The retry of the same, still valid token.
    let retry = backchannel(&w, "idp-a", &token).await;
    assert_eq!(
        status(&retry),
        200,
        "retry refused: {:?}",
        failed_reason(&retry)
    );
    assert_eq!(state_of(&w, &s, APP, t).await, SessionState::Absent);
}

/// endpoints.md §3.4: a revocation that succeeded but whose `jti` could not be recorded
/// is answered 503, so the provider retries and the marker is written; answering 200 would
/// leave the token replayable against a session the user signs in to afterwards.
#[tokio::test]
async fn backchannel_jti_not_recorded_is_retried() {
    let w = world_on("", FlakyBackend::default());
    let t = now();
    let mut b = Browser::default();
    let s = login(&w, &mut b, t).await;
    let token = w.idp_a.logout_token(|_, c| {
        c.insert("sub".into(), "alice".into());
    });
    let flag = |on| {
        w.svc
            .sessions()
            .backend()
            .fail_put_if_absent
            .store(on, Ordering::SeqCst);
    };
    flag(true);
    let first = backchannel(&w, "idp-a", &token).await;
    assert_eq!(status(&first), 503);
    assert_eq!(state_of(&w, &s, APP, t).await, SessionState::Absent);
    flag(false);
    // The provider's retry revokes again (nothing left) and records the marker; a further
    // replay is refused even after the user signed in again (a new ID token, issued after
    // the logout: one issued in the same second would be refused, endpoints.md §3.3).
    assert_eq!(status(&backchannel(&w, "idp-a", &token).await), 200);
    w.idp_a.knobs().mutate = Some(Box::new(|_, c| {
        let iat = c["iat"].as_u64().unwrap() + 1;
        c.insert("iat".into(), iat.into());
    }));
    let again = login(&w, &mut Browser::default(), t).await;
    assert_eq!(status(&backchannel(&w, "idp-a", &token).await), 400);
    assert!(matches!(
        state_of(&w, &again, APP, t).await,
        SessionState::Valid(_)
    ));
}

// ---- RT-OIDC-2: unauthenticated input consumes the JWKS refetch budget ----------------

fn forged_unknown_kid_token(kid: &str) -> String {
    let header = json!({"alg": "ES384", "typ": "logout+jwt", "kid": kid});
    format!(
        "{}.{}.{}",
        b64(header.to_string().as_bytes()),
        b64(b"{}"),
        b64(&[0u8; 96])
    )
}

/// The provider rotates to a new signing key (`kid` es-2) while Abalone's JWKS cache is
/// fresh. Without interference the unknown `kid` triggers the one refetch per 60 s and the
/// login succeeds (control). An anonymous POST of a garbage logout token with an unknown
/// `kid` to the back-channel endpoint spends that refetch first, so the legitimate login
/// fails; repeated every 59 s it keeps every login failing until the cached JWKS expires
/// (its `Cache-Control` max-age, up to 24 h).
#[tokio::test]
async fn rt_backchannel_unknown_kid_starves_jwks_refetch_after_rotation() {
    let rotate = |w: &World| {
        let mut k = w.idp_a.knobs();
        k.jwks_extra_kid = Some("es-2".into());
        k.mutate = Some(Box::new(|h, _| {
            h.insert("kid".into(), "es-2".into());
        }));
    };
    let t = now();
    // Control: rotation alone is absorbed by the unknown-kid refetch.
    let w = world("");
    login(&w, &mut Browser::default(), t).await;
    rotate(&w);
    login(&w, &mut Browser::default(), t).await;

    // Attack.
    let w = world("");
    login(&w, &mut Browser::default(), t).await; // JWKS cached (es-1, rs-1)
    let r = backchannel(&w, "idp-a", &forged_unknown_kid_token("zz-attacker")).await;
    assert_eq!(status(&r), 400);
    rotate(&w);
    let mut victim = Browser::default();
    let to = start(&w, &mut victim, "/", t).await;
    let cb = callback(&w, &mut victim, &to, t).await;
    assert_eq!(
        status(&cb),
        302,
        "legitimate login after rotation failed: {:?}",
        failed_reason(&cb)
    );
}

// ---- RT-OIDC-3: no login-start rate limit or pending-login ceiling --------------------

/// configuration.md §2.12 `login_starts_per_ip` (30/min, burst 30) and `max_pending_logins`,
/// threat-model T9: over either, 429. Nothing in the endpoints enforces them: every
/// `/.abalone/signin` (any GET, not only navigations) writes a hop record.
#[tokio::test]
async fn rt_login_starts_are_never_rate_limited() {
    let w = world("");
    let t = now();
    let mut b = Browser::default();
    let mut statuses = Vec::new();
    for _ in 0..200 {
        let h = b
            .send(&w.svc, Req::get("https://app.test/.abalone/signin"), t)
            .await;
        statuses.push(status(&h));
    }
    let hops = w.svc.sessions().backend().dump().len();
    assert!(
        statuses.contains(&429),
        "200 login starts from one address, {hops} records stored, no 429"
    );
}

// ---- RT-OIDC-4: back-channel logout crosses providers that share an issuer ------------

/// endpoints.md §3.4: "revoke every central session *of this provider*". Two providers may
/// share an issuer (two Logto applications on one tenant; `config validate` has no
/// uniqueness rule for `issuer`). A logout token for idp-a (aud = idp-a's client) revokes
/// a central session created by another provider with the same issuer, because the store
/// matches on issuer only.
#[tokio::test]
async fn rt_backchannel_revokes_other_provider_sharing_the_issuer() {
    let w = world("");
    let t = now();
    let other = CentralRecord {
        provider: "idp-c".parse().unwrap(),
        identity: ProviderIdentity {
            iss: w.idp_a.issuer.clone(),
            sub: "alice".into(),
        },
        provider_sid: None,
        auth_time: t,
        auth_time_asserted: true,
        claims: ClaimData {
            id_token: serde_json::Map::new(),
            userinfo: None,
        },
        groups: Vec::new(),
        id_token: SecretBytes::new(b"x".to_vec()),
        created_at: t,
        last_seen: t,
        absolute_expiry: UnixTime(t.0 + 3600),
    };
    let id = w.svc.sessions().create_central(other).await.unwrap();
    let r = backchannel(
        &w,
        "idp-a",
        &w.idp_a.logout_token(|_, c| {
            c.insert("sub".into(), "alice".into());
        }),
    )
    .await;
    assert_eq!(status(&r), 200);
    assert!(
        w.svc
            .sessions()
            .central_by_id(&id, t)
            .await
            .unwrap()
            .is_some(),
        "idp-c's session was revoked by idp-a's logout token"
    );
}

// ---- RT-OIDC-5: `sign_in` does not re-check the return path shape ----------------------

/// endpoints.md §2.1–§2.2: the return path is a path starting with `/` and not `//`.
/// `AuthService::sign_in` (the gate's entry point) only checks the leading `/`, so a
/// protocol-relative path handed to it becomes `Location: //evil.test/x` after login.
/// Today the gate passes canonical paths (which never start with `//`), so this is
/// defence in depth.
#[tokio::test]
async fn rt_sign_in_keeps_protocol_relative_return_path() {
    let w = world("");
    let t = now();
    let mut b = Browser::default();
    let h = sign_in(&w.svc, "app.test", "//evil.test/x", false, None, t)
        .await
        .unwrap();
    for c in abalone_oidc::endpoints::set_cookies(h.response.headers()) {
        let (pair, _) = c.split_once(';').unwrap();
        let (n, v) = pair.split_once('=').unwrap();
        if n == HOP {
            b.set("app.test", n, v);
        }
    }
    let to = b.send(&w.svc, Req::get(&location(&h)), t).await;
    let cb = callback(&w, &mut b, &to, t).await;
    let done = b.send(&w.svc, Req::get(&location(&cb)), t).await;
    assert_eq!(status(&done), 302);
    assert_eq!(location(&done), "/", "open redirect");
}

// ---- RT-OIDC-6: `auth_time` in the future satisfies every max_auth_age ------------------

/// endpoints.md §3.1 and §3.3: `max_auth_age` needs a provider-asserted, recent enough
/// `auth_time`. An ID token whose `auth_time` lies in the future (provider clock skew, or
/// a provider bug) is accepted unbounded; `now - auth_time` then saturates to 0 and the
/// session passes any `max_auth_age` for its whole lifetime, without re-authentication.
#[tokio::test]
async fn rt_future_auth_time_defeats_max_auth_age() {
    let w = world("");
    let t = now();
    w.idp_a.knobs().mutate = Some(Box::new(|_, c| {
        let future = c["iat"].as_u64().unwrap() + 86_400;
        c.insert("auth_time".into(), Value::from(future));
    }));
    let mut b = Browser::default();
    let to = start(&w, &mut b, "/", t).await;
    let cb = callback(&w, &mut b, &to, t).await;
    // Either refused at login...
    if status(&cb) != 302 {
        return;
    }
    w.idp_a.knobs().mutate = None;
    // ...or, an hour later, a route with max_auth_age = 60 s must send the user back to
    // the provider rather than straight to the app callback.
    let later = UnixTime(t.0 + 3600);
    let h = sign_in(&w.svc, "app.test", "/", false, Some(60), later)
        .await
        .unwrap();
    let hop = b.send(&w.svc, Req::get(&location(&h)), later).await;
    assert!(
        location(&hop).starts_with("https://idp-a.test/"),
        "re-authentication skipped: {}",
        location(&hop)
    );
}

// ---- RT-OIDC-7: discovered endpoints on another port of an allowed host ----------------

/// endpoints.md §3.3: discovered endpoints must use the issuer's port (443 here) unless
/// the provider lists another in `endpoint_ports`. A discovery document naming the token
/// endpoint on `idp-a.test:6379` (where the client secret would go) is refused before any
/// request reaches it. This test documented the opposite before the fix.
#[tokio::test]
async fn rt_info_discovered_endpoint_port_is_not_restricted() {
    let w = world("");
    w.idp_a.knobs().token_host = Some("idp-a.test:6379".into());
    let mut b = Browser::default();
    let t = now();
    let h = b
        .send(&w.svc, Req::get("https://app.test/.abalone/signin"), t)
        .await;
    let to = b.send(&w.svc, Req::get(&location(&h)), t).await;
    assert_eq!(status(&to), 502, "discovery with a foreign port accepted");
    assert_eq!(failed_reason(&to), Some("provider_unavailable"));
    assert!(
        !w.idp_a
            .log
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.contains(":6379")),
        "a request reached the discovered port"
    );
    // Explicitly allowed: the port is used.
    let w = world("endpoint_ports = [6379]");
    w.idp_a.knobs().token_host = Some("idp-a.test:6379".into());
    let mut b = Browser::default();
    let to = start(&w, &mut b, "/", t).await;
    let _ = callback(&w, &mut b, &to, t).await;
    assert!(
        w.idp_a
            .log
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.starts_with("POST https://idp-a.test:6379/token"))
    );
}

// ---- Attacks that held -----------------------------------------------------------------

/// Key-in-header: an ID token without `kid`, signed by the attacker, carrying its own
/// public key in `jwk`, is verified against the provider's JWKS only and refused.
#[tokio::test]
async fn held_embedded_jwk_header_is_ignored() {
    let w = world("");
    let attacker = Keys::generate();
    let mut b = Browser::default();
    let t = now();
    let to = start(&w, &mut b, "/", t).await;
    // The token endpoint returns a token the attacker signed (no `kid`, own `jwk`).
    let q = w.idp_a.authorize(&location(&to));
    let nonce = {
        let url = url::Url::parse(&location(&to)).unwrap();
        url.query_pairs()
            .find(|(k, _)| k == "nonce")
            .unwrap()
            .1
            .into_owned()
    };
    let claims = json!({"iss": w.idp_a.issuer, "sub": "mallory", "aud": "client-1",
        "exp": t.0 + 300, "iat": t.0, "nonce": nonce});
    let header = json!({"alg": "ES384", "typ": "JWT",
        "jwk": attacker.jwks()["keys"][0].clone()});
    w.idp_a.knobs().raw_id_token = Some(attacker.sign(&header, &claims));
    let cb = b
        .send(
            &w.svc,
            Req::get(&format!("{AUTH}/.abalone/oidc/callback/idp-a?{q}")),
            t,
        )
        .await;
    assert_eq!(failed_reason(&cb), Some("id_token_invalid"));
}

/// A provider-signed back-channel logout token is not accepted as an ID token, and an ID
/// token is not accepted as a logout token (nonce / events rules).
#[tokio::test]
async fn held_logout_token_and_id_token_are_not_interchangeable() {
    let w = world("");
    let t = now();
    let mut b = Browser::default();
    let to = start(&w, &mut b, "/", t).await;
    let q = w.idp_a.authorize(&location(&to));
    let lt = w.idp_a.logout_token(|h, c| {
        h.insert("typ".into(), "JWT".into());
        c.insert("sub".into(), "alice".into());
    });
    w.idp_a.knobs().raw_id_token = Some(lt);
    let cb = b
        .send(
            &w.svc,
            Req::get(&format!("{AUTH}/.abalone/oidc/callback/idp-a?{q}")),
            t,
        )
        .await;
    assert_eq!(failed_reason(&cb), Some("nonce_mismatch"));
    w.idp_a.knobs().raw_id_token = None;
    let id_token = w.idp_a.id_token("n");
    let r = backchannel(&w, "idp-a", &id_token).await;
    assert_eq!(status(&r), 400);
}

// ---- Fix coverage beyond the reproductions ----------------------------------------------

/// RT-OIDC-1: the revocation itself fails (`WAIT` reaches too few replicas, after the
/// deletes were applied): 503, the `jti` is not recorded, and the provider's retry is
/// answered 200. A replay after that success is refused.
#[tokio::test]
async fn fix_backchannel_retry_after_short_wait_then_replay_refused() {
    let w = world_on("", FlakyBackend::default());
    let t = now();
    w.idp_a.knobs().sid = Some("psid-1".into());
    let mut b = Browser::default();
    let s = login(&w, &mut b, t).await;
    let token = w.idp_a.logout_token(|_, c| {
        c.insert("sid".into(), "psid-1".into());
    });
    let backend = w.svc.sessions().backend();
    backend.fail_wait.store(true, Ordering::SeqCst);
    let first = backchannel(&w, "idp-a", &token).await;
    assert_eq!(status(&first), 503);
    backend.fail_wait.store(false, Ordering::SeqCst);
    let retry = backchannel(&w, "idp-a", &token).await;
    assert_eq!(status(&retry), 200, "{:?}", failed_reason(&retry));
    assert_eq!(state_of(&w, &s, APP, t).await, SessionState::Absent);
    let replay = backchannel(&w, "idp-a", &token).await;
    assert_eq!(status(&replay), 400);
    assert_eq!(failed_reason(&replay), Some("jti_replayed"));
}

/// CX-ST-01 (docs/reviews/waveb-oidc.md): the provider-session index a back-channel
/// logout reads fails to open. Not "no session": 503 with `store.unavailable` reason
/// `integrity`, no `session.revoked`, the session stays live and the `jti` is not
/// recorded, so once the index reads again the provider's retry revokes.
#[tokio::test]
async fn fix_backchannel_unreadable_index_answers_503() {
    let w = world("");
    let t = now();
    w.idp_a.knobs().sid = Some("psid-1".into());
    let mut b = Browser::default();
    let s = login(&w, &mut b, t).await;
    let sessions = w.svc.sessions();
    let name = sessions.sealer().index_names(&w.idp_a.issuer, "psid-1")[0];
    let hex: String = name.iter().map(|b| format!("{b:02x}")).collect();
    let key = sessions.key(RecordType::IdxProviderSid, &hex);
    let good = sessions.backend().raw_get(&key).unwrap();
    let mut bad = good.clone();
    *bad.0.last_mut().unwrap() ^= 1;
    sessions.backend().raw_put(&key, bad);
    let token = w.idp_a.logout_token(|_, c| {
        c.insert("sid".into(), "psid-1".into());
    });
    let first = backchannel(&w, "idp-a", &token).await;
    assert_eq!(status(&first), 503);
    assert!(
        first.events.iter().any(|e| matches!(
            e,
            Event::StoreUnavailable {
                reason: "integrity"
            }
        )),
        "{:?}",
        first.events
    );
    assert!(
        !first
            .events
            .iter()
            .any(|e| matches!(e, Event::SessionRevoked { .. }))
    );
    assert!(matches!(
        state_of(&w, &s, APP, t).await,
        SessionState::Valid(_)
    ));
    sessions.backend().raw_put(&key, good);
    let retry = backchannel(&w, "idp-a", &token).await;
    assert_eq!(status(&retry), 200, "{:?}", failed_reason(&retry));
    assert!(
        retry
            .events
            .iter()
            .any(|e| matches!(e, Event::SessionRevoked { count: 2, .. })),
        "{:?}",
        retry.events
    );
    assert_eq!(state_of(&w, &s, APP, t).await, SessionState::Absent);
}

/// RT-OIDC-2: a genuine logout token signed with a rotated key is accepted through the
/// back-channel's own refetch budget, and a login after an anonymous unknown-`kid` post
/// still refetches; the login's refetch also serves later logout tokens.
#[tokio::test]
async fn fix_rotation_refetch_budgets_are_per_token_class() {
    let t = now();
    let rotate = |w: &World| {
        let mut k = w.idp_a.knobs();
        k.jwks_extra_kid = Some("es-2".into());
        k.mutate = Some(Box::new(|h, _| {
            h.insert("kid".into(), "es-2".into());
        }));
    };
    // Genuine logout token after rotation, no login in between.
    let w = world("");
    let mut b = Browser::default();
    let s = login(&w, &mut b, t).await;
    rotate(&w);
    let token = w.idp_a.logout_token(|h, c| {
        h.insert("kid".into(), "es-2".into());
        c.insert("sub".into(), "alice".into());
    });
    let r = backchannel(&w, "idp-a", &token).await;
    assert_eq!(status(&r), 200, "{:?}", failed_reason(&r));
    assert_eq!(state_of(&w, &s, APP, t).await, SessionState::Absent);

    // Forged posts exhaust the back-channel budget only; the login refetches, and a
    // genuine logout token with the new kid then verifies from the refreshed cache.
    let w = world("");
    login(&w, &mut Browser::default(), t).await;
    for kid in ["zz-1", "zz-2"] {
        let r = backchannel(&w, "idp-a", &forged_unknown_kid_token(kid)).await;
        assert_eq!(status(&r), 400);
    }
    rotate(&w);
    let mut b = Browser::default();
    let s = login(&w, &mut b, t).await;
    let token = w.idp_a.logout_token(|h, c| {
        h.insert("kid".into(), "es-2".into());
        c.insert("sub".into(), "alice".into());
    });
    let r = backchannel(&w, "idp-a", &token).await;
    assert_eq!(status(&r), 200, "{:?}", failed_reason(&r));
    assert_eq!(state_of(&w, &s, APP, t).await, SessionState::Absent);
}

/// RT-OIDC-3: the bucket is per client address (as resolved by the proxy), a script
/// request over it gets the JSON form, a navigation the page; OIDC flow starts at the hop
/// count too; and the pending-login ceiling refuses every client once reached.
#[tokio::test]
async fn fix_login_start_limits() {
    use abalone_oidc::limits::LoginLimits;
    let t = now();
    let w = world("");
    let mut a = Browser::default();
    for _ in 0..30 {
        let h = a
            .send(&w.svc, Req::get("https://app.test/.abalone/signin"), t)
            .await;
        assert_eq!(status(&h), 302);
    }
    let over = a
        .send(&w.svc, Req::get("https://app.test/.abalone/signin"), t)
        .await;
    assert_eq!(status(&over), 429);
    assert_eq!(over.response.headers()["cache-control"], "no-store");
    assert!(
        over.response.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/html")
    );
    let json = a
        .send(
            &w.svc,
            Req::get("https://app.test/.abalone/signin").fetch(),
            t,
        )
        .await;
    assert_eq!(status(&json), 429);
    assert_eq!(
        &json.response.body()[..],
        br#"{"error":"too_many_requests"}"#
    );
    // Another client is unaffected; a minute refills the bucket.
    let mut other = Browser {
        ip: Some("198.51.100.7".parse().unwrap()),
        ..Browser::default()
    };
    login(&w, &mut other, t).await;
    let later = UnixTime(t.0 + 60);
    let h = a
        .send(&w.svc, Req::get("https://app.test/.abalone/signin"), later)
        .await;
    assert_eq!(status(&h), 302);

    // A flow start at the hop is a login start too.
    let w = world("");
    let mut b = Browser::default();
    let h = b
        .send(&w.svc, Req::get("https://app.test/.abalone/signin"), t)
        .await;
    for _ in 0..29 {
        let _ = b
            .send(&w.svc, Req::get("https://app.test/.abalone/signin"), t)
            .await;
    }
    let hop = b.send(&w.svc, Req::get(&location(&h)), t).await;
    assert_eq!(status(&hop), 429, "flow started over the rate");

    // Pending ceiling: 3 records (hop + flow + hop) and every client is refused.
    let w = world("");
    let svc = w.svc.with_login_limits(LoginLimits {
        starts_per_minute: 1000,
        max_pending: 3,
    });
    let mut b = Browser::default();
    let h = b
        .send(&svc, Req::get("https://app.test/.abalone/signin"), t)
        .await;
    assert_eq!(status(&h), 302);
    let hop = b.send(&svc, Req::get(&location(&h)), t).await;
    assert_eq!(status(&hop), 302);
    let h = b
        .send(&svc, Req::get("https://app.test/.abalone/signin"), t)
        .await;
    assert_eq!(status(&h), 302);
    let mut c = Browser {
        ip: Some("203.0.113.50".parse().unwrap()),
        ..Browser::default()
    };
    let h = c
        .send(&svc, Req::get("https://app.test/.abalone/signin"), t)
        .await;
    assert_eq!(status(&h), 429);
    // Once the hop TTL (300 s) has passed, the hops no longer count.
    let h = c
        .send(
            &svc,
            Req::get("https://app.test/.abalone/signin"),
            UnixTime(t.0 + 300),
        )
        .await;
    assert_eq!(status(&h), 302);
}

/// RT-OIDC-5: every non-canonical return path handed to `sign_in` is replaced by `/`;
/// canonical ones are kept.
#[tokio::test]
async fn fix_sign_in_return_paths() {
    let t = now();
    for (given, kept) in [
        ("//evil.test/x", "/"),
        ("/\\evil.test", "/"),
        ("/a\\b", "/"),
        ("/a/../b", "/"),
        ("/a//b", "/"),
        ("relative", "/"),
        ("/a b", "/"),
        ("/docs/page?x=1&y=2", "/docs/page?x=1&y=2"),
    ] {
        let w = world("");
        let mut b = Browser::default();
        let h = sign_in(&w.svc, "app.test", given, false, None, t)
            .await
            .unwrap();
        for c in abalone_oidc::endpoints::set_cookies(h.response.headers()) {
            let (pair, _) = c.split_once(';').unwrap();
            let (n, v) = pair.split_once('=').unwrap();
            b.set("app.test", n, v);
        }
        let to = b.send(&w.svc, Req::get(&location(&h)), t).await;
        let cb = callback(&w, &mut b, &to, t).await;
        let done = b.send(&w.svc, Req::get(&location(&cb)), t).await;
        assert_eq!(status(&done), 302);
        assert_eq!(location(&done), kept, "{given}");
    }
}

/// RT-OIDC-6: an `auth_time` within the clock leeway ahead is accepted and stored as now;
/// beyond the leeway past `iat` it is refused.
#[tokio::test]
async fn fix_auth_time_bounds() {
    let t = now();
    let w = world("");
    w.idp_a.knobs().mutate = Some(Box::new(|_, c| {
        let ahead = c["iat"].as_u64().unwrap() + 20;
        c.insert("auth_time".into(), Value::from(ahead));
    }));
    let mut b = Browser::default();
    let to = start(&w, &mut b, "/", t).await;
    let cb = callback(&w, &mut b, &to, t).await;
    assert_eq!(status(&cb), 302, "{:?}", failed_reason(&cb));
    let central = sid(&b
        .cookie("auth.test", "__Host-abalone-central-idp-a")
        .unwrap());
    let c = w
        .svc
        .sessions()
        .central_by_id(&central, t)
        .await
        .unwrap()
        .unwrap();
    assert!(c.auth_time <= t, "future auth_time stored");

    let w = world("");
    w.idp_a.knobs().mutate = Some(Box::new(|_, c| {
        let ahead = c["iat"].as_u64().unwrap() + 31;
        c.insert("auth_time".into(), Value::from(ahead));
    }));
    let mut b = Browser::default();
    let to = start(&w, &mut b, "/", t).await;
    let cb = callback(&w, &mut b, &to, t).await;
    assert_eq!(failed_reason(&cb), Some("id_token_invalid"));
}

/// Review observation: re-login with the same identity in the same browser revokes the
/// previous central session (`superseded`), so a copy of the old central cookie stops
/// working.
#[tokio::test]
async fn fix_relogin_supersedes_previous_central_session() {
    let w = world("");
    let t = now();
    let mut b = Browser::default();
    login(&w, &mut b, t).await;
    let old = b
        .cookie("auth.test", "__Host-abalone-central-idp-a")
        .unwrap();
    // Step-up: a re-authentication through the same browser.
    let h = sign_in(&w.svc, "app.test", "/", true, None, t)
        .await
        .unwrap();
    for c in abalone_oidc::endpoints::set_cookies(h.response.headers()) {
        let (pair, _) = c.split_once(';').unwrap();
        let (n, v) = pair.split_once('=').unwrap();
        b.set("app.test", n, v);
    }
    let to = b.send(&w.svc, Req::get(&location(&h)), t).await;
    let cb = callback(&w, &mut b, &to, t).await;
    assert_eq!(status(&cb), 302);
    assert!(cb.events.iter().any(|e| matches!(
        e,
        Event::SessionRevoked {
            reason: "superseded",
            ..
        }
    )));
    let new = b
        .cookie("auth.test", "__Host-abalone-central-idp-a")
        .unwrap();
    assert_ne!(new, old);
    assert!(
        w.svc
            .sessions()
            .central_by_id(&sid(&old), t)
            .await
            .unwrap()
            .is_none()
    );
}
