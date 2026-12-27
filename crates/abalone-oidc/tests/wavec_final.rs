//! Wave C final review findings on logout and back-channel logout: CX-FN-01 (a logout
//! whose revocation did not start reported success), CX-FN-03 (anonymous back-channel
//! posts fetched discovery and the JWKS without bound when the caches were cold or the
//! provider failing), CX-F3-03 (resetting those posts while their fetch ran started
//! another at once) and the security review's H2 (a back-channel logout by `sid` that
//! matches nothing, and logins whose ID token carries no `sid`, are now visible).
#![allow(
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod support;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use abalone_core::policy::{OriginHeader, SessionState, UnixTime};
use abalone_oidc::cookies::{self, SESSION};
use abalone_oidc::endpoints::{
    BACKCHANNEL_UNMATCHED_SID, BACKCHANNEL_UNMATCHED_SUB, Event, Handled, set_cookies,
};
use abalone_session::{Backend, SessionId};
use serde_json::json;
use support::*;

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

fn valid(s: &SessionState) -> bool {
    matches!(s, SessionState::Valid(_))
}

/// A full login on `host` (app.test or app2.test, provider idp-a); returns its origin
/// session cookie. With a central session already in the browser, the IdP is skipped.
async fn login_on<B: Backend>(w: &World<B>, b: &mut Browser, host: &str, t: UnixTime) -> String {
    let h = b
        .send(
            &w.svc,
            Req::get(&format!("https://{host}/.abalone/signin?rd=/")),
            t,
        )
        .await;
    assert_eq!(status(&h), 302);
    let mut r = b.send(&w.svc, Req::get(&location(&h)), t).await;
    assert_eq!(status(&r), 302, "{:?}", r.events);
    if location(&r).starts_with("https://idp-a.test/") {
        let q = w.idp_a.authorize(&location(&r));
        r = b
            .send(
                &w.svc,
                Req::get(&format!("{AUTH}/.abalone/oidc/callback/idp-a?{q}")),
                t,
            )
            .await;
        assert_eq!(status(&r), 302, "{:?}", r.events);
    }
    let done = b.send(&w.svc, Req::get(&location(&r)), t).await;
    assert_eq!(status(&done), 302, "{:?}", done.events);
    b.cookie(host, SESSION).unwrap()
}

fn logout_post(origin: &str) -> (String, OriginHeader) {
    (
        format!("{origin}/.abalone/logout"),
        OriginHeader::Value(origin.to_owned()),
    )
}

fn store_unavailable(h: &Handled) -> Vec<&'static str> {
    h.events
        .iter()
        .filter_map(|e| match e {
            Event::StoreUnavailable { reason } => Some(*reason),
            _ => None,
        })
        .collect()
}

fn revoked(h: &Handled) -> Option<(u32, &'static str)> {
    h.events.iter().find_map(|e| match e {
        Event::SessionRevoked { count, reason } => Some((*count, *reason)),
        _ => None,
    })
}

// ---- CX-FN-01 ----------------------------------------------------------------------------

/// CX-FN-01: reads work but no revocation connection can be had (every leased connection
/// busy until `redis_timeout`), so the revocation deletes nothing. Logout answered success
/// regardless: it cleared the cookie and redirected while the central session, and the
/// sibling origin's session derived from it, stayed valid. Now it answers the
/// `unavailable` page (503), keeps the cookies, sends no `Clear-Site-Data` and audits
/// `store.unavailable`; the retry, once the store answers, logs out as before.
#[tokio::test]
async fn cx_fn_01_logout_that_deleted_nothing_is_not_a_success() {
    let w = world_on("", FlakyBackend::default());
    let t = now();
    let mut b = Browser::default();
    let s1 = login_on(&w, &mut b, "app.test", t).await;
    let s2 = login_on(&w, &mut b, "app2.test", t).await;
    let central = cookies::central_name("idp-a");
    assert!(b.cookie("auth.test", &central).is_some());
    let backend = w.svc.sessions().backend();
    backend.fail_lease.store(true, Ordering::SeqCst);

    // App origin: the page form's POST and an application's POST without a token.
    let (url, origin) = logout_post(APP);
    for body in ["", "csrf"] {
        let body = if body.is_empty() {
            String::new()
        } else {
            let page = b.send(&w.svc, Req::get(&url), t).await;
            let html = std::str::from_utf8(page.response.body())
                .unwrap()
                .to_owned();
            let token = html
                .split("name=\"csrf\" value=\"")
                .nth(1)
                .unwrap()
                .split('"')
                .next()
                .unwrap()
                .to_owned();
            format!("csrf={token}")
        };
        let r = b
            .send(&w.svc, Req::post(&url, origin.clone(), &body), t)
            .await;
        assert_eq!(status(&r), 503, "{:?}", r.events);
        assert!(set_cookies(r.response.headers()).is_empty());
        assert!(r.response.headers().get("clear-site-data").is_none());
        assert!(r.response.headers().get("location").is_none());
        assert_eq!(store_unavailable(&r), vec!["timeout"]);
        assert_eq!(revoked(&r), None);
        assert_eq!(b.cookie("app.test", SESSION).as_deref(), Some(s1.as_str()));
    }
    // A script's POST gets the JSON form of the same answer.
    let r = b
        .send(&w.svc, Req::post(&url, origin.clone(), "").fetch(), t)
        .await;
    assert_eq!(status(&r), 503);
    assert_eq!(r.response.body().as_ref(), b"{\"error\":\"unavailable\"}");
    // Auth origin: the central cookie stays too.
    let (auth_url, auth_origin) = logout_post(AUTH);
    let r = b
        .send(&w.svc, Req::post(&auth_url, auth_origin.clone(), ""), t)
        .await;
    assert_eq!(status(&r), 503, "{:?}", r.events);
    assert!(set_cookies(r.response.headers()).is_empty());
    assert!(b.cookie("auth.test", &central).is_some());
    // Nothing was revoked: both origins still work.
    assert!(valid(&state_of(&w, &s1, APP, t).await));
    assert!(valid(&state_of(&w, &s2, APP2, t).await));

    // The store answers again: the retry logs out, the sibling origin's session ends.
    backend.fail_lease.store(false, Ordering::SeqCst);
    let r = b.send(&w.svc, Req::post(&url, origin, ""), t).await;
    assert_eq!(status(&r), 302, "{:?}", r.events);
    assert!(b.cookie("app.test", SESSION).is_none());
    assert_eq!(revoked(&r), Some((3, "user_logout")));
    assert_eq!(state_of(&w, &s1, APP, t).await, SessionState::Absent);
    assert_eq!(state_of(&w, &s2, APP2, t).await, SessionState::Absent);
}

/// CX-FN-01, unchanged path: a `WAIT` shortfall comes after the deletions, so the logout
/// completes (cookie cleared, redirect) and the shortfall is audited (configuration.md
/// §2.5).
#[tokio::test]
async fn cx_fn_01_replica_shortfall_after_deletion_still_logs_out() {
    let w = world_on("", FlakyBackend::default());
    let t = now();
    let mut b = Browser::default();
    let s1 = login_on(&w, &mut b, "app.test", t).await;
    let s2 = login_on(&w, &mut b, "app2.test", t).await;
    w.svc
        .sessions()
        .backend()
        .fail_wait
        .store(true, Ordering::SeqCst);
    let (url, origin) = logout_post(APP);
    let r = b.send(&w.svc, Req::post(&url, origin, ""), t).await;
    assert_eq!(status(&r), 302, "{:?}", r.events);
    assert!(b.cookie("app.test", SESSION).is_none());
    assert_eq!(
        r.response.headers()["clear-site-data"],
        "\"cache\", \"storage\""
    );
    assert_eq!(store_unavailable(&r), vec!["replication"]);
    assert_eq!(state_of(&w, &s1, APP, t).await, SessionState::Absent);
    assert_eq!(state_of(&w, &s2, APP2, t).await, SessionState::Absent);
}

// ---- CX-FN-03 ----------------------------------------------------------------------------

/// A structurally valid logout token with an allowed algorithm, an unknown `kid` and a
/// signature that cannot verify: what an anonymous caller can post.
fn forged(kid: &str) -> String {
    let header = json!({"alg": "ES384", "typ": "logout+jwt", "kid": kid});
    format!(
        "{}.{}.{}",
        b64(header.to_string().as_bytes()),
        b64(b"{}"),
        b64(&[0u8; 96])
    )
}

async fn post_logout_token<B: Backend>(w: &World<B>, token: &str) -> Handled {
    Browser::default()
        .send(
            &w.svc,
            Req::post(
                &format!("{AUTH}/.abalone/oidc/backchannel-logout/idp-a"),
                OriginHeader::Absent,
                &format!("logout_token={token}"),
            ),
            now(),
        )
        .await
}

/// Requests the test IdP received for `path`.
fn fetches(idp: &TestIdp, path: &str) -> usize {
    let want = format!("GET {}{path}", idp.issuer);
    idp.log
        .lock()
        .unwrap()
        .iter()
        .filter(|l| **l == want)
        .count()
}

const DISCOVERY: &str = "/.well-known/openid-configuration";
const JWKS: &str = "/jwks";

/// Attempts one budget may make within `elapsed` of its first failure: the waits are 1 s,
/// 2 s, 4 s… (rp::FETCH_RETRY_MIN doubling, at most 60 s).
fn attempts_within(elapsed: Duration) -> usize {
    let (mut attempts, mut at, mut wait) = (1, Duration::ZERO, Duration::from_secs(1));
    while at + wait <= elapsed {
        at += wait;
        attempts += 1;
        wait = (wait * 2).min(Duration::from_secs(60));
    }
    attempts
}

/// `n` forged logout tokens posted at once; every one is refused with 400.
async fn storm<B: Backend>(w: &Arc<World<B>>, n: usize) {
    let mut tasks = tokio::task::JoinSet::new();
    for i in 0..n {
        let w = Arc::clone(w);
        tasks.spawn(
            async move { status(&post_logout_token(&w, &forged(&format!("zz-{i}"))).await) },
        );
    }
    while let Some(s) = tasks.join_next().await {
        assert_eq!(s.unwrap(), 400);
    }
}

/// CX-FN-03: many anonymous back-channel posts at once, with forged tokens naming unknown
/// keys, against a cold cache with the provider failing, then a cold JWKS whose fetch
/// fails, then a cold JWKS with the provider working. Before the fix every post fetched
/// discovery and the JWKS itself, and failures left that open. Now each document is
/// fetched by one request at a time, the back-channel budget backs off after a failure,
/// and a JWKS just fetched is not fetched again for an unknown `kid`. A login is not
/// held back by the back-channel budget's failures.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cx_fn_03_concurrent_forged_logout_tokens_fetch_a_bounded_number_of_times() {
    const N: usize = 64;
    let w = Arc::new(world(""));
    let slow = Some(Duration::from_millis(50));

    // Cold caches, provider failing (slowly).
    {
        let mut k = w.idp_a.knobs();
        k.down = true;
        k.delay = slow;
    }
    let started = Instant::now();
    storm(&w, N).await;
    let bound = attempts_within(started.elapsed());
    assert!(
        fetches(&w.idp_a, DISCOVERY) <= bound,
        "{} discovery fetches for {N} posts (bound {bound})",
        fetches(&w.idp_a, DISCOVERY)
    );
    assert_eq!(fetches(&w.idp_a, JWKS), 0);

    // The provider is back; a login has its own budget and is not refused.
    w.idp_a.knobs().down = false;
    let mut b = Browser::default();
    login_on(&*w, &mut b, "app.test", now()).await;
    w.idp_a.log.lock().unwrap().clear();

    // A cold JWKS whose fetch fails (an unreadable document), discovery cached.
    let w = Arc::new(world(""));
    {
        let mut k = w.idp_a.knobs();
        k.delay = slow;
        k.jwks_mutate = Some(Box::new(|set| set["keys"] = json!("not keys")));
    }
    let started = Instant::now();
    storm(&w, N).await;
    let bound = attempts_within(started.elapsed());
    assert_eq!(fetches(&w.idp_a, DISCOVERY), 1);
    assert!(
        fetches(&w.idp_a, JWKS) <= bound,
        "{} JWKS fetches for {N} posts (bound {bound})",
        fetches(&w.idp_a, JWKS)
    );
    // A login still gets its own attempt, and succeeds once the JWKS reads again.
    w.idp_a.knobs().jwks_mutate = None;
    login_on(&*w, &mut Browser::default(), "app.test", now()).await;

    // A cold JWKS, provider working: one load, and at most one unknown-`kid` refetch per
    // minute for the back-channel class, however many storms follow within the minute.
    let w = Arc::new(world(""));
    w.idp_a.knobs().delay = slow;
    for _ in 0..3 {
        storm(&w, N).await;
        assert_eq!(fetches(&w.idp_a, DISCOVERY), 1);
        assert!(
            fetches(&w.idp_a, JWKS) <= 2,
            "{} JWKS fetches",
            fetches(&w.idp_a, JWKS)
        );
    }
}

// ---- CX-F3-03 ----------------------------------------------------------------------------

/// The slow provider's delay per response in the CX-F3-03 test: longer than the gap
/// between two resets, so every reset lands while a fetch is in flight.
const SLOW: Duration = Duration::from_millis(400);

/// `n` forged logout tokens posted at once, the `i`-th reset (its request future dropped,
/// as when the connection is reset) `(i + 1) × step` after the start: an attacker
/// resetting, one after another, the request that started the fetch the others wait for.
/// A post answered before its reset is refused with 400.
fn reset_storm<B: Backend>(w: &Arc<World<B>>, n: u32, step: Duration) -> tokio::task::JoinSet<()> {
    let mut tasks = tokio::task::JoinSet::new();
    for i in 0..n {
        let w = Arc::clone(w);
        tasks.spawn(async move {
            let token = forged(&format!("zz-{i}"));
            let post = post_logout_token(&w, &token);
            if let Ok(h) = tokio::time::timeout(step * (i + 1), post).await {
                assert_eq!(status(&h), 400);
            }
        });
    }
    tasks
}

/// CX-F3-03: forged back-channel posts against a slow provider, each reset while the
/// fetch it waits on is in flight: a cold cache with the provider failing, then a cold
/// JWKS with the provider working. Before the fix the request that held the fetch ran it
/// itself: resetting it cancelled the fetch without counting the failure, and the next
/// queued post started another at once, so fetches followed the resets instead of the
/// backoff, and a login or logout queued behind them waited through every one. Now the
/// fetch outlives the request that started it: the fetches stay within the backoff's
/// attempts (one load when it succeeds), and a legitimate request made during the storm
/// waits for the one fetch in flight at most, and gets its result.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cx_f3_03_reset_forged_posts_do_not_restart_provider_fetches() {
    const N: u32 = 64;
    const STEP: Duration = Duration::from_millis(25);
    // One fetch and generous scheduling slack; the queue the fix removes was N × STEP.
    let one_fetch = SLOW + Duration::from_secs(1);

    // Cold caches, the provider failing slowly. A login's hop (its first provider
    // request) arrives during the storm.
    let w = Arc::new(world(""));
    {
        let mut k = w.idp_a.knobs();
        k.down = true;
        k.delay = Some(SLOW);
    }
    let mut b = Browser::default();
    let signin = b
        .send(
            &w.svc,
            Req::get("https://app.test/.abalone/signin?rd=/"),
            now(),
        )
        .await;
    assert_eq!(status(&signin), 302);
    let started = Instant::now();
    let mut tasks = reset_storm(&w, N, STEP);
    tokio::time::sleep(STEP * 4).await;
    let before = fetches(&w.idp_a, DISCOVERY);
    let at = Instant::now();
    let hop = b.send(&w.svc, Req::get(&location(&signin)), now()).await;
    let (waited, during) = (at.elapsed(), fetches(&w.idp_a, DISCOVERY) - before);
    assert_eq!(status(&hop), 502, "{:?}", hop.events);
    assert!(
        during <= 1,
        "the login waited through {during} discovery fetches"
    );
    assert!(waited <= one_fetch, "the login waited {waited:?}");
    while let Some(t) = tasks.join_next().await {
        t.unwrap();
    }
    // The back-channel budget's attempts, and at most one of the login's own.
    let bound = attempts_within(started.elapsed()) + 1;
    assert!(
        fetches(&w.idp_a, DISCOVERY) <= bound,
        "{} discovery fetches for {N} reset posts (bound {bound})",
        fetches(&w.idp_a, DISCOVERY)
    );
    assert_eq!(fetches(&w.idp_a, JWKS), 0);

    // Discovery cached by a login's hop, a cold JWKS, the provider working slowly. A
    // valid logout token arrives during the storm.
    let w = Arc::new(world(""));
    w.idp_a.knobs().delay = Some(SLOW);
    let mut b = Browser::default();
    let signin = b
        .send(
            &w.svc,
            Req::get("https://app.test/.abalone/signin?rd=/"),
            now(),
        )
        .await;
    let hop = b.send(&w.svc, Req::get(&location(&signin)), now()).await;
    assert_eq!(status(&hop), 302, "{:?}", hop.events);
    assert_eq!(fetches(&w.idp_a, JWKS), 0);
    let token = w.idp_a.logout_token(|_, c| {
        c.insert("sub".into(), "alice".into());
    });
    let mut tasks = reset_storm(&w, N, STEP);
    tokio::time::sleep(STEP * 4).await;
    let before = fetches(&w.idp_a, JWKS);
    let at = Instant::now();
    let logout = post_logout_token(&w, &token).await;
    let (waited, during) = (at.elapsed(), fetches(&w.idp_a, JWKS) - before);
    assert_eq!(status(&logout), 200, "{:?}", logout.events);
    assert!(
        during <= 1,
        "the logout waited through {during} JWKS fetches"
    );
    assert!(waited <= one_fetch, "the logout waited {waited:?}");
    while let Some(t) = tasks.join_next().await {
        t.unwrap();
    }
    // One load, and at most the back-channel class's one unknown-`kid` refetch.
    assert_eq!(fetches(&w.idp_a, DISCOVERY), 1);
    assert!(
        fetches(&w.idp_a, JWKS) <= 2,
        "{} JWKS fetches for {N} reset posts",
        fetches(&w.idp_a, JWKS)
    );
}

// ---- H2 ----------------------------------------------------------------------------------

fn login_succeeded_sid(h: &Handled) -> Option<Option<bool>> {
    h.events.iter().find_map(|e| match e {
        Event::LoginSucceeded {
            backchannel_sid, ..
        } => Some(*backchannel_sid),
        _ => None,
    })
}

/// The callback response of a full login on app.test through idp-a.
async fn callback_of(w: &World, b: &mut Browser, t: UnixTime) -> Handled {
    let h = b
        .send(&w.svc, Req::get("https://app.test/.abalone/signin?rd=/"), t)
        .await;
    let to_idp = b.send(&w.svc, Req::get(&location(&h)), t).await;
    let q = w.idp_a.authorize(&location(&to_idp));
    b.send(
        &w.svc,
        Req::get(&format!("{AUTH}/.abalone/oidc/callback/idp-a?{q}")),
        t,
    )
    .await
}

/// Security review H2: a provider with back-channel logout whose ID tokens carry no `sid`
/// cannot be logged out by a logout token naming a `sid`. Such logins are accepted and
/// recorded (`backchannel_sid: false` in `auth.login.succeeded`), and a valid logout token
/// that matches no session is answered 200 with `session.revoked` count 0 and a reason
/// saying so, by `sid` or by `sub`.
#[tokio::test]
async fn h2_unmatched_backchannel_logout_and_sidless_logins_are_visible() {
    let t = now();
    let w = world("");
    // ID token without `sid`.
    let mut b = Browser::default();
    let cb = callback_of(&w, &mut b, t).await;
    assert_eq!(status(&cb), 302, "{:?}", cb.events);
    assert_eq!(login_succeeded_sid(&cb), Some(Some(false)));
    let done = b.send(&w.svc, Req::get(&location(&cb)), t).await;
    let s = b.cookie("app.test", SESSION).unwrap();
    assert_eq!(status(&done), 302);
    // The provider's logout token names a `sid`: nothing matches, and the event says so.
    let token = w.idp_a.logout_token(|_, c| {
        c.insert("sid".into(), "psid-unknown".into());
        c.insert("sub".into(), "alice".into());
    });
    let r = post_logout_token(&w, &token).await;
    assert_eq!(status(&r), 200);
    assert_eq!(revoked(&r), Some((0, BACKCHANNEL_UNMATCHED_SID)));
    assert!(valid(&state_of(&w, &s, APP, t).await));
    // By `sub` alone it matches and revokes.
    let token = w.idp_a.logout_token(|_, c| {
        c.insert("sub".into(), "alice".into());
    });
    let r = post_logout_token(&w, &token).await;
    assert_eq!(revoked(&r), Some((2, "provider_backchannel")));
    // A `sub` with no session.
    let token = w.idp_a.logout_token(|_, c| {
        c.insert("sub".into(), "nobody".into());
    });
    let r = post_logout_token(&w, &token).await;
    assert_eq!(status(&r), 200);
    assert_eq!(revoked(&r), Some((0, BACKCHANNEL_UNMATCHED_SUB)));

    // ID token with `sid`: recorded as such. Issued after alice's logout above, as a new
    // login's would be (one from the same second is refused, endpoints.md §3.3).
    w.idp_a.knobs().sid = Some("psid-1".into());
    w.idp_a.knobs().mutate = Some(Box::new(|_, c| {
        let iat = c["iat"].as_u64().unwrap() + 1;
        c.insert("iat".into(), iat.into());
    }));
    let cb = callback_of(&w, &mut Browser::default(), t).await;
    assert_eq!(login_succeeded_sid(&cb), Some(Some(true)));

    // A provider without back-channel logout: not applicable.
    let w = world("backchannel_logout = false");
    let cb = callback_of(&w, &mut Browser::default(), t).await;
    assert_eq!(status(&cb), 302, "{:?}", cb.events);
    assert_eq!(login_succeeded_sid(&cb), Some(None));
}
