//! The session suite, run against the memory backend always and against a real Redis when
//! `ABALONE_TEST_REDIS_URL` is set (skipped with a printed notice otherwise).
//! Rows: docs/security-requirements.md, "Login and sessions".

#![allow(clippy::arithmetic_side_effects)]

use std::time::Duration;

use abalone_core::policy::{ClaimData, ProviderIdentity, SessionState, UnixTime};
use abalone_core::secret::{Key32, SecretBytes};
use abalone_core::units::Id;

use super::*;

pub(crate) trait Raw: Backend {
    async fn raw_get(&self, key: &StoreKey) -> Option<Sealed>;
    async fn raw_put(&self, key: &StoreKey, value: Sealed);
    async fn raw_del(&self, key: &StoreKey);
    /// Every key and value under `prefix`.
    async fn dump(&self, prefix: &str) -> Vec<(Vec<u8>, Vec<u8>)>;
}

impl Raw for MemoryBackend {
    async fn raw_get(&self, key: &StoreKey) -> Option<Sealed> {
        MemoryBackend::raw_get(self, key)
    }
    async fn raw_put(&self, key: &StoreKey, value: Sealed) {
        MemoryBackend::raw_put(self, key, value);
    }
    async fn raw_del(&self, key: &StoreKey) {
        self.delete_many(std::slice::from_ref(key)).await.unwrap();
    }
    async fn dump(&self, prefix: &str) -> Vec<(Vec<u8>, Vec<u8>)> {
        MemoryBackend::dump(self)
            .into_iter()
            .filter(|(k, _)| k.starts_with(prefix.as_bytes()))
            .collect()
    }
}

impl Raw for RedisBackend {
    async fn raw_get(&self, key: &StoreKey) -> Option<Sealed> {
        match self
            .raw_command(redis::cmd("GET").arg(&key.0))
            .await
            .unwrap()
        {
            redis::Value::BulkString(b) => Some(Sealed(b)),
            _ => None,
        }
    }
    async fn raw_put(&self, key: &StoreKey, value: Sealed) {
        self.raw_command(redis::cmd("SET").arg(&key.0).arg(value.0))
            .await
            .unwrap();
    }
    async fn raw_del(&self, key: &StoreKey) {
        self.raw_command(redis::cmd("DEL").arg(&key.0))
            .await
            .unwrap();
    }
    async fn dump(&self, prefix: &str) -> Vec<(Vec<u8>, Vec<u8>)> {
        let keys = self
            .raw_command(redis::cmd("KEYS").arg(format!("{prefix}*")))
            .await
            .unwrap();
        let redis::Value::Array(keys) = keys else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for k in keys {
            let redis::Value::BulkString(k) = k else {
                continue;
            };
            if let Some(v) = self.raw_get(&StoreKey(k.clone())).await {
                out.push((k, v.0));
            }
        }
        out
    }
}

fn sealer() -> Sealer {
    Sealer::new(StoreKeys::derive(&Key32::new([0x42; 32]), None).unwrap())
}

pub(crate) fn unique_prefix() -> String {
    let r = HopId::generate().unwrap();
    format!("abalone-test:{}:", hex(&r.0))
}

fn settings(prefix: &str) -> SessionSettings {
    SessionSettings {
        key_prefix: prefix.to_owned(),
        ..SessionSettings::default()
    }
}

pub(crate) fn memory() -> Sessions<MemoryBackend> {
    Sessions::with_settings(MemoryBackend::new(), sealer(), settings(&unique_prefix()))
}

pub(crate) fn redis_url() -> Option<String> {
    let url = std::env::var("ABALONE_TEST_REDIS_URL").ok();
    if url.is_none() {
        eprintln!("SKIPPED: ABALONE_TEST_REDIS_URL is unset; Redis backend test not run");
    }
    url
}

pub(crate) fn redis() -> Option<Sessions<RedisBackend>> {
    let url = redis_url()?;
    let backend = RedisBackend::new(RedisSettings {
        url,
        username: None,
        password: None,
        ca_pem: None,
        timeout: Duration::from_millis(1500),
    })
    .unwrap();
    Some(Sessions::with_settings(
        backend,
        sealer(),
        settings(&unique_prefix()),
    ))
}

fn now() -> UnixTime {
    UnixTime::now()
}

fn pid(s: &str) -> Id {
    s.parse().unwrap()
}

fn central(provider: &str, iss: &str, sub: &str, psid: Option<&str>, t: UnixTime) -> CentralRecord {
    let mut id_token = serde_json::Map::new();
    id_token.insert("email".into(), "alice@example.com".into());
    CentralRecord {
        provider: pid(provider),
        identity: ProviderIdentity {
            iss: iss.into(),
            sub: sub.into(),
        },
        provider_sid: psid.map(Into::into),
        auth_time: t,
        auth_time_asserted: true,
        claims: ClaimData {
            id_token,
            userinfo: None,
        },
        groups: vec!["admins".into()],
        id_token: SecretBytes::new(b"eyJ-id-token-canary".to_vec()),
        created_at: t,
        last_seen: t,
        absolute_expiry: UnixTime(t.0 + 24 * 3600),
    }
}

const ORIGIN: &str = "https://app.example.com";
const ISS: &str = "https://idp.example.com";

struct Hop {
    id: HopId,
    state: Vec<u8>,
}

async fn hop<B: Backend>(s: &Sessions<B>, provider: &str, target: &str, t: UnixTime) -> Hop {
    let id = HopId::generate().unwrap();
    let state = SessionId::generate().unwrap().expose().to_vec();
    let digest: [u8; 32] = sha256(&state);
    s.create_hop(HopRecord {
        hop_id: id.clone(),
        provider: pid(provider),
        target_origin: target.into(),
        return_path: "/after?x=1".into(),
        state_digest: digest,
        created_at: t,
        reauth: false,
        max_auth_age: None,
        visited: false,
    })
    .await
    .unwrap();
    Hop { id, state }
}

/// Full sign-in: central session, hop, visit, code, redemption. Returns (central id,
/// origin id).
async fn sign_in<B: Backend>(
    s: &Sessions<B>,
    sub: &str,
    psid: Option<&str>,
    t: UnixTime,
) -> (SessionId, SessionId) {
    let cid = s
        .create_central(central("idp-a", ISS, sub, psid, t))
        .await
        .unwrap();
    let origin = sign_in_origin(s, &cid, ORIGIN, t).await;
    (cid, origin)
}

async fn sign_in_origin<B: Backend>(
    s: &Sessions<B>,
    cid: &SessionId,
    origin: &str,
    t: UnixTime,
) -> SessionId {
    let h = hop(s, "idp-a", origin, t).await;
    let HopVisit::First(rec) = s.visit_hop(&h.id, t).await.unwrap() else {
        panic!("first visit refused")
    };
    let code = s
        .create_code(CodeRecord {
            hop_id: rec.hop_id.clone(),
            provider: rec.provider.clone(),
            target_origin: rec.target_origin.clone(),
            central: cid.digest(),
            expires: UnixTime(t.0 + 30),
        })
        .await
        .unwrap();
    match s
        .redeem_code(&code, &h.id, &h.state, origin, t)
        .await
        .unwrap()
    {
        Redemption::Created {
            origin_id,
            return_path,
            ..
        } => {
            assert_eq!(return_path, "/after?x=1");
            origin_id
        }
        Redemption::Refused(r) => panic!("refused: {r}"),
    }
}

fn valid(state: &SessionState) -> bool {
    matches!(state, SessionState::Valid(_))
}

// ---------------------------------------------------------------------------------------

async fn full_sign_in_and_view<B: Raw>(s: Sessions<B>) {
    let t = now();
    let (cid, oid) = sign_in(&s, "alice", None, t).await;
    let SessionState::Valid(v) = s.load_for_request(&oid, ORIGIN, t).await else {
        panic!("not valid")
    };
    assert_eq!(v.central, cid.digest());
    assert_eq!(v.provider.as_str(), "idp-a");
    assert_eq!(v.principal.idp.sub, "alice");
    assert!(v.principal.sub.0.starts_with("u1.") && v.principal.sub.0.len() == 46);
    assert_eq!(v.groups, vec!["admins".to_owned()]);
    assert_eq!(v.absolute_expiry, UnixTime(t.0 + 24 * 3600));
    // Session bound to its origin.
    assert_eq!(
        s.load_for_request(&oid, "https://other.example.com", t)
            .await,
        SessionState::Absent
    );
    // The central id is not an origin session id.
    assert_eq!(
        s.load_for_request(&cid, ORIGIN, t).await,
        SessionState::Absent
    );
}

async fn fixation_unknown_ids_are_never_valid<B: Raw>(s: Sessions<B>) {
    let t = now();
    let planted = SessionId::generate().unwrap();
    assert_eq!(
        s.load_for_request(&planted, ORIGIN, t).await,
        SessionState::Absent
    );
    let (cid, _) = s
        .login_central(central("idp-a", ISS, "alice", None, t), Some(&planted), t)
        .await
        .unwrap();
    assert_ne!(cid.expose(), planted.expose());
    assert!(s.central_by_id(&planted, t).await.unwrap().is_none());
    assert!(s.central_by_id(&cid, t).await.unwrap().is_some());
}

async fn code_single_use_and_bound<B: Raw>(s: Sessions<B>) {
    let t = now();
    let cid = s
        .create_central(central("idp-a", ISS, "alice", None, t))
        .await
        .unwrap();
    let mk_code = |hop_id: HopId, provider: &str, target: &str, exp: u64| CodeRecord {
        hop_id,
        provider: pid(provider),
        target_origin: target.into(),
        central: cid.digest(),
        expires: UnixTime(exp),
    };
    // Replay: the second redemption finds neither hop nor code.
    let h = hop(&s, "idp-a", ORIGIN, t).await;
    assert!(matches!(
        s.visit_hop(&h.id, t).await.unwrap(),
        HopVisit::First(_)
    ));
    let code = s
        .create_code(mk_code(h.id.clone(), "idp-a", ORIGIN, t.0 + 30))
        .await
        .unwrap();
    assert!(matches!(
        s.redeem_code(&code, &h.id, &h.state, ORIGIN, t)
            .await
            .unwrap(),
        Redemption::Created { .. }
    ));
    assert!(matches!(
        s.redeem_code(&code, &h.id, &h.state, ORIGIN, t)
            .await
            .unwrap(),
        Redemption::Refused("hop_unknown")
    ));

    // Wrong hop cookie (login CSRF / session swapping): refused, and the hop is consumed.
    let h = hop(&s, "idp-a", ORIGIN, t).await;
    s.visit_hop(&h.id, t).await.unwrap();
    let code = s
        .create_code(mk_code(h.id.clone(), "idp-a", ORIGIN, t.0 + 30))
        .await
        .unwrap();
    assert!(matches!(
        s.redeem_code(&code, &h.id, b"attacker-state", ORIGIN, t)
            .await
            .unwrap(),
        Redemption::Refused("state_mismatch")
    ));
    assert!(matches!(
        s.redeem_code(&code, &h.id, &h.state, ORIGIN, t)
            .await
            .unwrap(),
        Redemption::Refused("hop_unknown")
    ));

    // Code redeemed on another origin.
    let h = hop(&s, "idp-a", ORIGIN, t).await;
    s.visit_hop(&h.id, t).await.unwrap();
    let code = s
        .create_code(mk_code(h.id.clone(), "idp-a", ORIGIN, t.0 + 30))
        .await
        .unwrap();
    assert!(matches!(
        s.redeem_code(&code, &h.id, &h.state, "https://evil.example.com", t)
            .await
            .unwrap(),
        Redemption::Refused("origin_mismatch")
    ));

    // Code minted for another hop.
    let h1 = hop(&s, "idp-a", ORIGIN, t).await;
    let h2 = hop(&s, "idp-a", ORIGIN, t).await;
    s.visit_hop(&h1.id, t).await.unwrap();
    s.visit_hop(&h2.id, t).await.unwrap();
    let code = s
        .create_code(mk_code(h1.id.clone(), "idp-a", ORIGIN, t.0 + 30))
        .await
        .unwrap();
    assert!(matches!(
        s.redeem_code(&code, &h2.id, &h2.state, ORIGIN, t)
            .await
            .unwrap(),
        Redemption::Refused("code_invalid")
    ));

    // Expired code (sealed expiry, independent of the store TTL).
    let h = hop(&s, "idp-a", ORIGIN, t).await;
    s.visit_hop(&h.id, t).await.unwrap();
    let code = s
        .create_code(mk_code(h.id.clone(), "idp-a", ORIGIN, t.0 + 30))
        .await
        .unwrap();
    assert!(matches!(
        s.redeem_code(&code, &h.id, &h.state, ORIGIN, UnixTime(t.0 + 31))
            .await
            .unwrap(),
        Redemption::Refused("code_expired")
    ));

    // Provider binding: a code naming provider B against a hop for provider A.
    let h = hop(&s, "idp-a", ORIGIN, t).await;
    s.visit_hop(&h.id, t).await.unwrap();
    let code = s
        .create_code(mk_code(h.id.clone(), "idp-b", ORIGIN, t.0 + 30))
        .await
        .unwrap();
    assert!(matches!(
        s.redeem_code(&code, &h.id, &h.state, ORIGIN, t)
            .await
            .unwrap(),
        Redemption::Refused("provider_mismatch")
    ));

    // Central session created by another provider than the code's.
    let cid_b = s
        .create_central(central("idp-b", "https://other-idp", "bob", None, t))
        .await
        .unwrap();
    let h = hop(&s, "idp-a", ORIGIN, t).await;
    s.visit_hop(&h.id, t).await.unwrap();
    let mut rec = mk_code(h.id.clone(), "idp-a", ORIGIN, t.0 + 30);
    rec.central = cid_b.digest();
    let code = s.create_code(rec).await.unwrap();
    assert!(matches!(
        s.redeem_code(&code, &h.id, &h.state, ORIGIN, t)
            .await
            .unwrap(),
        Redemption::Refused("session_invalid")
    ));

    // Unvisited hop (code forged before the hop was used): refused.
    let h = hop(&s, "idp-a", ORIGIN, t).await;
    let code = s
        .create_code(mk_code(h.id.clone(), "idp-a", ORIGIN, t.0 + 30))
        .await
        .unwrap();
    assert!(matches!(
        s.redeem_code(&code, &h.id, &h.state, ORIGIN, t)
            .await
            .unwrap(),
        Redemption::Refused("code_invalid")
    ));
}

async fn hop_visit_rules<B: Raw>(s: Sessions<B>) {
    let t = now();
    let h = hop(&s, "idp-a", ORIGIN, t).await;
    assert!(matches!(
        s.visit_hop(&h.id, UnixTime(t.0 + 31)).await.unwrap(),
        HopVisit::Expired
    ));
    let h = hop(&s, "idp-a", ORIGIN, t).await;
    assert!(matches!(
        s.visit_hop(&h.id, UnixTime(t.0 + 30)).await.unwrap(),
        HopVisit::First(_)
    ));
    assert!(matches!(
        s.visit_hop(&h.id, UnixTime(t.0 + 30)).await.unwrap(),
        HopVisit::Revisited
    ));
    assert!(matches!(
        s.visit_hop(&HopId([0; 16]), t).await.unwrap(),
        HopVisit::Unknown
    ));
    assert_eq!(HopVisit::Revisited.refusal(), Some("hop_revisited"));
}

async fn idle_and_absolute_expiry<B: Raw>(s: Sessions<B>) {
    let t = now();
    let (cid, oid) = sign_in(&s, "alice", None, t).await;
    let ckey = s.central_key(&cid.digest());
    let before = s.backend().raw_get(&ckey).await.unwrap();
    // Within the touch interval: no write.
    assert!(valid(
        &s.load_for_request(&oid, ORIGIN, UnixTime(t.0 + 59)).await
    ));
    assert_eq!(s.backend().raw_get(&ckey).await.unwrap(), before);
    // After 60 s: last_seen moves, absolute expiry does not.
    assert!(valid(
        &s.load_for_request(&oid, ORIGIN, UnixTime(t.0 + 61)).await
    ));
    let c = s
        .central_by_id(&cid, UnixTime(t.0 + 61))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(c.last_seen, UnixTime(t.0 + 61));
    assert_eq!(c.absolute_expiry, UnixTime(t.0 + 24 * 3600));
    // Idle: 2 h after the last touch.
    let r = s
        .check_request(&oid, ORIGIN, UnixTime(t.0 + 61 + 2 * 3600))
        .await;
    assert_eq!(r.state, SessionState::Absent);
    assert_eq!(r.expired, Some(ExpiryKind::Idle));
    // Keep it alive by touches every hour until the absolute expiry ends it.
    let mut at = t.0 + 61;
    while at + 3600 < t.0 + 24 * 3600 {
        at += 3600;
        assert!(
            valid(&s.load_for_request(&oid, ORIGIN, UnixTime(at)).await),
            "at {at}"
        );
    }
    let r = s
        .check_request(&oid, ORIGIN, UnixTime(t.0 + 24 * 3600))
        .await;
    assert_eq!(r.state, SessionState::Absent);
    assert_eq!(r.expired, Some(ExpiryKind::Absolute));
}

async fn late_origin_inherits_absolute_expiry<B: Raw>(s: Sessions<B>) {
    let t = now();
    let cid = s
        .create_central(central("idp-a", ISS, "alice", None, t))
        .await
        .unwrap();
    // Keep the central alive, then create an origin session 20 h later.
    let late = UnixTime(t.0 + 20 * 3600);
    let mut c = s.central_by_id(&cid, t).await.unwrap().unwrap();
    c.last_seen = UnixTime(late.0 - 10);
    let ckey = s.central_key(&cid.digest());
    s.backend()
        .raw_put(
            &ckey,
            s.seal(RecordType::Central, &ckey, &CentralWire::from(&c))
                .unwrap(),
        )
        .await;
    let oid = sign_in_origin(&s, &cid, ORIGIN, late).await;
    let SessionState::Valid(v) = s.load_for_request(&oid, ORIGIN, late).await else {
        panic!()
    };
    assert_eq!(v.absolute_expiry, UnixTime(t.0 + 24 * 3600));
    assert_eq!(
        s.load_for_request(&oid, ORIGIN, UnixTime(t.0 + 24 * 3600))
            .await,
        SessionState::Absent
    );
}

async fn concurrent_touches_never_extend<B: Raw>(s: Sessions<B>) {
    let t = now();
    let (cid, oid) = sign_in(&s, "alice", None, t).await;
    let at = UnixTime(t.0 + 120);
    let s = std::sync::Arc::new(s);
    let mut tasks = Vec::new();
    for _ in 0..16 {
        let s = s.clone();
        let oid = oid.clone();
        tasks.push(tokio::spawn(async move {
            s.load_for_request(&oid, ORIGIN, at).await
        }));
    }
    for task in tasks {
        assert!(valid(&task.await.unwrap()));
    }
    let c = s.central_by_id(&cid, at).await.unwrap().unwrap();
    assert_eq!(c.last_seen, at);
    assert_eq!(c.absolute_expiry, UnixTime(t.0 + 24 * 3600));
}

async fn revocation_ends_derived_sessions<B: Raw>(s: Sessions<B>) {
    let t = now();
    let (cid, oid) = sign_in(&s, "alice", None, t).await;
    let oid2 = sign_in_origin(&s, &cid, "https://second.example.com", t).await;
    assert_eq!(
        s.revoke_central(&cid.digest(), RevokeReason::UserLogout)
            .await
            .unwrap(),
        3
    );
    assert_eq!(
        s.load_for_request(&oid, ORIGIN, t).await,
        SessionState::Absent
    );
    assert_eq!(
        s.load_for_request(&oid2, "https://second.example.com", t)
            .await,
        SessionState::Absent
    );
    assert_eq!(
        s.revoke_central(&cid.digest(), RevokeReason::UserLogout)
            .await
            .unwrap(),
        0
    );

    // With the derived index deleted by hand, the origin record survives but is refused
    // because its central session is gone.
    let (cid, oid) = sign_in(&s, "bob", None, t).await;
    s.backend().raw_del(&s.derived_key(&cid.digest())).await;
    assert_eq!(
        s.revoke_central(&cid.digest(), RevokeReason::Admin)
            .await
            .unwrap(),
        1
    );
    assert!(
        s.backend()
            .raw_get(&s.origin_key(&oid.digest()))
            .await
            .is_some()
    );
    assert_eq!(
        s.load_for_request(&oid, ORIGIN, t).await,
        SessionState::Absent
    );
}

async fn list_central_finds_live_sessions<B: Raw>(s: Sessions<B>) {
    let t = now();
    assert!(s.list_central(10, t).await.unwrap().is_empty());
    let (alice, _) = sign_in(&s, "alice", None, t).await;
    let (bob, _) = sign_in(&s, "bob", None, t).await;
    let mut listed: Vec<(SessionDigest, String)> = s
        .list_central(10, t)
        .await
        .unwrap()
        .into_iter()
        .map(|(d, c)| (d, c.identity.sub))
        .collect();
    listed.sort_by(|a, b| a.1.cmp(&b.1));
    assert_eq!(
        listed,
        vec![
            (alice.digest(), "alice".to_owned()),
            (bob.digest(), "bob".to_owned())
        ]
    );
    // Origin sessions, hops and indexes are not central sessions; the limit holds.
    assert_eq!(s.list_central(1, t).await.unwrap().len(), 1);
    s.revoke_central(&alice.digest(), RevokeReason::Admin)
        .await
        .unwrap();
    let left = s.list_central(10, t).await.unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].0, bob.digest());
}

/// RF-02: `central_page` walks every central session with no cap, page by page (one
/// `SCAN` step per page on Redis, so this many sessions take several pages there), and
/// reads them as `list_central` does: an expired central record is skipped.
async fn central_page_walks_every_session<B: Raw>(s: Sessions<B>) {
    let t = now();
    let mut created = std::collections::HashSet::new();
    for i in 0..1_200 {
        let id = s
            .create_central(central("idp-a", ISS, &format!("user-{i}"), None, t))
            .await
            .unwrap();
        created.insert(id.digest());
    }
    // A session with an origin session: origin records are not central ones.
    let (with_origin, _) = sign_in(&s, "with-origin", None, t).await;
    let later = UnixTime(t.0 + 30 * 24 * 3600);
    let mut walked = std::collections::HashSet::new();
    let mut pages = 0;
    let mut cursor = Some(ScanCursor::START);
    while let Some(at) = cursor {
        let (page, next) = s.central_page(at, t).await.unwrap();
        walked.extend(page.into_iter().map(|(d, _)| d));
        pages += 1;
        cursor = next;
        assert!(pages < 100_000, "the walk does not end");
    }
    created.insert(with_origin.digest());
    assert_eq!(walked, created);
    // Read at a time past every session's expiry, the walk finds none.
    let mut cursor = Some(ScanCursor::START);
    while let Some(at) = cursor {
        let (page, next) = s.central_page(at, later).await.unwrap();
        assert!(page.is_empty());
        cursor = next;
    }
}

async fn subject_change_revokes_previous<B: Raw>(s: Sessions<B>) {
    let t = now();
    let (alice, alice_origin) = sign_in(&s, "alice", None, t).await;
    let (bob, revoked) = s
        .login_central(central("idp-a", ISS, "bob", None, t), Some(&alice), t)
        .await
        .unwrap();
    assert_eq!(
        revoked,
        Some(Revoked {
            count: 2,
            reason: RevokeReason::SubjectChanged
        })
    );
    assert_eq!(
        s.load_for_request(&alice_origin, ORIGIN, t).await,
        SessionState::Absent
    );
    // Same subject again: the previous session is superseded, not kept alive next to
    // the new one (a stolen central cookie does not survive the user's re-login).
    let bob_origin = sign_in_origin(&s, &bob, ORIGIN, t).await;
    let (bob2, revoked) = s
        .login_central(central("idp-a", ISS, "bob", None, t), Some(&bob), t)
        .await
        .unwrap();
    assert_eq!(
        revoked,
        Some(Revoked {
            count: 2,
            reason: RevokeReason::Superseded
        })
    );
    assert!(s.central_by_id(&bob, t).await.unwrap().is_none());
    assert_eq!(
        s.load_for_request(&bob_origin, ORIGIN, t).await,
        SessionState::Absent
    );
    assert!(s.central_by_id(&bob2, t).await.unwrap().is_some());
    // Another provider's session is never touched.
    let other = s
        .create_central(central("idp-b", "https://b", "carol", None, t))
        .await
        .unwrap();
    let (_, revoked) = s
        .login_central(central("idp-a", ISS, "dave", None, t), Some(&other), t)
        .await
        .unwrap();
    assert_eq!(revoked, None);
    assert!(s.central_by_id(&other, t).await.unwrap().is_some());
}

/// RT-OIDC-4: two providers on one issuer (two clients of one tenant). A provider-scoped
/// revocation leaves the other provider's sessions, and their index entries, in place;
/// the issuer-wide one (`sessions revoke --user`) takes both.
async fn provider_revocation_scoped_to_provider_id<B: Raw>(s: Sessions<B>) {
    let t = now();
    let (a, a_origin) = sign_in(&s, "alice", Some("psid-1"), t).await;
    let c = s
        .create_central(central("idp-c", ISS, "alice", Some("psid-1"), t))
        .await
        .unwrap();
    assert_eq!(
        s.revoke_for_provider(
            &pid("idp-c"),
            ISS,
            None,
            Some("psid-1"),
            RevokeReason::ProviderBackchannel
        )
        .await
        .unwrap(),
        1
    );
    assert!(s.central_by_id(&c, t).await.unwrap().is_none());
    assert!(valid(&s.load_for_request(&a_origin, ORIGIN, t).await));
    // idp-a's member is still in both indexes.
    assert_eq!(
        s.revoke_for_provider(
            &pid("idp-a"),
            ISS,
            Some("alice"),
            None,
            RevokeReason::ProviderBackchannel
        )
        .await
        .unwrap(),
        2
    );
    assert!(s.central_by_id(&a, t).await.unwrap().is_none());
    // Issuer-wide (admin): every provider with that issuer.
    let a2 = s
        .create_central(central("idp-a", ISS, "bob", None, t))
        .await
        .unwrap();
    let c2 = s
        .create_central(central("idp-c", ISS, "bob", None, t))
        .await
        .unwrap();
    assert_eq!(
        s.revoke_by_provider(ISS, Some("bob"), None, RevokeReason::Admin)
            .await
            .unwrap(),
        2
    );
    assert!(s.central_by_id(&a2, t).await.unwrap().is_none());
    assert!(s.central_by_id(&c2, t).await.unwrap().is_none());
}

/// RT-OIDC-8: revocation removes from the index only what it revoked (and members whose
/// session is gone), so the index of a user with a surviving session keeps it, and an
/// index whose members are all gone is dropped.
async fn revocation_prunes_index_members<B: Raw>(s: Sessions<B>) {
    let t = now();
    let (gone, _) = sign_in(&s, "alice", None, t).await;
    let (other_sid, _) = sign_in(&s, "alice", Some("psid-9"), t).await;
    // A member whose session already vanished (expired, revoked elsewhere).
    s.revoke_central(&gone.digest(), RevokeReason::UserLogout)
        .await
        .unwrap();
    assert_eq!(
        s.revoke_for_provider(
            &pid("idp-a"),
            ISS,
            None,
            Some("psid-9"),
            RevokeReason::ProviderBackchannel
        )
        .await
        .unwrap(),
        2
    );
    assert!(s.central_by_id(&other_sid, t).await.unwrap().is_none());
    // idx-sub for alice still lists other_sid's digest until the next revocation by sub,
    // which prunes both stale members and leaves an empty (expired) index.
    assert_eq!(
        s.revoke_for_provider(
            &pid("idp-a"),
            ISS,
            Some("alice"),
            None,
            RevokeReason::ProviderBackchannel
        )
        .await
        .unwrap(),
        0
    );
    // The emptied index is written with a zero TTL (1 ms on Redis).
    tokio::time::sleep(Duration::from_millis(20)).await;
    let idx = s.key(RecordType::IdxSubject, "");
    let left: Vec<_> = s.backend().dump(std::str::from_utf8(&idx.0).unwrap()).await;
    assert!(left.is_empty(), "empty index kept: {} keys", left.len());
}

async fn backchannel_revocation_scoped_to_issuer<B: Raw>(s: Sessions<B>) {
    let t = now();
    let (_, by_sid) = sign_in(&s, "alice", Some("psid-1"), t).await;
    let (_, other_sid) = sign_in(&s, "alice", Some("psid-2"), t).await;
    // Same sub at another issuer.
    let foreign = s
        .create_central(central(
            "idp-b",
            "https://evil-idp",
            "alice",
            Some("psid-1"),
            t,
        ))
        .await
        .unwrap();
    assert_eq!(
        s.revoke_by_provider(ISS, None, Some("psid-1"), RevokeReason::ProviderBackchannel)
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        s.load_for_request(&by_sid, ORIGIN, t).await,
        SessionState::Absent
    );
    assert!(valid(&s.load_for_request(&other_sid, ORIGIN, t).await));
    assert!(s.central_by_id(&foreign, t).await.unwrap().is_some());
    // By sub: every remaining session of (ISS, alice), not the foreign issuer's.
    assert_eq!(
        s.revoke_by_provider(ISS, Some("alice"), None, RevokeReason::ProviderBackchannel)
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        s.load_for_request(&other_sid, ORIGIN, t).await,
        SessionState::Absent
    );
    assert!(s.central_by_id(&foreign, t).await.unwrap().is_some());
    assert_eq!(
        s.revoke_by_provider(ISS, None, None, RevokeReason::Admin)
            .await
            .unwrap(),
        0
    );
}

async fn jti_replay<B: Raw>(s: Sessions<B>) {
    assert!(!s.logout_jti_seen("idp-a", "jti-1").await.unwrap());
    assert!(s.record_logout_jti("idp-a", "jti-1").await.unwrap());
    assert!(s.logout_jti_seen("idp-a", "jti-1").await.unwrap());
    assert!(!s.logout_jti_seen("idp-b", "jti-1").await.unwrap());
    assert!(!s.record_logout_jti("idp-a", "jti-1").await.unwrap());
    assert!(s.record_logout_jti("idp-b", "jti-1").await.unwrap());
}

async fn flow_single_use_and_expiry<B: Raw>(s: Sessions<B>) {
    let t = now();
    let rec = || FlowRecord {
        provider: pid("idp-a"),
        nonce: SecretBytes::new(vec![1; 32]),
        pkce_verifier: SecretBytes::new(vec![2; 32]),
        hop_id: HopId([3; 16]),
        reauth: false,
        requested_at: t,
    };
    s.create_flow(b"state-1", rec()).await.unwrap();
    let dest = "https://app.test/public";
    let flow = LogoutFlow {
        host: "app.test".into(),
        uri: Some(dest.into()),
        targets: vec![("idp-a".into(), [42; 32])],
    };
    s.create_logout_flow(b"state-1", &flow, t).await.unwrap();
    assert!(s.take_logout_flow(b"state-1", t).await.unwrap().as_ref() == Some(&flow));
    assert!(s.take_logout_flow(b"state-1", t).await.unwrap().is_none());
    s.create_logout_flow(b"state-2", &flow, t).await.unwrap();
    assert!(
        s.take_logout_flow(b"state-2", UnixTime(t.0 + 300))
            .await
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        s.take_flow(b"state-2", t).await.unwrap(),
        FlowTake::Missing
    ));
    let FlowTake::Found(f) = s.take_flow(b"state-1", t).await.unwrap() else {
        panic!()
    };
    assert_eq!(f.nonce.expose(), &[1; 32]);
    assert!(matches!(
        s.take_flow(b"state-1", t).await.unwrap(),
        FlowTake::Missing
    ));
    s.create_flow(b"state-3", rec()).await.unwrap();
    assert!(matches!(
        s.take_flow(b"state-3", UnixTime(t.0 + 600)).await.unwrap(),
        FlowTake::Expired
    ));
    assert!(matches!(
        s.take_flow(b"state-3", t).await.unwrap(),
        FlowTake::Missing
    ));
}

/// `idx-derived` holds at most `MAX_DERIVED_RECORDS` live members: one more is refused
/// with `Limit` and its record removed, and the session stays revocable.
async fn derived_index_is_capped<B: Raw>(s: Sessions<B>) {
    let t = now();
    let (cid, _) = sign_in(&s, "alice", None, t).await;
    let d = cid.digest();
    let sid = |i: usize| SidMapRecord {
        sid: format!("s1.cap-{i}"),
        central: d,
        audience: "app".into(),
        expires: UnixTime(t.0 + 3600),
    };
    for i in 0..MAX_DERIVED_RECORDS - 1 {
        s.record_sid(sid(i), t).await.unwrap();
    }
    assert_eq!(s.record_sid(sid(100_000), t).await, Err(StoreError::Limit));
    // An existing member re-recorded does not grow the index.
    s.record_sid(sid(0), t).await.unwrap();
    assert_eq!(
        s.resolve_sid("s1.cap-100000", "app", t).await.unwrap(),
        None
    );
    assert!(s.revoke_central(&d, RevokeReason::Admin).await.is_ok());
    assert!(s.central_by_id(&cid, t).await.unwrap().is_none());
}

/// The lookup API reads through `sidmap` to the central record, which holds everything it
/// answers with (lookup-api.md §2–3): claims source data, groups, absolute expiry. Expiry
/// and revocation of the central session end the lookup; the `sidmap` and `picture`
/// records go with the central session.
async fn sid_and_picture_follow_central<B: Raw>(s: Sessions<B>) {
    let t = now();
    let (cid, _) = sign_in(&s, "alice", None, t).await;
    let d = cid.digest();
    s.record_sid(
        SidMapRecord {
            sid: "s1.abc".into(),
            central: d,
            audience: "app".into(),
            expires: UnixTime(t.0 + 3600),
        },
        t,
    )
    .await
    .unwrap();
    s.put_picture(&d, b"png", UnixTime(t.0 + 3600), t)
        .await
        .unwrap();
    assert_eq!(s.resolve_sid("s1.abc", "app", t).await.unwrap(), Some(d));
    assert_eq!(s.resolve_sid("s1.abc", "other", t).await.unwrap(), None);
    assert_eq!(
        s.resolve_sid("s1.abc", "app", UnixTime(t.0 + 3600))
            .await
            .unwrap(),
        None
    );
    let c = s.central_by_digest(&d, t).await.unwrap().unwrap();
    assert_eq!(c.claims.id_token["email"], "alice@example.com");
    assert_eq!(c.groups, ["admins"]);
    assert_eq!(c.absolute_expiry, UnixTime(t.0 + 24 * 3600));
    // Past the central session's idle expiry, the `sid` no longer resolves.
    assert_eq!(
        s.resolve_sid("s1.abc", "app", UnixTime(t.0 + 2 * 3600))
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        s.get_picture(&d, t).await.unwrap().as_deref(),
        Some(&b"png"[..])
    );
    s.revoke_central(&d, RevokeReason::Admin).await.unwrap();
    assert_eq!(s.resolve_sid("s1.abc", "app", t).await.unwrap(), None);
    assert_eq!(s.central_by_digest(&d, t).await.unwrap().map(|_| ()), None);
    assert_eq!(s.get_picture(&d, t).await.unwrap(), None);
    let sidmap = s.key(RecordType::SidMap, &hex(b"s1.abc"));
    assert_eq!(s.backend().raw_get(&sidmap).await, None);
}

async fn store_dump_reveals_nothing<B: Raw>(s: Sessions<B>) {
    let t = now();
    let (cid, oid) = sign_in(&s, "alice-subject-canary", Some("psid-canary"), t).await;
    s.record_sid(
        SidMapRecord {
            sid: "s1.sid-canary".into(),
            central: cid.digest(),
            audience: "aud-canary".into(),
            expires: UnixTime(t.0 + 60),
        },
        t,
    )
    .await
    .unwrap();
    s.create_flow(
        b"state-canary-0123456789",
        FlowRecord {
            provider: pid("idp-a"),
            nonce: SecretBytes::new(b"nonce-canary".to_vec()),
            pkce_verifier: SecretBytes::new(b"verifier-canary".to_vec()),
            hop_id: HopId([7; 16]),
            reauth: false,
            requested_at: t,
        },
    )
    .await
    .unwrap();
    assert!(s.record_logout_jti("idp-a", "jti-canary").await.unwrap());
    let dump = s.backend().dump(&s.settings().key_prefix).await;
    assert!(dump.len() >= 8, "{} entries", dump.len());
    let canaries: Vec<Vec<u8>> = vec![
        b"alice-subject-canary".to_vec(),
        b"psid-canary".to_vec(),
        b"idp.example.com".to_vec(),
        b"alice@example.com".to_vec(),
        b"eyJ-id-token-canary".to_vec(),
        b"s1.sid-canary".to_vec(),
        b"sid-canary".to_vec(),
        b"aud-canary".to_vec(),
        b"state-canary".to_vec(),
        b"nonce-canary".to_vec(),
        b"verifier-canary".to_vec(),
        b"jti-canary".to_vec(),
        b"app.example.com".to_vec(),
        b"admins".to_vec(),
        cid.expose().to_vec(),
        oid.expose().to_vec(),
        hex(cid.expose()).into_bytes(),
        hex(oid.expose()).into_bytes(),
    ];
    for (k, v) in &dump {
        assert_eq!(v.first(), Some(&seal::SEAL_VERSION));
        assert!(seal::parse_sealed(v).is_some());
        for c in &canaries {
            let found = |hay: &[u8]| hay.windows(c.len()).any(|w| w == c.as_slice());
            assert!(!found(k), "key reveals {:?}", String::from_utf8_lossy(c));
            assert!(!found(v), "value reveals {:?}", String::from_utf8_lossy(c));
        }
    }
}

async fn tampered_records_rejected<B: Raw>(s: Sessions<B>) {
    let t = now();
    // Hand-written, unsealed hop and code records cannot be redeemed.
    let h = HopId([9; 16]);
    let code = OneTimeCode::from_bytes(vec![8; 32]).unwrap();
    let hop_json = format!(
        r#"{{"h":"CQkJCQkJCQkJCQkJCQkJCQ","p":"idp-a","t":"{ORIGIN}","r":"/","sd":"{}","ca":{},"ra":false,"maa":null,"v":true}}"#,
        "A".repeat(43),
        t.0
    );
    s.backend()
        .raw_put(&s.hop_key(&h), Sealed(hop_json.into_bytes()))
        .await;
    s.backend()
        .raw_put(&s.code_key(&code), Sealed(b"{\"forged\":true}".to_vec()))
        .await;
    assert!(matches!(
        s.redeem_code(&code, &h, b"x", ORIGIN, t).await.unwrap(),
        Redemption::Refused("hop_unknown")
    ));

    // A valid sealed central value copied under another session's key is rejected.
    let (alice, alice_origin) = sign_in(&s, "alice", None, t).await;
    let (bob, bob_origin) = sign_in(&s, "bob", None, t).await;
    let alice_value = s
        .backend()
        .raw_get(&s.central_key(&alice.digest()))
        .await
        .unwrap();
    s.backend()
        .raw_put(&s.central_key(&bob.digest()), alice_value.clone())
        .await;
    let r = s.check_request(&bob_origin, ORIGIN, t).await;
    assert_eq!(r.state, SessionState::Absent);
    assert!(r.integrity_failure);
    // Presented as another type (an origin record slot).
    s.backend()
        .raw_put(&s.origin_key(&alice_origin.digest()), alice_value)
        .await;
    assert_eq!(
        s.load_for_request(&alice_origin, ORIGIN, t).await,
        SessionState::Absent
    );
    // A flipped bit.
    let (carol, carol_origin) = sign_in(&s, "carol", None, t).await;
    let ck = s.central_key(&carol.digest());
    let mut v = s.backend().raw_get(&ck).await.unwrap();
    let last = v.0.len() - 1;
    v.0[last] ^= 1;
    s.backend().raw_put(&ck, v).await;
    assert_eq!(
        s.load_for_request(&carol_origin, ORIGIN, t).await,
        SessionState::Absent
    );
    assert!(s.sealer().integrity_failures().get(RecordType::Central) >= 2);
}

/// Resolution F11: every record type is read through the one seal/open pair, whichever
/// backend stores it, and a value that fails to open is counted under its own type only
/// (`abalone_store_integrity_failures_total{type}`). Run against both backends, so the
/// memory backend cannot count differently from Redis.
async fn integrity_failures_counted_per_type<B: Raw>(s: Sessions<B>) {
    let t = now();
    let count = |rt: RecordType| s.sealer().integrity_failures().get(rt);
    let flip = |mut v: Sealed| {
        let last = v.0.len() - 1;
        v.0[last] ^= 1;
        v
    };
    let corrupt = async |key: &StoreKey| {
        let v = s.backend().raw_get(key).await.unwrap();
        s.backend().raw_put(key, flip(v)).await;
    };
    let (cid, oid) = sign_in(&s, "alice", Some("psid-a"), t).await;
    let d = cid.digest();
    for rt in RecordType::ALL {
        assert_eq!(count(rt), 0, "{} before tampering", rt.name());
    }

    // hop: an unvisited hop.
    let h = hop(&s, "idp-a", ORIGIN, t).await;
    corrupt(&s.hop_key(&h.id)).await;
    assert!(matches!(
        s.visit_hop(&h.id, t).await.unwrap(),
        HopVisit::Unknown
    ));
    // code: a valid hop, its code tampered.
    let h = hop(&s, "idp-a", ORIGIN, t).await;
    let HopVisit::First(rec) = s.visit_hop(&h.id, t).await.unwrap() else {
        panic!("first visit refused")
    };
    let code = s
        .create_code(CodeRecord {
            hop_id: rec.hop_id.clone(),
            provider: rec.provider.clone(),
            target_origin: rec.target_origin.clone(),
            central: d,
            expires: UnixTime(t.0 + 30),
        })
        .await
        .unwrap();
    corrupt(&s.code_key(&code)).await;
    assert!(matches!(
        s.redeem_code(&code, &h.id, &h.state, ORIGIN, t)
            .await
            .unwrap(),
        Redemption::Refused("code_invalid")
    ));
    // flow.
    s.create_flow(
        b"state-int",
        FlowRecord {
            provider: pid("idp-a"),
            nonce: SecretBytes::new(b"n".to_vec()),
            pkce_verifier: SecretBytes::new(b"v".to_vec()),
            hop_id: HopId([1; 16]),
            reauth: false,
            requested_at: t,
        },
    )
    .await
    .unwrap();
    corrupt(&s.flow_key(b"state-int")).await;
    assert!(matches!(
        s.take_flow(b"state-int", t).await.unwrap(),
        FlowTake::Missing
    ));
    // sidmap, picture, jti.
    s.record_sid(
        SidMapRecord {
            sid: "s1.int".into(),
            central: d,
            audience: "app".into(),
            expires: UnixTime(t.0 + 3600),
        },
        t,
    )
    .await
    .unwrap();
    corrupt(&s.sidmap_key("s1.int")).await;
    assert_eq!(s.resolve_sid("s1.int", "app", t).await.unwrap(), None);
    s.put_picture(&d, b"png", UnixTime(t.0 + 3600), t)
        .await
        .unwrap();
    corrupt(&s.picture_key(&d)).await;
    assert_eq!(s.get_picture(&d, t).await.unwrap(), None);
    assert!(s.record_logout_jti("idp-a", "jti-int").await.unwrap());
    corrupt(&s.jti_key("idp-a", "jti-int")).await;
    assert!(!s.logout_jti_seen("idp-a", "jti-int").await.unwrap());
    // idx-sub and idx-psid: a revocation through a tampered index fails (CX-ST-01); the
    // session the index lists stays live.
    let sub_key = s.key(
        RecordType::IdxSubject,
        &hex(&s.sealer().index_names(ISS, "alice")[0]),
    );
    corrupt(&sub_key).await;
    assert_eq!(
        s.revoke_by_provider(ISS, Some("alice"), None, RevokeReason::Admin)
            .await,
        Err(StoreError::Integrity)
    );
    let psid_key = s.key(
        RecordType::IdxProviderSid,
        &hex(&s.sealer().index_names(ISS, "psid-a")[0]),
    );
    corrupt(&psid_key).await;
    assert_eq!(
        s.revoke_for_provider(
            &pid("idp-a"),
            ISS,
            None,
            Some("psid-a"),
            RevokeReason::ProviderBackchannel
        )
        .await,
        Err(StoreError::Integrity)
    );
    assert!(valid(&s.load_for_request(&oid, ORIGIN, t).await));
    // origin.
    corrupt(&s.origin_key(&oid.digest())).await;
    assert!(s.check_request(&oid, ORIGIN, t).await.integrity_failure);
    // idx-derived: revocation still deletes the central record, and reports the failure.
    corrupt(&s.derived_key(&d)).await;
    assert_eq!(
        s.revoke_central(&d, RevokeReason::Admin).await,
        Err(StoreError::Integrity)
    );
    assert!(s.central_by_digest(&d, t).await.unwrap().is_none());
    // central.
    let (bob, _) = sign_in(&s, "bob", None, t).await;
    corrupt(&s.central_key(&bob.digest())).await;
    assert!(
        s.central_by_digest(&bob.digest(), t)
            .await
            .unwrap()
            .is_none()
    );
    // A value sealed correctly that is not a valid record of its type (only a holder of
    // the key could write it) is counted too.
    let h = hop(&s, "idp-a", ORIGIN, t).await;
    let key = s.hop_key(&h.id);
    let not_a_hop = s.sealer().seal(RecordType::Hop, &key, b"{}").unwrap();
    s.backend().raw_put(&key, not_a_hop).await;
    assert!(matches!(
        s.visit_hop(&h.id, t).await.unwrap(),
        HopVisit::Unknown
    ));

    // logout: a marker that fails to open refuses the login it would have allowed.
    s.revoke_for_logout(&pid("idp-a"), ISS, Some("zed"), None, t)
        .await
        .unwrap();
    let mark = s.logout_mark_keys("idp-a", ISS, "zed", None).remove(0);
    corrupt(&mark).await;
    assert_eq!(
        s.login_central(
            central("idp-a", ISS, "zed", None, t),
            None,
            UnixTime(t.0 + 60)
        )
        .await
        .map(|_| ()),
        Err(StoreError::Integrity)
    );

    for rt in RecordType::ALL {
        let want = if rt == RecordType::Hop { 2 } else { 1 };
        assert_eq!(count(rt), want, "{}", rt.name());
    }
}

/// Back-channel logout racing a login (endpoints.md §3.3, §3.4): a logout that scanned the
/// indexes before the login's session was in them leaves a marker; the login finds it and
/// revokes its new session when the ID token was issued at or before the logout.
async fn logout_during_login_revokes_the_new_session<B: Raw>(s: Sessions<B>) {
    let t = now();
    let a = pid("idp-a");
    let at = |d: i64| UnixTime(t.0.saturating_add_signed(d));
    let login = async |sub: &str, psid: Option<&str>, issued: UnixTime| {
        s.login_central(central("idp-a", ISS, sub, psid, t), None, issued)
            .await
            .map(|(id, _)| id)
    };
    let live = async |sub: &str| {
        s.list_central(1000, t)
            .await
            .unwrap()
            .iter()
            .filter(|(_, c)| c.identity.sub == sub)
            .count()
    };

    // By `sub`: the logout found nothing to revoke; the login it raced is refused.
    assert_eq!(
        s.revoke_for_logout(&a, ISS, Some("alice"), None, t).await,
        Ok(0)
    );
    assert_eq!(
        login("alice", None, at(-5)).await.map(|_| ()),
        Err(StoreError::LoggedOut)
    );
    assert_eq!(
        login("alice", Some("psid-1"), t).await.map(|_| ()),
        Err(StoreError::LoggedOut)
    );
    assert_eq!(live("alice").await, 0);
    // A login whose ID token was issued after the logout is a new login.
    assert!(login("alice", None, at(1)).await.is_ok());

    // By `sid`: only sessions with that provider `sid`.
    assert_eq!(
        s.revoke_for_logout(&a, ISS, Some("bob"), Some("psid-x"), t)
            .await,
        Ok(0)
    );
    assert_eq!(
        login("bob", Some("psid-x"), t).await.map(|_| ()),
        Err(StoreError::LoggedOut)
    );
    assert!(login("bob", Some("psid-y"), t).await.is_ok());
    assert!(login("bob", None, t).await.is_ok());

    // A marker is never lowered by an older logout token.
    s.revoke_for_logout(&a, ISS, Some("carol"), None, at(100))
        .await
        .unwrap();
    s.revoke_for_logout(&a, ISS, Some("carol"), None, t)
        .await
        .unwrap();
    assert_eq!(
        login("carol", None, at(50)).await.map(|_| ()),
        Err(StoreError::LoggedOut)
    );

    // Scoped to the provider: another provider's login of the same identity is untouched.
    assert!(
        s.login_central(central("idp-b", ISS, "carol", None, t), None, t)
            .await
            .is_ok()
    );
    // Admin and provider revocation by index leave no marker.
    s.revoke_for_provider(&a, ISS, Some("dave"), None, RevokeReason::Admin)
        .await
        .unwrap();
    assert!(login("dave", None, at(-5)).await.is_ok());
}

/// Documents T42: a store writer who restores the ciphertext of a revoked session (taken
/// before revocation) revives it, but never beyond its sealed absolute expiry. Detection
/// would need a revocation list; ADR 0005 accepts this bound.
async fn rollback_bounded_by_sealed_expiry<B: Raw>(s: Sessions<B>) {
    let t = now();
    let (cid, oid) = sign_in(&s, "alice", None, t).await;
    let ckey = s.central_key(&cid.digest());
    let okey = s.origin_key(&oid.digest());
    let c = s.backend().raw_get(&ckey).await.unwrap();
    let o = s.backend().raw_get(&okey).await.unwrap();
    s.revoke_central(&cid.digest(), RevokeReason::UserLogout)
        .await
        .unwrap();
    s.backend().raw_put(&ckey, c).await;
    s.backend().raw_put(&okey, o).await;
    assert!(valid(
        &s.load_for_request(&oid, ORIGIN, UnixTime(t.0 + 30)).await
    ));
    assert_eq!(
        s.load_for_request(&oid, ORIGIN, UnixTime(t.0 + 24 * 3600))
            .await,
        SessionState::Absent
    );
}

fn flip(mut v: Sealed) -> Sealed {
    let last = v.0.len() - 1;
    v.0[last] ^= 1;
    v
}

fn sub_index<B: Backend>(s: &Sessions<B>, sub: &str) -> StoreKey {
    s.key(
        RecordType::IdxSubject,
        &hex(&s.sealer().index_names(ISS, sub)[0]),
    )
}

fn psid_index<B: Backend>(s: &Sessions<B>, psid: &str) -> StoreKey {
    s.key(
        RecordType::IdxProviderSid,
        &hex(&s.sealer().index_names(ISS, psid)[0]),
    )
}

/// CX-ST-01: a revocation index that fails to open is never "no members". The revocation
/// fails with `Integrity` (back-channel logout answers 503 and the provider retries), the
/// sessions it lists stay live and findable, the value is not overwritten, a login that
/// would add to it fails closed, and once the index reads again the revocation succeeds.
async fn unreadable_revocation_index_fails_closed<B: Raw>(s: Sessions<B>) {
    let t = now();
    let (_, o1) = sign_in(&s, "alice", Some("psid-1"), t).await;
    let (_, o2) = sign_in(&s, "alice", Some("psid-2"), t).await;

    // idx-sub.
    let key = sub_index(&s, "alice");
    let good = s.backend().raw_get(&key).await.unwrap();
    let bad = flip(good.clone());
    s.backend().raw_put(&key, bad.clone()).await;
    assert_eq!(
        s.revoke_by_provider(ISS, Some("alice"), None, RevokeReason::Admin)
            .await,
        Err(StoreError::Integrity)
    );
    assert!(valid(&s.load_for_request(&o1, ORIGIN, t).await));
    assert!(valid(&s.load_for_request(&o2, ORIGIN, t).await));
    assert_eq!(s.backend().raw_get(&key).await, Some(bad.clone()));
    // A login of the same subject would add itself to the unreadable index: refused, and
    // no session is left behind for it.
    let before = s.list_central(1000, t).await.unwrap().len();
    assert_eq!(
        s.create_central(central("idp-a", ISS, "alice", None, t))
            .await,
        Err(StoreError::Integrity)
    );
    assert_eq!(s.list_central(1000, t).await.unwrap().len(), before);
    assert_eq!(s.backend().raw_get(&key).await, Some(bad));
    s.backend().raw_put(&key, good).await;
    assert_eq!(
        s.revoke_by_provider(ISS, Some("alice"), None, RevokeReason::Admin)
            .await,
        Ok(4)
    );
    assert_eq!(
        s.load_for_request(&o1, ORIGIN, t).await,
        SessionState::Absent
    );
    assert_eq!(
        s.load_for_request(&o2, ORIGIN, t).await,
        SessionState::Absent
    );

    // idx-psid.
    let (_, o3) = sign_in(&s, "bob", Some("psid-3"), t).await;
    let key = psid_index(&s, "psid-3");
    let good = s.backend().raw_get(&key).await.unwrap();
    s.backend().raw_put(&key, flip(good.clone())).await;
    let idp = pid("idp-a");
    let by_psid = || {
        s.revoke_for_provider(
            &idp,
            ISS,
            None,
            Some("psid-3"),
            RevokeReason::ProviderBackchannel,
        )
    };
    assert_eq!(by_psid().await, Err(StoreError::Integrity));
    assert!(valid(&s.load_for_request(&o3, ORIGIN, t).await));
    s.backend().raw_put(&key, good).await;
    assert_eq!(by_psid().await, Ok(2));
    assert_eq!(
        s.load_for_request(&o3, ORIGIN, t).await,
        SessionState::Absent
    );

    // A member whose central record fails to open: the other members are revoked, that
    // one stays in the index, and the revocation is reported as failed. Once the record
    // reads again, the next revocation finds it.
    let (c4, o4) = sign_in(&s, "carol", None, t).await;
    let (_, o5) = sign_in(&s, "carol", None, t).await;
    let ckey = s.central_key(&c4.digest());
    let good = s.backend().raw_get(&ckey).await.unwrap();
    s.backend().raw_put(&ckey, flip(good.clone())).await;
    assert_eq!(
        s.revoke_by_provider(ISS, Some("carol"), None, RevokeReason::Admin)
            .await,
        Err(StoreError::Integrity)
    );
    assert_eq!(
        s.load_for_request(&o5, ORIGIN, t).await,
        SessionState::Absent
    );
    s.backend().raw_put(&ckey, good).await;
    assert!(valid(&s.load_for_request(&o4, ORIGIN, t).await));
    assert_eq!(
        s.revoke_by_provider(ISS, Some("carol"), None, RevokeReason::Admin)
            .await,
        Ok(2)
    );
    assert_eq!(
        s.load_for_request(&o4, ORIGIN, t).await,
        SessionState::Absent
    );
}

/// CX-ST-04: values sealed correctly (only a holder of the key could write them) whose
/// fields are malformed are integrity failures, counted under their record type, never
/// read as partly valid.
async fn malformed_sealed_payloads_rejected<B: Raw>(s: Sessions<B>) {
    let t = now();
    let count = |rt: RecordType| s.sealer().integrity_failures().get(rt);
    let later = t.0 + 3600;
    let seal = async |rt: RecordType, key: &StoreKey, json: String| {
        let v = s.sealer().seal(rt, key, json.as_bytes()).unwrap();
        s.backend().raw_put(key, v).await;
    };

    // idx-sub with a member that is not base64url: not "the other members".
    let (_, o1) = sign_in(&s, "alice", Some("psid-a"), t).await;
    let key = sub_index(&s, "alice");
    seal(
        RecordType::IdxSubject,
        &key,
        format!(r#"{{"m":[["!!!",{later}]]}}"#),
    )
    .await;
    assert_eq!(
        s.revoke_by_provider(ISS, Some("alice"), None, RevokeReason::Admin)
            .await,
        Err(StoreError::Integrity)
    );
    assert_eq!(count(RecordType::IdxSubject), 1);
    assert!(valid(&s.load_for_request(&o1, ORIGIN, t).await));

    // idx-psid with a member that is not a central digest.
    let key = psid_index(&s, "psid-a");
    let short = wire::b64(&[7; 16]);
    seal(
        RecordType::IdxProviderSid,
        &key,
        format!(r#"{{"m":[["{short}",{later}]]}}"#),
    )
    .await;
    assert_eq!(
        s.revoke_for_provider(
            &pid("idp-a"),
            ISS,
            None,
            Some("psid-a"),
            RevokeReason::ProviderBackchannel
        )
        .await,
        Err(StoreError::Integrity)
    );
    assert_eq!(count(RecordType::IdxProviderSid), 1);
    assert!(valid(&s.load_for_request(&o1, ORIGIN, t).await));

    // idx-derived naming another session's central record: revoking the first session
    // does not delete the other one.
    let (victim, ov) = sign_in(&s, "victim", None, t).await;
    let (cid, _) = sign_in(&s, "bob", None, t).await;
    let target = wire::b64(&s.central_key(&victim.digest()).0);
    seal(
        RecordType::IdxDerived,
        &s.derived_key(&cid.digest()),
        format!(r#"{{"m":[["{target}",{later}]]}}"#),
    )
    .await;
    assert_eq!(
        s.revoke_central(&cid.digest(), RevokeReason::Admin).await,
        Err(StoreError::Integrity)
    );
    assert_eq!(count(RecordType::IdxDerived), 1);
    assert!(
        s.central_by_digest(&cid.digest(), t)
            .await
            .unwrap()
            .is_none()
    );
    assert!(valid(&s.load_for_request(&ov, ORIGIN, t).await));

    // jti: a payload that is not base64url, a marker that carries bytes, and a marker past
    // its sealed expiry are not sightings; only the first two are integrity failures.
    let jti = s.jti_key("idp-a", "jti-bad-b");
    seal(
        RecordType::Jti,
        &jti,
        format!(r#"{{"b":"!!!","x":{later}}}"#),
    )
    .await;
    assert!(!s.logout_jti_seen("idp-a", "jti-bad-b").await.unwrap());
    assert_eq!(count(RecordType::Jti), 1);
    let jti = s.jti_key("idp-a", "jti-bytes");
    seal(
        RecordType::Jti,
        &jti,
        format!(r#"{{"b":"AAAA","x":{later}}}"#),
    )
    .await;
    assert!(!s.logout_jti_seen("idp-a", "jti-bytes").await.unwrap());
    assert_eq!(count(RecordType::Jti), 2);
    let jti = s.jti_key("idp-a", "jti-old");
    seal(
        RecordType::Jti,
        &jti,
        format!(r#"{{"b":"","x":{}}}"#, t.0 - 1),
    )
    .await;
    assert!(!s.logout_jti_seen("idp-a", "jti-old").await.unwrap());
    assert_eq!(count(RecordType::Jti), 2);
    assert!(s.record_logout_jti("idp-a", "jti-good").await.unwrap());
    assert!(s.logout_jti_seen("idp-a", "jti-good").await.unwrap());

    // picture with a payload that is not base64url.
    let d = victim.digest();
    seal(
        RecordType::Picture,
        &s.picture_key(&d),
        format!(r#"{{"b":"!!!","x":{later}}}"#),
    )
    .await;
    assert_eq!(s.get_picture(&d, t).await.unwrap(), None);
    assert_eq!(count(RecordType::Picture), 1);

    for rt in [
        RecordType::Central,
        RecordType::Origin,
        RecordType::Hop,
        RecordType::Code,
        RecordType::Flow,
        RecordType::SidMap,
    ] {
        assert_eq!(count(rt), 0, "{}", rt.name());
    }
}

macro_rules! suite {
    ($($name:ident),* $(,)?) => {
        mod memory_backend {
            $(
                #[tokio::test]
                async fn $name() {
                    super::$name(super::memory()).await;
                }
            )*
        }
        mod redis_backend {
            $(
                #[tokio::test]
                async fn $name() {
                    let Some(s) = super::redis() else { return };
                    super::$name(s).await;
                }
            )*
        }
    };
}

suite!(
    full_sign_in_and_view,
    fixation_unknown_ids_are_never_valid,
    code_single_use_and_bound,
    hop_visit_rules,
    idle_and_absolute_expiry,
    late_origin_inherits_absolute_expiry,
    concurrent_touches_never_extend,
    revocation_ends_derived_sessions,
    list_central_finds_live_sessions,
    central_page_walks_every_session,
    subject_change_revokes_previous,
    backchannel_revocation_scoped_to_issuer,
    provider_revocation_scoped_to_provider_id,
    revocation_prunes_index_members,
    jti_replay,
    flow_single_use_and_expiry,
    sid_and_picture_follow_central,
    derived_index_is_capped,
    store_dump_reveals_nothing,
    tampered_records_rejected,
    integrity_failures_counted_per_type,
    rollback_bounded_by_sealed_expiry,
    unreadable_revocation_index_fails_closed,
    malformed_sealed_payloads_rejected,
    logout_during_login_revokes_the_new_session,
);

#[tokio::test]
async fn memory_store_unavailable_fails_closed() {
    let s = memory();
    let t = now();
    let (_, oid) = sign_in(&s, "alice", None, t).await;
    s.backend().set_failure(Some(StoreError::Timeout));
    assert_eq!(
        s.load_for_request(&oid, ORIGIN, t).await,
        SessionState::StoreUnavailable
    );
    assert_eq!(s.take_flow(b"x", t).await.unwrap_err(), StoreError::Timeout);
    assert!(s.record_logout_jti("idp-a", "j").await.is_err());
    s.backend().set_failure(None);
    assert!(valid(&s.load_for_request(&oid, ORIGIN, t).await));
}

/// CX-FN-01: a revocation that fails before its deletions says so (`deleted: false`), and
/// the session is still valid; once the store answers, the same revocation completes.
#[tokio::test]
async fn revocation_failure_before_deletion_is_reported() {
    let s = memory();
    let t = now();
    let (cid, oid) = sign_in(&s, "alice", None, t).await;
    s.backend().set_failure(Some(StoreError::Timeout));
    assert_eq!(
        s.revoke_central_checked(&cid.digest(), RevokeReason::UserLogout)
            .await,
        Err(RevokeFailure {
            error: StoreError::Timeout,
            deleted: false
        })
    );
    s.backend().set_failure(None);
    assert!(valid(&s.load_for_request(&oid, ORIGIN, t).await));
    assert_eq!(
        s.revoke_central_checked(&cid.digest(), RevokeReason::UserLogout)
            .await,
        Ok(2)
    );
    assert_eq!(
        s.load_for_request(&oid, ORIGIN, t).await,
        SessionState::Absent
    );
}

#[tokio::test]
async fn redis_unreachable_fails_closed() {
    // A port nothing listens on: every operation fails closed, quickly.
    let backend = RedisBackend::new(RedisSettings {
        url: "redis://127.0.0.1:1/0".into(),
        username: None,
        password: None,
        ca_pem: None,
        timeout: Duration::from_millis(300),
    })
    .unwrap();
    let s = Sessions::with_settings(backend, sealer(), settings("abalone:"));
    let oid = SessionId::generate().unwrap();
    let started = std::time::Instant::now();
    assert_eq!(
        s.load_for_request(&oid, ORIGIN, now()).await,
        SessionState::StoreUnavailable
    );
    assert!(
        s.create_central(central("idp-a", ISS, "a", None, now()))
            .await
            .is_err()
    );
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[test]
fn redis_url_with_credentials_refused() {
    let r = RedisBackend::new(RedisSettings {
        url: "redis://user:pass@127.0.0.1:6379/0".into(),
        username: None,
        password: None,
        ca_pem: None,
        timeout: Duration::from_millis(300),
    });
    assert!(matches!(r, Err(RedisSetupError::CredentialsInUrl)));
}

#[test]
fn redis_backend_refuses_url_options() {
    for url in [
        "rediss://redis/0#insecure",
        "redis://redis/0?protocol=resp3",
    ] {
        let result = RedisBackend::new(RedisSettings {
            url: url.into(),
            username: None,
            password: None,
            ca_pem: None,
            timeout: Duration::from_millis(300),
        });
        assert!(matches!(result, Err(RedisSetupError::Url)));
    }
}

/// Use a disposable TLS pair with a private CA and DNS-only certificates.
/// The standalone Redis suite deliberately expects no replicas.
#[tokio::test]
#[ignore = "requires ABALONE_TEST_REDIS_TLS_PRIMARY, ABALONE_TEST_REDIS_TLS_REPLICA (host:port) and ABALONE_TEST_REDIS_CA_FILE"]
async fn redis_tls_replication() {
    use std::net::ToSocketAddrs;

    let primary = std::env::var("ABALONE_TEST_REDIS_TLS_PRIMARY").unwrap();
    let replica = std::env::var("ABALONE_TEST_REDIS_TLS_REPLICA").unwrap();
    let ca = std::fs::read(std::env::var_os("ABALONE_TEST_REDIS_CA_FILE").unwrap()).unwrap();
    let connect = |address: &str, ca_pem| {
        RedisBackend::new(RedisSettings {
            url: format!("rediss://{address}"),
            username: None,
            password: None,
            ca_pem,
            timeout: Duration::from_secs(2),
        })
        .unwrap()
    };
    let backend = connect(&primary, Some(ca.clone()));
    let reader = connect(&replica, Some(ca.clone()));
    for (server, role) in [(&backend, "master"), (&reader, "slave")] {
        let info = server
            .raw_command(redis::cmd("INFO").arg("replication"))
            .await
            .unwrap();
        let redis::Value::BulkString(bytes) = info else {
            panic!("expected INFO response")
        };
        assert!(
            String::from_utf8(bytes)
                .unwrap()
                .lines()
                .any(|s| s == format!("role:{role}"))
        );
    }
    // Same reachable primary, first without its private CA, then under a name
    // absent from the certificate. Both connection paths must reject it.
    let ip = primary
        .to_socket_addrs()
        .unwrap()
        .next()
        .unwrap()
        .to_string();
    assert_ne!(ip, primary);
    for invalid in [connect(&primary, None), connect(&ip, Some(ca))] {
        assert!(invalid.raw_command(&redis::cmd("PING")).await.is_err());
        assert!(invalid.lease(1).await.is_err());
    }
    let s = Sessions::with_settings(
        backend,
        sealer(),
        SessionSettings {
            replicas_ack: 1,
            wait_timeout: Duration::from_secs(1),
            ..settings(&unique_prefix())
        },
    );
    // Exercise both a new lease and the pooled connection on the second logout.
    for _ in 0..2 {
        let (cid, oid) = sign_in(&s, "alice", None, now()).await;
        let keys = [s.central_key(&cid.digest()), s.origin_key(&oid.digest())];
        tokio::time::timeout(Duration::from_secs(3), async {
            while !reader
                .get_many(&keys)
                .await
                .unwrap()
                .iter()
                .all(Option::is_some)
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            s.revoke_central(&cid.digest(), RevokeReason::UserLogout)
                .await,
            Ok(2)
        );
        // No polling after the acknowledged revocation.
        assert!(
            reader
                .get_many(&keys)
                .await
                .unwrap()
                .iter()
                .all(Option::is_none)
        );
    }
}

#[tokio::test]
async fn redis_acl_user_and_wait() {
    let Some(url) = redis_url() else { return };
    // Create an ACL user limited to the test prefix, then use it.
    let admin = RedisBackend::new(RedisSettings {
        url: url.clone(),
        username: None,
        password: None,
        ca_pem: None,
        timeout: Duration::from_secs(2),
    })
    .unwrap();
    let prefix = unique_prefix();
    let user = format!("abalone-test-{}", hex(&HopId::generate().unwrap().0));
    let password = abalone_core::secret::SecretString::new(hex(&HopId::generate().unwrap().0));
    let hash = hex(&sha256(password.expose().as_bytes()));
    admin
        .raw_command(
            redis::cmd("ACL")
                .arg("SETUSER")
                .arg(&user)
                .arg("reset")
                .arg("on")
                .arg(format!("#{hash}"))
                .arg(format!("~{prefix}*"))
                .arg("+get")
                .arg("+set")
                .arg("+del")
                .arg("+mget")
                .arg("+eval")
                .arg("+wait")
                .arg("+ping")
                .arg("+select"),
        )
        .await
        .unwrap();
    // Always remove the account before propagating an assertion failure.
    let result = tokio::spawn(check_acl_session(url, prefix, user.clone(), password)).await;
    let deleted = admin
        .raw_command(redis::cmd("ACL").arg("DELUSER").arg(&user))
        .await
        .unwrap();
    assert_eq!(deleted, redis::Value::Int(1));
    result.unwrap();
}

async fn check_acl_session(
    url: String,
    prefix: String,
    user: String,
    password: abalone_core::secret::SecretString,
) {
    let s = Sessions::with_settings(
        RedisBackend::new(RedisSettings {
            url: url.clone(),
            username: Some(user.clone()),
            password: Some(password.clone()),
            ca_pem: None,
            timeout: Duration::from_secs(2),
        })
        .unwrap(),
        sealer(),
        SessionSettings {
            replicas_ack: 0,
            ..settings(&prefix)
        },
    );
    let t = now();
    let (cid, oid) = sign_in(&s, "alice", None, t).await;
    assert!(valid(&s.load_for_request(&oid, ORIGIN, t).await));
    // The authenticated account must not be able to enumerate Redis users.
    assert!(
        s.backend()
            .raw_command(redis::cmd("ACL").arg("USERS"))
            .await
            .is_err()
    );
    // Wrong password: fails closed.
    let bad = Sessions::with_settings(
        RedisBackend::new(RedisSettings {
            url: url.clone(),
            username: Some(user.clone()),
            password: Some(abalone_core::secret::SecretString::new("wrong".into())),
            ca_pem: None,
            timeout: Duration::from_millis(500),
        })
        .unwrap(),
        sealer(),
        settings(&prefix),
    );
    assert_eq!(
        bad.load_for_request(&oid, ORIGIN, t).await,
        SessionState::StoreUnavailable
    );
    // WAIT: a standalone server has no replicas; asking for one reports the shortfall
    // after revoking (ADR 0005: the caller audits it).
    let strict = Sessions::with_settings(
        RedisBackend::new(RedisSettings {
            url,
            username: Some(user),
            password: Some(password),
            ca_pem: None,
            timeout: Duration::from_secs(2),
        })
        .unwrap(),
        sealer(),
        SessionSettings {
            replicas_ack: 1,
            wait_timeout: Duration::from_millis(100),
            ..settings(&prefix)
        },
    );
    assert_eq!(
        strict
            .revoke_central(&cid.digest(), RevokeReason::Admin)
            .await,
        Err(StoreError::ReplicationShort)
    );
    assert_eq!(
        s.load_for_request(&oid, ORIGIN, t).await,
        SessionState::Absent
    );
}

/// `redis_replicas_ack = 1` against a server with no replica (the test server is
/// standalone), with the settings exactly as the configuration produces them: every
/// revocation path reports the shortfall as `ReplicationShort` (audit reason
/// `replication`) once `WAIT` returns, before the per-operation timeout, rather than as a
/// store timeout. The writes before `WAIT` were applied.
#[tokio::test]
async fn redis_wait_shortfall_reported_before_timeout() {
    let Some(url) = redis_url() else { return };
    let c = abalone_core::config::parse(&format!(
        r#"
version = 1
[auth]
origin = "https://auth.example.com"
[session_store]
backend = "redis"
redis_url = "{url}"
redis_replicas_ack = 1
redis_timeout = "400ms"
[secrets]
session_encryption_key_file = "/s/a"
sid_key_file = "/s/b"
log_hash_key_file = "/s/c"
"#
    ))
    .unwrap();
    let op_timeout = c.session_store.redis_timeout.get();
    let settings = SessionSettings::from_config(&c);
    assert_eq!(settings.replicas_ack, 1);
    let wait_timeout = settings.wait_timeout;
    let backend = RedisBackend::new(RedisSettings {
        url,
        username: None,
        password: None,
        ca_pem: None,
        timeout: op_timeout,
    })
    .unwrap();
    let s = Sessions::with_settings(
        backend,
        sealer(),
        SessionSettings {
            key_prefix: unique_prefix(),
            ..settings
        },
    );
    let t = now();

    // Revocation of one central session (logout, admin).
    let (cid, oid) = sign_in(&s, "alice", None, t).await;
    let started = std::time::Instant::now();
    let r = s
        .revoke_central(&cid.digest(), RevokeReason::UserLogout)
        .await;
    assert_eq!(r, Err(StoreError::ReplicationShort));
    assert!(started.elapsed() < op_timeout, "{:?}", started.elapsed());
    assert_eq!(
        StoreError::ReplicationShort.audit_reason(),
        Some("replication")
    );
    assert_eq!(
        s.load_for_request(&oid, ORIGIN, t).await,
        SessionState::Absent
    );

    // Revocation through an index (back-channel logout, `sessions revoke --user`).
    let (_, oid) = sign_in(&s, "bob", Some("psid-bob"), t).await;
    let started = std::time::Instant::now();
    let r = s
        .revoke_for_provider(
            &pid("idp-a"),
            ISS,
            None,
            Some("psid-bob"),
            RevokeReason::ProviderBackchannel,
        )
        .await;
    assert_eq!(r, Err(StoreError::ReplicationShort));
    assert!(started.elapsed() < op_timeout, "{:?}", started.elapsed());
    assert_eq!(
        s.load_for_request(&oid, ORIGIN, t).await,
        SessionState::Absent
    );

    // A lease asked to wait as long as its own operation timeout: `WAIT`'s server-side
    // timeout stays below the deadline, so the shortfall is still reported.
    let lease = s.backend().lease(1).await.unwrap();
    assert!(lease.connection().is_some());
    let started = std::time::Instant::now();
    assert_eq!(
        lease.wait_replicated(1, op_timeout).await,
        Err(StoreError::ReplicationShort)
    );
    assert!(started.elapsed() < op_timeout, "{:?}", started.elapsed());
    assert!(wait_timeout < op_timeout);
    // The shared connection refuses `WAIT`: it would block every request behind it.
    assert_eq!(
        s.backend().wait_replicated(1, op_timeout).await,
        Err(StoreError::Protocol)
    );
    assert_eq!(s.backend().wait_replicated(0, op_timeout).await, Ok(()));
}

/// Settings as `redis_replicas_ack = 1`, `redis_timeout = "400ms"` produce them, against
/// the standalone test server (no replica), so every `WAIT` runs to its bound.
fn redis_wait_sessions(url: String) -> (Sessions<RedisBackend>, Duration) {
    let op_timeout = Duration::from_millis(400);
    let backend = RedisBackend::new(RedisSettings {
        url,
        username: None,
        password: None,
        ca_pem: None,
        timeout: op_timeout,
    })
    .unwrap();
    let s = Sessions::with_settings(
        backend,
        sealer(),
        SessionSettings {
            replicas_ack: 1,
            wait_timeout: crate::redis_backend::wait_bound(op_timeout),
            ..settings(&unique_prefix())
        },
    );
    (s, op_timeout)
}

/// Reads a session over and over for `period`; returns the slowest read. Every read
/// must find the session valid.
async fn read_while(
    s: std::sync::Arc<Sessions<RedisBackend>>,
    oid: SessionId,
    t: UnixTime,
    period: Duration,
) -> (Duration, usize) {
    let end = std::time::Instant::now() + period;
    let mut worst = Duration::ZERO;
    let mut n = 0;
    while std::time::Instant::now() < end {
        let started = std::time::Instant::now();
        let r = s.load_for_request(&oid, ORIGIN, t).await;
        worst = worst.max(started.elapsed());
        assert!(valid(&r), "{r:?}");
        n += 1;
    }
    (worst, n)
}

/// CX-ST-02: revocations whose `WAIT` falls short run on leased connections of their
/// own, so many of them at once delay no unrelated request: every read of another
/// session stays within its own deadline while the revocations block in `WAIT`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redis_wait_does_not_block_other_requests() {
    let Some(url) = redis_url() else { return };
    let (s, op_timeout) = redis_wait_sessions(url);
    let t = now();
    let mut centrals = Vec::new();
    for i in 0..6 {
        let (cid, _) = sign_in(&s, &format!("user-{i}"), None, t).await;
        centrals.push(cid);
    }
    let (_, reader) = sign_in(&s, "reader", None, t).await;
    let s = std::sync::Arc::new(s);
    let mut revocations = tokio::task::JoinSet::new();
    for cid in centrals.clone() {
        let s = std::sync::Arc::clone(&s);
        revocations
            .spawn(async move { s.revoke_central(&cid.digest(), RevokeReason::Admin).await });
    }
    let reads = tokio::spawn(read_while(
        std::sync::Arc::clone(&s),
        reader.clone(),
        t,
        Duration::from_millis(800),
    ));
    while let Some(r) = revocations.join_next().await {
        assert_eq!(r.unwrap(), Err(StoreError::ReplicationShort));
    }
    let (worst, n) = reads.await.unwrap();
    assert!(n > 10, "{n} reads");
    assert!(worst < op_timeout, "slowest read {worst:?}");
    for cid in &centrals {
        assert!(
            s.central_by_digest(&cid.digest(), t)
                .await
                .unwrap()
                .is_none()
        );
    }
}

/// CX-ST-02: the pool is bounded. With every revocation connection leased, the next
/// revocation waits for one within `redis_timeout` and then fails with a timeout,
/// having deleted nothing; reads go on meanwhile. Released leases are reused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redis_revocation_pool_bounded() {
    let Some(url) = redis_url() else { return };
    let (s, op_timeout) = redis_wait_sessions(url);
    let t = now();
    let (cid, oid) = sign_in(&s, "alice", None, t).await;
    let mut held = Vec::new();
    for _ in 0..REVOCATION_CONNECTIONS {
        held.push(s.backend().lease(1).await.unwrap());
    }
    let started = std::time::Instant::now();
    // CX-FN-01: no connection, nothing deleted, and the failure says so.
    assert_eq!(
        s.revoke_central_checked(&cid.digest(), RevokeReason::Admin)
            .await,
        Err(RevokeFailure {
            error: StoreError::Timeout,
            deleted: false
        })
    );
    let took = started.elapsed();
    assert!(took >= op_timeout.mul_f32(0.9), "{took:?}");
    assert!(took < op_timeout * 2, "{took:?}");
    assert!(valid(&s.load_for_request(&oid, ORIGIN, t).await));
    held.clear();
    // A `WAIT` shortfall comes after the deletions.
    assert_eq!(
        s.revoke_central_checked(&cid.digest(), RevokeReason::Admin)
            .await,
        Err(RevokeFailure {
            error: StoreError::ReplicationShort,
            deleted: true
        })
    );
    assert_eq!(
        s.load_for_request(&oid, ORIGIN, t).await,
        SessionState::Absent
    );
}

/// CX-ST-02: a leased connection lost between a revocation's writes and its `WAIT` fails
/// the operation; it is not retried on another connection (whose `WAIT` would not cover
/// the writes) and does not go back to the pool.
/// `take_many` deletes every key however many there are: a revocation sweeping a large
/// derived index must not fail (Redis's Lua refuses `unpack` past about 8,000 values, which
/// once left such a session impossible to revoke).
#[tokio::test]
async fn redis_take_many_past_lua_unpack_limit() {
    let Some(s) = redis() else { return };
    let keys: Vec<StoreKey> = (0..9_000)
        .map(|i| s.key(RecordType::Picture, &format!("many-{i}")))
        .collect();
    let mset = |keys: &[StoreKey]| {
        let mut cmd = redis::cmd("MSET");
        for k in keys {
            cmd.arg(&k.0).arg("v");
        }
        cmd
    };
    s.backend().raw_command(&mset(&keys)).await.unwrap();
    let taken = s.backend().take_many(&keys).await.unwrap();
    assert!(
        taken
            .iter()
            .all(|v| v.as_ref().is_some_and(|v| v.0 == b"v"))
    );
    assert_eq!(
        s.backend().take_many(&keys).await.unwrap(),
        vec![None; keys.len()]
    );
    // The same through a revocation lease.
    s.backend().raw_command(&mset(&keys)).await.unwrap();
    let lease = s.backend().lease(0).await.unwrap();
    assert_eq!(
        lease
            .take_many(&keys)
            .await
            .unwrap()
            .iter()
            .flatten()
            .count(),
        keys.len()
    );
    drop(lease);
    assert_eq!(
        s.backend().take_many(&keys).await.unwrap(),
        vec![None; keys.len()]
    );
}

#[tokio::test]
async fn redis_lease_lost_before_wait_fails() {
    let Some(url) = redis_url() else { return };
    let (s, _) = redis_wait_sessions(url);
    let lease = s.backend().lease(1).await.unwrap();
    let conn = lease.connection().unwrap();
    let redis::Value::Int(id) = conn
        .raw_command(redis::cmd("CLIENT").arg("ID"))
        .await
        .unwrap()
    else {
        panic!("CLIENT ID")
    };
    let key = s.key(RecordType::Picture, "lease-lost");
    assert_eq!(lease.take_many(&[key]).await, Ok(vec![None]));
    s.backend()
        .raw_command(redis::cmd("CLIENT").arg("KILL").arg("ID").arg(id))
        .await
        .unwrap();
    assert_eq!(
        lease.wait_replicated(1, Duration::from_millis(100)).await,
        Err(StoreError::Connection)
    );
    drop(lease);
    // The next lease is a working connection, not the lost one.
    let lease = s.backend().lease(1).await.unwrap();
    let redis::Value::Int(next) = lease
        .connection()
        .unwrap()
        .raw_command(redis::cmd("CLIENT").arg("ID"))
        .await
        .unwrap()
    else {
        panic!("CLIENT ID")
    };
    assert_ne!(next, id);
    assert_eq!(
        lease.wait_replicated(1, Duration::from_millis(100)).await,
        Err(StoreError::ReplicationShort)
    );
}
