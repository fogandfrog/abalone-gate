//! Red team, wave C: JWT and keys (docs/reviews/waveb-jwt.md).
//!
//! Each `jtNN_…` test asserted the contract-conforming behaviour and failed on the code it
//! was written against (`#[ignore = "red-team: JT-NN …"]`). The findings are fixed: the
//! marks are removed and the tests pin the fixes. JT-03 and JT-04 were adapted to the
//! decided outcomes (see the review's "Resolution" section).

// Helpers outside `#[test]` functions are not covered by clippy.toml's test exemptions.
#![allow(
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    clippy::manual_async_fn
)]

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Instant;

use abalone_core::config::{Application, KeyState, SecretFile, SigningAlg, SigningKey};
use abalone_core::policy::{
    ClaimData, DenyReason, Principal, PrincipalKind, ProviderIdentity, SessionDigest, SessionView,
    UnixTime, claims_refusal, resolve_claim,
};
use abalone_core::secret::{Key32, SecretFileError};
use abalone_core::validate::{IssueKind, MAX_ASSERTION_BYTES, ValidationOptions, check};
use abalone_jwt::lookup::{
    Channel, IDENTITY_PATH, LookupBackend, LookupRequest, LookupResponse, LookupService,
    LookupSession, PictureError, StoreUnavailable,
};
use abalone_jwt::{
    BudgetInputs, Enforcement, HEADER_LINE_PREFIX, Issuer, JwtError, KeySet, LoadedKey,
    TokenIssuer, check_budget, check_provider_strings, derive_subject, is_refused_char, map_claims,
    verify_alg,
};
use abalone_verify::{KeySource, MAX_TOKEN_BYTES, Verifier, VerifierConfig};
use aws_lc_rs::signature::Ed25519KeyPair;
use serde_json::{Value, json};

const ISS: &str = "https://auth.example.com";
const IDP_ISS: &str = "https://logto.example.com/oidc";
const NOW: UnixTime = UnixTime(1_797_076_800);

fn ed_der() -> Vec<u8> {
    let rng = aws_lc_rs::rand::SystemRandom::new();
    Ed25519KeyPair::generate_pkcs8v1(&rng)
        .unwrap()
        .as_ref()
        .to_vec()
}

fn keyset() -> KeySet {
    KeySet::new(vec![
        LoadedKey::from_pkcs8(SigningAlg::EdDSA, KeyState::Active, &ed_der()).unwrap(),
    ])
    .unwrap()
}

fn app(value: Value) -> Application {
    serde_json::from_value(value).unwrap()
}

fn idp(sub: &str) -> ProviderIdentity {
    ProviderIdentity {
        iss: IDP_ISS.into(),
        sub: sub.into(),
    }
}

fn session(central: u8, id_token: Value) -> SessionView {
    let idp = idp(&format!("user-{central}"));
    SessionView {
        central: SessionDigest([central; 32]),
        provider: serde_json::from_value(json!("logto")).unwrap(),
        principal: Principal {
            sub: derive_subject(&idp),
            idp,
            kind: PrincipalKind::User,
        },
        auth_time: UnixTime(NOW.0 - 3600),
        auth_time_asserted: true,
        groups: vec![],
        claims: ClaimData {
            id_token: id_token.as_object().unwrap().clone(),
            userinfo: None,
        },
        absolute_expiry: UnixTime(NOW.0 + 86_400),
    }
}

fn sid_key() -> Key32 {
    Key32::new([7; 32])
}

fn verifier_for(keys: &KeySet, app: &Application) -> Verifier {
    Verifier::new(VerifierConfig::new(
        ISS,
        app.audience.as_str(),
        verify_alg(app.algorithm),
        KeySource::Pinned(keys.public_jwks_for(app.algorithm).unwrap()),
    ))
    .unwrap()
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

/// Whether any string in `v` (at any depth) holds a character the login-time check
/// refuses (identity-jwt.md §9).
fn holds_refused_char(v: &Value) -> bool {
    match v {
        Value::String(s) => s.chars().any(is_refused_char),
        Value::Array(items) => items.iter().any(holds_refused_char),
        Value::Object(map) => map
            .iter()
            .any(|(k, v)| k.chars().any(is_refused_char) || holds_refused_char(v)),
        _ => false,
    }
}

// --- lookup API fixture --------------------------------------------------------------

/// The session store as the lookup API sees it: (`sid`, audience) → session.
#[derive(Default)]
struct Store(Mutex<BTreeMap<(String, String), SessionView>>);

impl LookupBackend for Store {
    fn session(
        &self,
        sid: &str,
        audience: &str,
        _now: UnixTime,
    ) -> impl Future<Output = Result<Option<LookupSession>, StoreUnavailable>> + Send {
        let found = self
            .0
            .lock()
            .unwrap()
            .get(&(sid.to_owned(), audience.to_owned()))
            .cloned()
            .map(|view| LookupSession {
                view,
                has_picture: false,
            });
        async move { Ok(found) }
    }

    fn picture(
        &self,
        _session: &LookupSession,
        _now: UnixTime,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, PictureError>> + Send {
        async { Ok(None) }
    }
}

struct Lookup {
    service: LookupService<Store>,
    issuer: TokenIssuer,
    /// Fixed monotonic time: no bucket refills during a test.
    mono: Instant,
}

impl Lookup {
    fn new(apps: &[Application]) -> Self {
        let keys = Arc::new(keyset());
        let mono = Instant::now();
        let service = LookupService::new(ISS, apps, &keys, 1, Store::default(), mono).unwrap();
        Self {
            service,
            issuer: TokenIssuer::new(keys, ISS, sid_key()).with_cache_sessions(0),
            mono,
        }
    }

    /// Issues a token and records its `sid` the way the gate's `sidmap` write does.
    fn token(&self, app: &Application, s: &SessionView) -> String {
        let a = self.issuer.issue(app, s, NOW).unwrap();
        self.service
            .backend()
            .0
            .lock()
            .unwrap()
            .insert((a.sid, app.audience.clone()), s.clone());
        a.compact
    }

    fn get(&self, token: &str) -> LookupResponse {
        let auth = format!("Bearer {token}");
        let auth: [&[u8]; 1] = [auth.as_bytes()];
        let req = LookupRequest {
            method: "GET",
            path: IDENTITY_PATH,
            authorization: &auth,
            channel: Channel::Plain,
        };
        block_on(self.service.handle(&req, NOW, self.mono))
    }
}

// --- JT-02 ---------------------------------------------------------------------------

/// lookup-api.md §6: a per-application bucket (50/s, burst 100) and a per-`sid` limit
/// (10/minute). One `sid` is held to 10 lookups a minute, so it must not be able to
/// spend the budget every other session of the application shares: requests refused by
/// the per-`sid` limit still take a token from the application's bucket.
#[test]
fn jt02_one_sid_drains_the_application_lookup_budget() {
    let wiki = app(json!({
        "id": "wiki",
        "audience": "https://wiki.example.com",
        "lookup": {
            "enabled": true,
            "rate_limit_per_second": 50,
            "claims": [{"name": "email", "from": "id_token:email", "type": "string", "max_length": 254}],
        },
    }));
    let f = Lookup::new(std::slice::from_ref(&wiki));
    let email = json!({"email": "user@example.com"});
    // One token (for instance captured on the plaintext Abalone → upstream hop, R6, or
    // held by a compromised module of the application), replayed 100 times at once.
    let attacker = f.token(&wiki, &session(1, email.clone()));
    let statuses: Vec<u16> = (0..100).map(|_| f.get(&attacker).status).collect();
    assert_eq!(statuses.iter().filter(|s| **s == 200).count(), 10);
    assert!(statuses[10..].iter().all(|s| *s == 429), "per-sid limit");

    // Another user's first lookup, the one the per-application budget exists for.
    let victim = f.token(&wiki, &session(2, email));
    let r = f.get(&victim);
    assert_eq!(
        r.status,
        200,
        "a session that made no lookup is refused: {}",
        String::from_utf8_lossy(&r.body)
    );
}

// --- JT-03 ---------------------------------------------------------------------------

/// identity-jwt.md §9: provider strings with U+0000–U+001F, U+007F, U+2028 or U+2029 are
/// refused, never emitted, and the size budget counts provider strings at two bytes per
/// byte because of it. The check runs once, at login, against the mappings configured at
/// that moment; sessions outlive configuration changes (absolute timeout up to 30 days,
/// stored in Redis across rolling restarts), and the central record keeps every ID-token
/// and userinfo claim. A claim mapped after the login was emitted unchecked.
///
/// Fixed: the same rule runs at emission (`abalone_core::claims::check_claim`). Decided
/// outcome: the policy core refuses the session's requests to that application with 403
/// `provider_string_invalid` (the login would have been refused), issuance refuses the
/// value, and the lookup API leaves it out of its answer (a token issued before the
/// configuration change, still live on the new replicas, reaches it).
#[test]
fn jt03_claim_mapped_after_login_is_emitted_unchecked() {
    let before = app(json!({
        "id": "wiki",
        "audience": "https://wiki.example.com",
        "lookup": {"enabled": true},
    }));
    let name = json!({"name": "name", "from": "id_token:name", "type": "string", "max_length": 64});
    let after = app(json!({
        "id": "wiki",
        "audience": "https://wiki.example.com",
        "claims": [name.clone()],
        "lookup": {"enabled": true, "claims": [name]},
    }));
    let s = session(
        3,
        json!({"name": "Ada\u{2028}<script>\u{7f}\u{1b}[31m", "email": "ada@example.com"}),
    );
    // The login, under the configuration of the day: nothing maps `name`, so it passes.
    check_provider_strings(std::slice::from_ref(&before), &s.principal.idp, &s.claims).unwrap();
    // The same value under the new configuration would have been refused at login.
    assert!(
        check_provider_strings(std::slice::from_ref(&after), &s.principal.idp, &s.claims).is_err()
    );

    // After a rolling restart with the new mapping, the existing session is refused by the
    // policy core, before issuance (403 `access.denied` reason `provider_string_invalid`).
    assert_eq!(
        claims_refusal(&after, &s),
        Some(DenyReason::ProviderStringInvalid)
    );
    assert_eq!(resolve_claim(&after.claims[0], &after, &s), None);
    // Issuance, the defence for any other caller, never emits the value either.
    let f = Lookup::new(std::slice::from_ref(&after));
    assert!(matches!(
        f.issuer.issue(&after, &s, NOW),
        Err(JwtError::ProviderStringInvalid(n)) if n == "name"
    ));
    // A token an old replica issued under the old configuration, presented to the lookup
    // API under the new one: answered, without the value.
    let token = f.token(&before, &s);
    let keys = f.issuer.keys();
    let identity = verifier_for(keys, &after)
        .verify(&[token.as_bytes()], NOW.0)
        .unwrap();
    let claims = Value::Object(identity.claims.into_iter().collect());
    let r = f.get(&token);
    assert_eq!(r.status, 200);
    let body: Value = serde_json::from_slice(&r.body).unwrap();
    assert!(
        !holds_refused_char(&claims) && !holds_refused_char(&body),
        "a refused provider string was emitted: assertion {claims}, lookup answer {body}"
    );
    assert_eq!(body["claims"], json!({}), "{body}");
    // A clean value under the same mapping is emitted in both.
    let clean = session(30, json!({"name": "Ada Lovelace"}));
    assert_eq!(claims_refusal(&after, &clean), None);
    let token = f.token(&after, &clean);
    let body: Value = serde_json::from_slice(&f.get(&token).body).unwrap();
    assert_eq!(body["claims"]["name"], "Ada Lovelace");
}

// --- JT-04 ---------------------------------------------------------------------------

/// configuration.md §2.9 allowed `max_assertion_bytes` up to 64 KiB and rule 12 accepts any
/// configuration whose worst case fits it; identity-jwt.md §10 set no size limit. The
/// verifier crate, and Abalone's own lookup API (which verifies with it), refuse every
/// token over `MAX_TOKEN_BYTES` (16 KiB) as malformed. A configuration `config validate`
/// accepted therefore produced tokens that no verifier accepts.
///
/// Fixed: validation caps `max_assertion_bytes` at 16 KiB (rule 1), so the whole header
/// line, and with it the token, fits `MAX_TOKEN_BYTES`. The test checks the cap, then fills
/// a 16 KiB budget with a worst-case user and has the token verified and looked up.
#[test]
fn jt04_token_within_a_valid_budget_is_refused_by_the_verifier() {
    // A budget over 16 KiB is refused by `config validate`.
    let config = |size: &str| {
        format!(
            r#"
version = 1
[auth]
origin = "https://auth.example.com"
[session_store]
backend = "memory"
[secrets]
session_encryption_key_file = "/s/a"
sid_key_file = "/s/b"
log_hash_key_file = "/s/c"
[[applications]]
id = "wiki"
audience = "https://wiki.example.com"
max_assertion_bytes = "{size}"
"#
        )
    };
    let opts = ValidationOptions {
        debug_build: false,
        read_files: false,
    };
    for (size, refused) in [
        ("64KiB", true),
        ("17KiB", true),
        ("16385B", true),
        ("16KiB", false),
        ("1KiB", false),
    ] {
        let report = check(&abalone_core::config::parse(&config(size)).unwrap(), opts);
        let hit = report.errors().any(|i| {
            i.kind == IssueKind::Rule
                && i.rule == 1
                && i.at == "applications[wiki].max_assertion_bytes"
        });
        assert_eq!(hit, refused, "{size}: {:#?}", report.issues);
    }
    // The largest allowed header line holds a token the verifier accepts.
    let cap = usize::try_from(MAX_ASSERTION_BYTES.get()).unwrap();
    assert!(cap - HEADER_LINE_PREFIX.len() <= MAX_TOKEN_BYTES);

    // At the cap: as many 256-byte groups as rule 12 lets a 16 KiB budget hold.
    let inputs = BudgetInputs {
        issuer: ISS,
        idp_issuers: &[IDP_ISS],
        max_subject: 255,
        nesting_depth: 0,
    };
    let wiki_with = |items: u32| {
        app(json!({
            "id": "wiki",
            "audience": "https://wiki.example.com",
            "max_assertion_bytes": "16KiB",
            "claims": [{
                "name": "groups", "from": "id_token:groups", "type": "string_array",
                "max_items": items, "max_item_length": 256,
            }],
            "lookup": {"enabled": true},
        }))
    };
    let items = (1..=256u32)
        .rev()
        .find(|n| check_budget(&wiki_with(*n), &inputs).is_ok())
        .unwrap();
    let wiki = wiki_with(items);
    let worst = check_budget(&wiki, &inputs).unwrap();
    // A worst-case user: every provider string made of characters JSON escapes (`"` and
    // `\`, two bytes each), groups distinct, the provider subject at its 255-byte maximum.
    let groups: Vec<String> = (0..items)
        .map(|i| {
            (0..256u32)
                .map(|b| {
                    if b < 32 && (i >> b) & 1 == 1 {
                        '"'
                    } else {
                        '\\'
                    }
                })
                .collect()
        })
        .collect();
    let mut s = session(4, json!({ "groups": groups }));
    s.principal.idp.sub = "\\".repeat(255);
    s.principal.sub = derive_subject(&s.principal.idp);
    check_provider_strings(std::slice::from_ref(&wiki), &s.principal.idp, &s.claims).unwrap();
    let f = Lookup::new(std::slice::from_ref(&wiki));
    let token = f.token(&wiki, &s);
    let line = HEADER_LINE_PREFIX.len() + token.len();
    assert!(
        u64::try_from(line).unwrap() <= worst
            && line > cap - 1024
            && token.len() <= MAX_TOKEN_BYTES,
        "{items} groups: token {} bytes, line {line}, worst {worst}",
        token.len()
    );

    // An application verifying it as docs/verifying-abalone-tokens.md says.
    let verified = verifier_for(f.issuer.keys(), &wiki).verify(&[token.as_bytes()], NOW.0);
    // And the lookup API, with the exact token Abalone issued.
    let r = f.get(&token);
    assert!(
        verified.is_ok() && r.status == 200,
        "verifier: {verified:?}; lookup API: {} {}",
        r.status,
        String::from_utf8_lossy(&r.body)
    );
    assert_eq!(verified.unwrap().claims["groups"], json!(groups));
}

// --- JT-05 ---------------------------------------------------------------------------

/// identity-jwt.md §6: one token is cached per (central session, application) and reused
/// while more than half its lifetime remains. Expired tokens were only dropped once the
/// cache held `DEFAULT_CACHE_SESSIONS` (100 000) sessions, so a replica kept up to
/// 100 000 × applications tokens whatever was live: about 0.5 GB per ML-DSA-65
/// application at ~5 KB a token, 6 GB at the former 64 KiB budget ceiling.
///
/// Fixed: an insertion a minute or more after the last sweep drops expired tokens.
#[test]
fn jt05_token_cache_keeps_expired_tokens() {
    let wiki = app(json!({"id": "wiki", "audience": "https://wiki.example.com"}));
    let issuer = TokenIssuer::new(Arc::new(keyset()), ISS, sid_key());
    let id_token = json!({});
    for n in 0..1000u32 {
        let mut s = session(0, id_token.clone());
        s.central = SessionDigest({
            let mut d = [0u8; 32];
            d[..4].copy_from_slice(&n.to_be_bytes());
            d
        });
        issuer.issue(&wiki, &s, NOW).unwrap();
    }
    assert_eq!(issuer.cached_sessions(), 1000);
    // An hour later every one of them has expired; traffic goes on with new sessions.
    let later = UnixTime(NOW.0 + 3600);
    for n in 0..10u8 {
        let s = session(n.saturating_add(100), id_token.clone());
        issuer.issue(&wiki, &s, later).unwrap();
    }
    assert!(
        issuer.cached_sessions() <= 10,
        "{} sessions cached, 10 with a live token",
        issuer.cached_sessions()
    );
}

// --- JT-06 ---------------------------------------------------------------------------

/// configuration.md §1: Abalone refuses a secret file that is world-readable or
/// group-writable, and §2.8 lists `private_key_file` as a secret. `KeySet::load` (used by
/// `serve` after validation and by `abalone keys status` without it) read key files with
/// `std::fs::read`: no mode check, no absolute-path or regular-file check, no size bound.
///
/// Fixed: `LoadedKey::from_file` reads through `read_secret_file`, which also refuses
/// world-writable files now (CX-JWT-01).
#[test]
fn jt06_key_loading_skips_the_secret_file_checks() {
    use std::os::unix::fs::PermissionsExt;
    // Under target/, never the shared system temp directory (Semgrep temp-dir).
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/test-files")
        .join(format!("redteam-jwt-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let load = |mode: u32| {
        let path = dir.join(format!("signing-{mode:o}.der"));
        std::fs::write(&path, ed_der()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        let entry = SigningKey {
            alg: SigningAlg::EdDSA,
            state: KeyState::Active,
            private_key_file: SecretFile(path),
        };
        KeySet::load(std::slice::from_ref(&entry))
    };
    // World-readable, group-writable, world-writable.
    let refused: Vec<_> = [0o644, 0o604, 0o620, 0o602, 0o402]
        .into_iter()
        .map(|mode| (mode, load(mode)))
        .collect();
    let accepted: Vec<_> = [0o400, 0o600, 0o440, 0o640]
        .into_iter()
        .map(|mode| (mode, load(mode)))
        .collect();
    // A relative path is refused before any read.
    let relative = LoadedKey::from_file(
        SigningAlg::EdDSA,
        KeyState::Active,
        std::path::Path::new("signing.der"),
    );
    let _ = std::fs::remove_dir_all(&dir);
    for (mode, loaded) in refused {
        assert!(
            matches!(
                loaded,
                Err(JwtError::KeyFile(SecretFileError::Permissions(m))) if m == mode
            ),
            "a {mode:o} signing key was loaded"
        );
    }
    for (mode, loaded) in accepted {
        assert!(loaded.is_ok(), "{mode:o}: {:?}", loaded.err());
    }
    assert!(matches!(
        relative,
        Err(JwtError::KeyFile(SecretFileError::NotAbsolute))
    ));
}

// --- JT-07 ---------------------------------------------------------------------------

/// identity-jwt.md §7: a `required` claim with no value is refused with 403 and
/// `access.denied` reason `required_claim_missing`. The policy core decided that
/// (`resolve_claim`), then issuance mapped the claims again with other rules: it counted
/// an integer above `i64::MAX` as absent (the core accepted `is_u64`) and an over-limit
/// required string as missing (the core ignored the limits). The two disagreed, and the
/// gate turned issuance's `RequiredClaimMissing` into a 500 with `assertion.failed` reason
/// `signing_error`.
///
/// Fixed: both use `abalone_core::claims::check_claim`, and the core refuses with
/// `required_claim_missing` (`claims_refusal`) before issuance runs.
#[test]
fn jt07_policy_and_issuance_disagree_on_required_claims() {
    let wiki = app(json!({
        "id": "wiki",
        "audience": "https://wiki.example.com",
        "claims": [
            {"name": "employee_number", "from": "id_token:employee_number", "type": "integer",
             "required": true},
            {"name": "department", "from": "id_token:department", "type": "string",
             "max_length": 8, "required": true},
        ],
    }));
    let mut disagreements = Vec::new();
    for (claim, value) in [
        ("employee_number", json!(u64::MAX)),
        ("department", json!("engineering")),
        ("employee_number", json!(i64::MIN)),
        ("department", json!("12345678")),
    ] {
        let mut id_token = json!({"employee_number": 7, "department": "eng"});
        id_token[claim] = value;
        let s = session(5, id_token);
        let policy_forwards = wiki
            .claims
            .iter()
            .filter(|m| m.required)
            .all(|m| abalone_core::policy::resolve_claim(m, &wiki, &s).is_some());
        assert_eq!(
            policy_forwards,
            claims_refusal(&wiki, &s).is_none(),
            "{claim}"
        );
        let issued = map_claims(&wiki.claims, &wiki.roles, &s, Enforcement::Assertion);
        if policy_forwards != issued.is_ok() {
            disagreements.push(format!(
                "{claim}: policy forwards = {policy_forwards}, issuance = {issued:?}"
            ));
        }
        if !policy_forwards {
            assert_eq!(
                claims_refusal(&wiki, &s),
                Some(DenyReason::RequiredClaimMissing),
                "{claim}"
            );
        }
    }
    assert!(disagreements.is_empty(), "{disagreements:#?}");
}
