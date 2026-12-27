//! Assertion issuance (identity-jwt.md §2, §3, §6, §9) and the per-session token cache.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use abalone_core::config::{Application, SigningAlg};
use abalone_core::policy::{PrincipalKind, SessionDigest, SessionView, UnixTime};
use abalone_core::secret::{Key32, REDACTED};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;

use crate::claims::{Enforcement, map_claims};
use crate::keys::KeySet;
use crate::{JwtError, TYP, VERSION, derive_sid, derive_subject};

/// `Abalone-Assertion: `, counted in the size budget (§9).
pub const HEADER_LINE_PREFIX: &str = "Abalone-Assertion: ";

/// An issued assertion: the serialized JWS, plus what audit and caching need.
#[derive(Clone)]
pub struct Assertion {
    /// Serialized header value, including General JWS JSON for JWS audiences.
    pub compact: String,
    pub jti: String,
    pub sid: String,
    pub iat: UnixTime,
    pub exp: UnixTime,
    /// Mapped claims left out by `on_oversize = "omit"` (`assertion.claim_omitted`).
    pub omitted_claims: Vec<String>,
}

impl std::fmt::Debug for Assertion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Assertion")
            .field("compact", &REDACTED)
            .field("exp", &self.exp)
            .finish()
    }
}

/// Issues assertions, caching one per (central session, application) and reissuing when
/// less than half the lifetime remains (identity-jwt.md §6).
pub trait Issuer: Send + Sync + 'static {
    fn issue(
        &self,
        app: &Application,
        session: &SessionView,
        now: UnixTime,
    ) -> Result<Assertion, JwtError>;

    /// Drops cached assertions of a session (rotation, revocation, logout).
    fn forget(&self, central: &SessionDigest);
}

/// Writes JSON object members in a fixed order (serde_json's map sorts by name).
struct ObjectWriter(String);

impl ObjectWriter {
    fn new() -> Self {
        Self(String::from("{"))
    }

    fn member(&mut self, name: &str, value: &Value) -> Result<(), JwtError> {
        if self.0.len() > 1 {
            self.0.push(',');
        }
        self.0
            .push_str(&serde_json::to_string(name).map_err(|_| JwtError::Signing)?);
        self.0.push(':');
        self.0
            .push_str(&serde_json::to_string(value).map_err(|_| JwtError::Signing)?);
        Ok(())
    }

    fn finish(mut self) -> String {
        self.0.push('}');
        self.0
    }
}

fn random_jti() -> Result<String, JwtError> {
    let mut bytes = [0u8; 16];
    aws_lc_rs::rand::fill(&mut bytes).map_err(|_| JwtError::Signing)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// The JOSE header, members in the order of §2.
pub(crate) fn header_json(alg: &str, kid: &str) -> Result<String, JwtError> {
    protected_json(TYP, alg, kid)
}

fn protected_json(typ: &str, alg: &str, kid: &str) -> Result<String, JwtError> {
    let mut w = ObjectWriter::new();
    w.member("typ", &Value::from(typ))?;
    w.member("alg", &Value::from(alg))?;
    w.member("kid", &Value::from(kid))?;
    Ok(w.finish())
}

// All interpolated values are unpadded base64url. Sizing uses the exact same envelope.
pub(crate) fn general_jws(
    policy: SigningAlg,
    payload: &str,
    keys: Option<&KeySet>,
    placeholder: &str,
) -> Result<String, JwtError> {
    let part = |alg: SigningAlg| -> Result<String, JwtError> {
        let key = keys
            .map(|set| set.active(alg).ok_or(JwtError::NoActiveKey(alg)))
            .transpose()?;
        let kid = key.map_or(placeholder, |k| k.kid.0.as_str());
        let h = URL_SAFE_NO_PAD.encode(protected_json(
            crate::verify_alg(policy).json_typ(),
            alg.jose_name(),
            kid,
        )?);
        let s = if let Some(k) = key {
            URL_SAFE_NO_PAD.encode(k.sign(format!("{h}.{payload}").as_bytes())?)
        } else {
            String::new()
        };
        Ok(format!(r#"{{"protected":"{h}","signature":"{s}"}}"#))
    };
    let signatures = policy
        .components()
        .iter()
        .copied()
        .map(part)
        .collect::<Result<Vec<_>, _>>()?
        .join(",");
    Ok(format!(
        r#"{{"payload":"{payload}","signatures":[{signatures}]}}"#
    ))
}

/// Builds and signs one assertion, without caching.
pub fn build_assertion(
    keys: &KeySet,
    issuer: &str,
    sid_key: &Key32,
    app: &Application,
    session: &SessionView,
    now: UnixTime,
) -> Result<Assertion, JwtError> {
    let mapped = map_claims(&app.claims, &app.roles, session, Enforcement::Assertion)?;
    let iat = now.0;
    let exp = iat
        .checked_add(app.token_lifetime.get().as_secs())
        .ok_or(JwtError::Signing)?;
    let sid = derive_sid(sid_key, &session.central, &app.audience);
    let jti = random_jti()?;
    let kind = match session.principal.kind {
        PrincipalKind::User => "user",
    };

    let mut p = ObjectWriter::new();
    p.member("ver", &Value::from(VERSION))?;
    p.member("iss", &Value::from(issuer))?;
    p.member("aud", &Value::from(app.audience.as_str()))?;
    p.member(
        "sub",
        &Value::from(derive_subject(&session.principal.idp).0),
    )?;
    // `iss` sorts before `sub`, so serde_json's sorted map keeps the contract's order.
    let idp = serde_json::json!({
        "iss": session.principal.idp.iss,
        "sub": session.principal.idp.sub,
    });
    p.member("idp", &idp)?;
    p.member("kind", &Value::from(kind))?;
    p.member("sid", &Value::from(sid.as_str()))?;
    p.member("iat", &Value::from(iat))?;
    p.member("nbf", &Value::from(iat))?;
    p.member("exp", &Value::from(exp))?;
    p.member("jti", &Value::from(jti.as_str()))?;
    p.member("auth_time", &Value::from(session.auth_time.0))?;
    for (name, value) in &mapped.values {
        p.member(name, value)?;
    }
    let payload = p.finish();

    let compact = if app.assertion_format() == abalone_core::config::AssertionFormat::Jws {
        general_jws(
            app.algorithm,
            &URL_SAFE_NO_PAD.encode(payload),
            Some(keys),
            "",
        )?
    } else {
        if app.algorithm.components().len() != 1 {
            return Err(JwtError::Signing);
        }
        let key = keys
            .active(app.algorithm)
            .ok_or(JwtError::NoActiveKey(app.algorithm))?;
        let header = header_json(app.algorithm.jose_name(), &key.kid.0)?;
        let mut compact = URL_SAFE_NO_PAD.encode(header);
        compact.push('.');
        URL_SAFE_NO_PAD.encode_string(payload, &mut compact);
        let signature = key.sign(compact.as_bytes())?;
        compact.push('.');
        URL_SAFE_NO_PAD.encode_string(signature, &mut compact);
        compact
    };

    let line =
        u64::try_from(HEADER_LINE_PREFIX.len().saturating_add(compact.len())).unwrap_or(u64::MAX);
    if line > app.max_assertion_bytes.get() {
        return Err(JwtError::Oversize);
    }
    Ok(Assertion {
        compact,
        jti,
        sid,
        iat: UnixTime(iat),
        exp: UnixTime(exp),
        omitted_claims: mapped.omitted,
    })
}

/// Default bound on sessions held in the token cache of one replica.
pub const DEFAULT_CACHE_SESSIONS: usize = 100_000;

/// Interval between two sweeps of expired tokens out of the cache, in seconds. Memory
/// then tracks the sessions active within the last `token_lifetime` plus this interval
/// (wave C review JT-05), not the [`DEFAULT_CACHE_SESSIONS`] bound.
pub const CACHE_SWEEP_INTERVAL_SECS: u64 = 60;

/// Cached tokens per session, audience, signature set and format, and when expired ones were last removed.
#[derive(Default)]
struct TokenCache {
    sessions: HashMap<
        SessionDigest,
        HashMap<(String, SigningAlg, abalone_core::config::AssertionFormat), Assertion>,
    >,
    last_sweep: u64,
}

impl TokenCache {
    /// Drops every token whose `exp` has passed, and sessions left without one.
    fn remove_expired(&mut self, now: UnixTime) {
        self.sessions.retain(|_, m| {
            m.retain(|_, a| a.exp > now);
            !m.is_empty()
        });
    }

    /// At most once per [`CACHE_SWEEP_INTERVAL_SECS`] (or after the clock stepped back by
    /// as much), an O(n) sweep under the lock, amortised over the insertions in between.
    fn sweep_if_due(&mut self, now: UnixTime) {
        if now.0.abs_diff(self.last_sweep) >= CACHE_SWEEP_INTERVAL_SECS {
            self.remove_expired(now);
            self.last_sweep = now.0;
        }
    }
}

/// The issuer of one replica: its keys, its auth origin and `sid_key`, and the token cache.
pub struct TokenIssuer {
    keys: Arc<KeySet>,
    issuer: String,
    sid_key: Key32,
    max_sessions: usize,
    cache: Mutex<TokenCache>,
}

impl std::fmt::Debug for TokenIssuer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenIssuer")
            .field("issuer", &self.issuer)
            .field("keys", &self.keys)
            .finish_non_exhaustive()
    }
}

impl TokenIssuer {
    #[must_use]
    pub fn new(keys: Arc<KeySet>, issuer: impl Into<String>, sid_key: Key32) -> Self {
        Self {
            keys,
            issuer: issuer.into(),
            sid_key,
            max_sessions: DEFAULT_CACHE_SESSIONS,
            cache: Mutex::new(TokenCache::default()),
        }
    }

    /// Changes the cache bound (sessions); 0 disables caching.
    #[must_use]
    pub fn with_cache_sessions(mut self, max_sessions: usize) -> Self {
        self.max_sessions = max_sessions;
        self
    }

    #[must_use]
    pub fn keys(&self) -> &KeySet {
        &self.keys
    }

    fn cache(&self) -> MutexGuard<'_, TokenCache> {
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Sessions currently cached (for metrics and tests).
    #[must_use]
    pub fn cached_sessions(&self) -> usize {
        self.cache().sessions.len()
    }
}

/// A cached token is reused while more than half its lifetime remains (§6).
fn reusable(a: &Assertion, lifetime: u64, now: UnixTime) -> bool {
    a.iat <= now
        && a.exp
            .0
            .checked_sub(now.0)
            .is_some_and(|remaining| remaining.saturating_mul(2) > lifetime)
}

impl Issuer for TokenIssuer {
    fn issue(
        &self,
        app: &Application,
        session: &SessionView,
        now: UnixTime,
    ) -> Result<Assertion, JwtError> {
        let lifetime = app.token_lifetime.get().as_secs();
        if let Some(a) = self
            .cache()
            .sessions
            .get(&session.central)
            .and_then(|m| m.get(&(app.audience.clone(), app.algorithm, app.assertion_format())))
            .filter(|a| reusable(a, lifetime, now))
        {
            return Ok(a.clone());
        }
        let fresh = build_assertion(&self.keys, &self.issuer, &self.sid_key, app, session, now)?;
        if self.max_sessions > 0 {
            let mut cache = self.cache();
            cache.sweep_if_due(now);
            if !cache.sessions.contains_key(&session.central)
                && cache.sessions.len() >= self.max_sessions
            {
                cache.remove_expired(now);
                if cache.sessions.len() >= self.max_sessions {
                    cache.sessions.clear();
                }
            }
            cache.sessions.entry(session.central).or_default().insert(
                (app.audience.clone(), app.algorithm, app.assertion_format()),
                fresh.clone(),
            );
        }
        Ok(fresh)
    }

    fn forget(&self, central: &SessionDigest) {
        self.cache().sessions.remove(central);
    }
}
