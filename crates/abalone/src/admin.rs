//! Administration commands (ADR 0003): `sessions list|revoke`, `keys status`. They run
//! inside the pod against the configured store and write one `admin.*` audit event each
//! (audit-events.md §3). Output carries keyed session hashes, provider identities and
//! times; never a session identifier, token, claim value or e-mail address.

use std::fmt::Write as _;
use std::time::{Duration, UNIX_EPOCH};

use abalone_core::config::{Config, KeyState};
use abalone_core::policy::UnixTime;
use abalone_jwt::KeySet;
use abalone_session::{Backend, RevokeReason, ScanCursor, Sessions};
use abalone_telemetry::time::rfc3339_millis;
use abalone_telemetry::{AdminFilter, Envelope, Event, Telemetry};

/// Upper bound on sessions `sessions list` reads; past it, the output says it was
/// truncated. `sessions revoke` has no cap: it walks the whole store (red-team RF-02).
pub const SCAN_LIMIT: usize = 200_000;

/// Which sessions a command applies to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Selector {
    All,
    /// Provider issuer and subject.
    User {
        iss: String,
        sub: String,
    },
    /// A keyed session hash (`sh1.…`) from the audit log.
    Session(String),
    /// Provider issuer and the provider's `sid` (a back-channel logout by hand).
    ProviderSession {
        iss: String,
        sid: String,
    },
}

impl Selector {
    #[must_use]
    pub const fn filter(&self) -> AdminFilter {
        match self {
            Self::All => AdminFilter::All,
            Self::User { .. } => AdminFilter::User,
            Self::Session(_) => AdminFilter::Session,
            Self::ProviderSession { .. } => AdminFilter::ProviderSession,
        }
    }
}

fn time(t: UnixTime) -> String {
    UNIX_EPOCH
        .checked_add(Duration::from_secs(t.0))
        .map_or_else(|| "-".to_owned(), rfc3339_millis)
}

/// `sessions list`: one line per central session matching `sel`.
pub async fn list<B: Backend>(
    sessions: &Sessions<B>,
    telemetry: &Telemetry,
    sel: &Selector,
) -> Result<String, String> {
    let now = UnixTime::now();
    let all = sessions
        .list_central(SCAN_LIMIT, now)
        .await
        .map_err(|e| format!("session store: {e}"))?;
    let truncated = all.len() >= SCAN_LIMIT;
    let mut out =
        String::from("session\tprovider\tidp_iss\tidp_sub\tcreated\tlast_seen\texpires\n");
    let mut n: u64 = 0;
    for (digest, c) in all {
        let hash = telemetry.session_hash(&digest);
        let keep = match sel {
            Selector::All => true,
            Selector::User { iss, sub } => c.identity.iss == *iss && c.identity.sub == *sub,
            Selector::Session(h) => hash.0 == *h,
            Selector::ProviderSession { iss, sid } => {
                c.identity.iss == *iss && c.provider_sid.as_deref() == Some(sid.as_str())
            }
        };
        if !keep {
            continue;
        }
        n = n.saturating_add(1);
        let _ = writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}",
            hash.0,
            c.provider,
            c.identity.iss,
            c.identity.sub,
            time(c.created_at),
            time(c.last_seen),
            time(c.absolute_expiry),
        );
    }
    let _ = writeln!(out, "{n} session(s)");
    if truncated {
        let _ = writeln!(out, "(stopped after {SCAN_LIMIT} sessions)");
    }
    telemetry.audit(
        Envelope::default(),
        Event::AdminSessionsListed {
            filter: sel.filter(),
        },
    );
    Ok(out)
}

/// `sessions revoke`: revokes every matching central session and what derives from it.
/// The count is the number of sessions revoked (central plus origin), as in
/// `session.revoked`.
///
/// `--all` and `--session` walk every central session in the store, page by page, with
/// no cap (red-team RF-02): a walk stopped at a limit would leave sessions valid while
/// reporting success. If a revocation fails, or the store stops the walk, the command
/// fails, says so, and `admin.sessions_revoked` records a failure (reason `incomplete`)
/// with the count it could confirm; it never records a partial revocation as a success.
/// Sessions created while the walk runs may or may not be reached.
pub async fn revoke<B: Backend>(
    sessions: &Sessions<B>,
    telemetry: &Telemetry,
    sel: &Selector,
) -> Result<String, String> {
    let store = |e| format!("session store: {e}");
    let audit = |count, complete| {
        telemetry.audit(
            Envelope::default(),
            Event::AdminSessionsRevoked {
                count,
                filter: sel.filter(),
                complete,
            },
        );
    };
    let indexed = match sel {
        Selector::User { iss, sub } => {
            sessions
                .revoke_by_provider(iss, Some(sub), None, RevokeReason::Admin)
                .await
        }
        Selector::ProviderSession { iss, sid } => {
            sessions
                .revoke_by_provider(iss, None, Some(sid), RevokeReason::Admin)
                .await
        }
        Selector::All | Selector::Session(_) => return revoke_walk(sessions, telemetry, sel).await,
    };
    match indexed {
        Ok(count) => {
            audit(count, true);
            Ok(format!("{count} session(s) revoked\n"))
        }
        Err(e) => {
            // The sessions it did revoke are not reported by the store: none confirmed.
            audit(0, false);
            Err(store(e))
        }
    }
}

/// `sessions revoke --all` and `--session` (see [`revoke`]).
async fn revoke_walk<B: Backend>(
    sessions: &Sessions<B>,
    telemetry: &Telemetry,
    sel: &Selector,
) -> Result<String, String> {
    let mut count: u32 = 0;
    // One session whose revocation fails (an unreadable index, a replica shortfall) must
    // not stop the others: go on, then report the failures.
    let mut failed: u32 = 0;
    let mut first_error = None;
    let mut stopped = None;
    let mut found = false;
    let mut cursor = Some(ScanCursor::START);
    'walk: while let Some(at) = cursor {
        let (page, next) = match sessions.central_digest_page(at).await {
            Ok(p) => p,
            Err(e) => {
                stopped = Some(e);
                break;
            }
        };
        for digest in page {
            if let Selector::Session(h) = sel
                && telemetry.session_hash(&digest).0 != *h
            {
                continue;
            }
            match sessions.revoke_central(&digest, RevokeReason::Admin).await {
                Ok(n) => count = count.saturating_add(n),
                Err(e) => {
                    failed = failed.saturating_add(1);
                    first_error.get_or_insert(e);
                }
            }
            if matches!(sel, Selector::Session(_)) {
                // A keyed hash names one central session.
                found = true;
                break 'walk;
            }
        }
        cursor = next;
    }
    let complete = stopped.is_none() && first_error.is_none();
    telemetry.audit(
        Envelope::default(),
        Event::AdminSessionsRevoked {
            count,
            filter: sel.filter(),
            complete,
        },
    );
    let mut problems = Vec::new();
    if let Some(e) = first_error {
        problems.push(format!(
            "{failed} central session(s) not revoked, first session store: {e}"
        ));
    }
    if let Some(e) = stopped {
        problems.push(format!(
            "the walk over the session store stopped (session store: {e}): sessions it did \
             not reach may still be valid; run the command again"
        ));
    }
    if !problems.is_empty() {
        return Err(format!(
            "{count} session(s) revoked; {}",
            problems.join("; ")
        ));
    }
    if matches!(sel, Selector::Session(_)) && !found {
        return Ok("0 session(s) revoked: no valid central session has that hash\n".to_owned());
    }
    Ok(format!("{count} session(s) revoked\n"))
}

fn minutes(secs: u64) -> String {
    let (m, r) = (secs / 60, secs % 60);
    if r == 0 {
        format!("{m} min")
    } else {
        format!("{m} min {r} s")
    }
}

/// `keys status`: each key's `kid`, algorithm and state, and the rotation waiting times
/// of identity-jwt.md §8, which the operator is responsible for.
#[must_use]
pub fn keys_status(c: &Config, keys: &KeySet) -> String {
    let mut out = String::from("kid\talg\tstate\n");
    for (kid, alg, state) in keys.status() {
        let state = match state {
            KeyState::Next => "next",
            KeyState::Active => "active",
            KeyState::Retired => "retired",
        };
        let _ = writeln!(out, "{}\t{}\t{state}", kid.0, alg.jose_name());
    }
    // §8.4 step 3: longest token lifetime + 30 s leeway + JWKS max-age, at least 15 min.
    let longest = c
        .applications
        .iter()
        .map(|a| a.token_lifetime.get().as_secs())
        .max()
        .unwrap_or(0);
    let retire_wait = longest.saturating_add(30).saturating_add(300).max(900);
    let _ = write!(
        out,
        "\nRotation (identity-jwt.md §8.4), one rolling restart per step:\n\
         1. add the new key as `next`, then wait at least 15 minutes (JWKS max-age plus the\n   \
         longest verifier cache);\n\
         2. set it `active` and the old key `retired` in the same change;\n\
         3. remove the retired key after at least {} (longest token_lifetime {} s + 30 s\n   \
         leeway + 300 s JWKS max-age, minimum 15 minutes).\n",
        minutes(retire_wait),
        longest,
    );
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::arithmetic_side_effects)]
    use std::sync::Arc;

    use abalone_core::policy::{ClaimData, ProviderIdentity};
    use abalone_core::secret::{Key32, SecretBytes};
    use abalone_core::units::Id;
    use abalone_session::{CentralRecord, MemoryBackend, Sealer, SessionId, StoreError, StoreKeys};
    use abalone_telemetry::{Capture, Level, SinkContext};
    use serde_json::Value;

    use super::*;

    fn central(sub: &str, t: UnixTime) -> CentralRecord {
        CentralRecord {
            provider: "logto".parse::<Id>().unwrap(),
            identity: ProviderIdentity {
                iss: "https://idp.example.com".into(),
                sub: sub.into(),
            },
            provider_sid: None,
            auth_time: t,
            auth_time_asserted: true,
            claims: ClaimData {
                id_token: serde_json::Map::new(),
                userinfo: None,
            },
            groups: Vec::new(),
            id_token: SecretBytes::new(b"id".to_vec()),
            created_at: t,
            last_seen: t,
            absolute_expiry: UnixTime(t.0 + 3_600),
        }
    }

    fn setup() -> (Sessions<MemoryBackend>, Telemetry, Arc<Capture>) {
        let sealer = Sealer::new(StoreKeys::derive(&Key32::new([0x42; 32]), None).unwrap());
        let capture = Arc::new(Capture::default());
        let telemetry = Telemetry::new(
            SinkContext {
                deployment: "test".into(),
                issuer: "https://auth.example.com".into(),
                replica: String::new(),
                log_email: false,
                operator: None,
            },
            &Key32::new([0x43; 32]),
            Level::Info,
            Box::new(Arc::clone(&capture)),
            None,
        );
        (
            Sessions::new(MemoryBackend::new(), sealer),
            telemetry,
            capture,
        )
    }

    fn last_revoked(capture: &Capture) -> Value {
        capture
            .audit()
            .into_iter()
            .rev()
            .find(|v| v["event"] == "admin.sessions_revoked")
            .unwrap()
    }

    async fn live(s: &Sessions<MemoryBackend>) -> usize {
        s.list_central(usize::MAX, UnixTime::now())
            .await
            .unwrap()
            .len()
    }

    /// RF-02: `--session` walks the whole store for its hash and revokes that session only;
    /// an unknown hash says so; `--all` revokes everything.
    #[tokio::test]
    async fn revoke_walk_by_session_and_all() {
        let (s, t, capture) = setup();
        let now = UnixTime::now();
        let mut ids: Vec<SessionId> = Vec::new();
        for i in 0..5 {
            ids.push(
                s.create_central(central(&format!("u{i}"), now))
                    .await
                    .unwrap(),
            );
        }
        let hash = t.session_hash(&ids[2].digest()).0;
        let out = revoke(&s, &t, &Selector::Session(hash)).await.unwrap();
        assert_eq!(out, "1 session(s) revoked\n");
        assert_eq!(live(&s).await, 4);
        let ev = last_revoked(&capture);
        assert_eq!(ev["outcome"], "success");
        assert_eq!(ev["count"], 1);
        let out = revoke(&s, &t, &Selector::Session("sh1.unknown".into()))
            .await
            .unwrap();
        assert!(out.starts_with("0 session(s) revoked: no valid"), "{out}");
        assert_eq!(live(&s).await, 4);
        let out = revoke(&s, &t, &Selector::All).await.unwrap();
        assert_eq!(out, "4 session(s) revoked\n");
        assert_eq!(live(&s).await, 0);
    }

    #[tokio::test]
    async fn revocation_reaches_sessions_sealed_with_another_key() {
        let (s, t, capture) = setup();
        let old = Sessions::new(
            MemoryBackend::new(),
            Sealer::new(StoreKeys::derive(&Key32::new([0x44; 32]), None).unwrap()),
        );
        let now = UnixTime::now();
        let first = old.create_central(central("first", now)).await.unwrap();
        let second = old.create_central(central("second", now)).await.unwrap();
        // The second session also has a derived index the new key cannot open.
        old.put_picture(&second.digest(), b"picture", UnixTime(now.0 + 60), now)
            .await
            .unwrap();
        for (key, value) in old.backend().dump() {
            s.backend().raw_put(
                &abalone_session::StoreKey(key),
                abalone_session::Sealed(value),
            );
        }
        assert_eq!(live(&s).await, 0);
        let hash = t.session_hash(&first.digest()).0;
        revoke(&s, &t, &Selector::Session(hash)).await.unwrap();
        let selected = s.central_key(&first.digest());
        assert!(s.backend().raw_get(&selected).is_none());
        assert_eq!(last_revoked(&capture)["count"], 1);
        let remaining = s.central_key(&second.digest());
        assert!(s.backend().raw_get(&remaining).is_some());
        let current = s.create_central(central("current", now)).await.unwrap();
        revoke(&s, &t, &Selector::All).await.unwrap_err();
        assert!(s.backend().raw_get(&remaining).is_none());
        let readable = s.central_key(&current.digest());
        assert!(s.backend().raw_get(&readable).is_none());
        let event = last_revoked(&capture);
        assert_eq!(event["outcome"], "failure");
        assert_eq!(event["reason"], "incomplete");
        assert_eq!(event["count"], 1);
    }

    /// RF-02: a walk the store stops is not a success, in the exit status or in the audit
    /// event.
    #[tokio::test]
    async fn revoke_all_that_did_not_complete_fails_and_is_audited_as_such() {
        let (s, t, capture) = setup();
        let now = UnixTime::now();
        s.create_central(central("u", now)).await.unwrap();
        s.backend().set_failure(Some(StoreError::Timeout));
        let err = revoke(&s, &t, &Selector::All).await.unwrap_err();
        assert!(err.contains("stopped"), "{err}");
        let ev = last_revoked(&capture);
        assert_eq!(ev["outcome"], "failure");
        assert_eq!(ev["reason"], "incomplete");
        assert_eq!(ev["count"], 0);
        // An indexed revocation the store refuses is a failure too.
        let err = revoke(
            &s,
            &t,
            &Selector::User {
                iss: "https://idp.example.com".into(),
                sub: "u".into(),
            },
        )
        .await
        .unwrap_err();
        assert!(err.starts_with("session store:"), "{err}");
        let ev = last_revoked(&capture);
        assert_eq!(ev["outcome"], "failure");
        assert_eq!(ev["filter"], "user");
        s.backend().set_failure(None);
        assert_eq!(live(&s).await, 1);
    }
}
