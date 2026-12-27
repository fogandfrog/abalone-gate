//! The lookup API's view of the session store (track 4's [`LookupBackend`]): `sid` →
//! central session through the sealed `sidmap` record, then the central session record
//! itself, which holds everything the answer is computed from (claims source data, groups,
//! absolute expiry; lookup-api.md §2–3), so no copy of the claims is stored; and the
//! profile picture through the sealed `picture` record, fetched on first use under
//! lookup-api.md §5. A fetch that served no picture is remembered for a while in memory
//! ([`picture::Failures`]) instead of being repeated on every lookup.

use std::collections::BTreeMap;
use std::sync::Arc;

use abalone_core::config::Config;
use abalone_core::policy::{Principal, PrincipalKind, SessionDigest, SessionView, UnixTime};
use abalone_core::units::Id;
use abalone_jwt::lookup::{LookupBackend, LookupSession, PictureError, StoreUnavailable};
use abalone_session::{Backend, CentralRecord, Sessions};
use serde_json::Value;

use crate::picture::{self, Failures, Fetch};

/// The `picture` claim captured at login: userinfo first, then the ID token.
#[must_use]
pub fn picture_url(view: &SessionView) -> Option<&str> {
    view.claims
        .userinfo
        .as_ref()
        .and_then(|u| u.get("picture"))
        .or_else(|| view.claims.id_token.get("picture"))
        .and_then(Value::as_str)
}

/// The session view of a central record (as the request path builds it).
#[must_use]
pub fn view_of(central: SessionDigest, c: CentralRecord) -> SessionView {
    SessionView {
        central,
        provider: c.provider,
        principal: Principal {
            sub: abalone_jwt::derive_subject(&c.identity),
            idp: c.identity,
            kind: PrincipalKind::User,
        },
        auth_time: c.auth_time,
        auth_time_asserted: c.auth_time_asserted,
        groups: c.groups,
        claims: c.claims,
        absolute_expiry: c.absolute_expiry,
    }
}

/// [`LookupBackend`] over the session store.
#[derive(Debug)]
pub struct StoreLookup<B: Backend, F> {
    sessions: Arc<Sessions<B>>,
    picture_hosts: BTreeMap<Id, Vec<String>>,
    fetcher: F,
    /// Recent fetches that served no picture.
    failures: Failures,
}

impl<B: Backend, F: Fetch> StoreLookup<B, F> {
    pub fn new(config: &Config, sessions: Arc<Sessions<B>>, fetcher: F) -> Self {
        Self::with_hosts(
            config
                .providers
                .iter()
                .map(|p| (p.id.clone(), p.picture_hosts.clone()))
                .collect(),
            sessions,
            fetcher,
        )
    }

    /// With each provider's `picture_hosts` given directly.
    fn with_hosts(
        picture_hosts: BTreeMap<Id, Vec<String>>,
        sessions: Arc<Sessions<B>>,
        fetcher: F,
    ) -> Self {
        Self {
            sessions,
            picture_hosts,
            fetcher,
            failures: Failures::default(),
        }
    }

    fn hosts(&self, view: &SessionView) -> &[String] {
        self.picture_hosts
            .get(&view.provider)
            .map_or(&[], Vec::as_slice)
    }
}

impl<B: Backend, F: Fetch> LookupBackend for StoreLookup<B, F> {
    async fn session(
        &self,
        sid: &str,
        audience: &str,
        now: UnixTime,
    ) -> Result<Option<LookupSession>, StoreUnavailable> {
        let Some(digest) = self
            .sessions
            .resolve_sid(sid, audience, now)
            .await
            .map_err(|_| StoreUnavailable)?
        else {
            return Ok(None);
        };
        let Some(record) = self
            .sessions
            .central_by_digest(&digest, now)
            .await
            .map_err(|_| StoreUnavailable)?
        else {
            return Ok(None);
        };
        let view = view_of(digest, record);
        let has_picture = picture_url(&view)
            .and_then(|u| url::Url::parse(u).ok())
            .is_some_and(|u| picture::allowed_url(&u, self.hosts(&view)));
        Ok(Some(LookupSession { view, has_picture }))
    }

    async fn picture(
        &self,
        session: &LookupSession,
        now: UnixTime,
    ) -> Result<Option<Vec<u8>>, PictureError> {
        let view = &session.view;
        if let Some(bytes) = self
            .sessions
            .get_picture(&view.central, now)
            .await
            .map_err(|_| PictureError::Unavailable)?
        {
            return Ok(Some(bytes));
        }
        let Some(url) = picture_url(view) else {
            return Ok(None);
        };
        // A recent failure gets the answer it got then (404 `no_picture` or 502), without
        // asking the picture host again.
        let provider = view.provider.as_str();
        if let Some(remembered) = self.failures.get(provider, url, now) {
            return remembered;
        }
        let fetched = picture::fetch(&self.fetcher, url, self.hosts(view)).await;
        self.failures.record(provider, url, &fetched, now);
        let fetched = fetched?;
        if let Some(bytes) = &fetched {
            // Cached until the session ends; a store failure only costs a refetch.
            let _ = self
                .sessions
                .put_picture(&view.central, bytes, view.absolute_expiry, now)
                .await;
        }
        Ok(fetched)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::arithmetic_side_effects)]
    use std::sync::Mutex;

    use abalone_core::policy::{ClaimData, ProviderIdentity};
    use abalone_core::secret::Key32;
    use abalone_session::{MemoryBackend, Sealer, StoreKeys};
    use bytes::Bytes;

    use super::*;
    use crate::outbound::OutboundError;

    const PNG: &[u8] = b"\x89PNG\r\n\x1a\nrest";
    const URL: &str = "https://pics.example.com/a.png";

    /// Answers every GET with `status` (a PNG on 200) and counts them.
    struct Host {
        status: Mutex<u16>,
        asked: Mutex<usize>,
    }

    impl Fetch for Arc<Host> {
        async fn get(
            &self,
            _hosts: &[String],
            _url: &url::Url,
        ) -> Result<http::Response<Bytes>, OutboundError> {
            *self.asked.lock().unwrap() += 1;
            let status = *self.status.lock().unwrap();
            if status == 0 {
                return Err(OutboundError::Failed);
            }
            Ok(http::Response::builder()
                .status(status)
                .header("content-type", "image/png")
                .body(Bytes::from_static(PNG))
                .unwrap())
        }
    }

    fn setup(status: u16) -> (StoreLookup<MemoryBackend, Arc<Host>>, Arc<Host>) {
        let sealer = Sealer::new(StoreKeys::derive(&Key32::new([0x42; 32]), None).unwrap());
        let host = Arc::new(Host {
            status: Mutex::new(status),
            asked: Mutex::new(0),
        });
        let provider: Id = "idp".parse().unwrap();
        let lookup = StoreLookup::with_hosts(
            BTreeMap::from([(provider, vec!["pics.example.com".to_owned()])]),
            Arc::new(Sessions::new(MemoryBackend::new(), sealer)),
            Arc::clone(&host),
        );
        (lookup, host)
    }

    fn session(seed: u8, now: UnixTime) -> LookupSession {
        let mut id_token = serde_json::Map::new();
        id_token.insert("picture".into(), URL.into());
        let idp = ProviderIdentity {
            iss: "https://idp.example.com".into(),
            sub: "alice".into(),
        };
        LookupSession {
            view: SessionView {
                central: SessionDigest([seed; 32]),
                provider: "idp".parse().unwrap(),
                principal: Principal {
                    sub: abalone_jwt::derive_subject(&idp),
                    idp,
                    kind: PrincipalKind::User,
                },
                auth_time: now,
                auth_time_asserted: true,
                groups: Vec::new(),
                claims: ClaimData {
                    id_token,
                    userinfo: None,
                },
                absolute_expiry: UnixTime(now.0 + 3_600),
            },
            has_picture: true,
        }
    }

    fn asked(host: &Host) -> usize {
        *host.asked.lock().unwrap()
    }

    /// A refused fetch is answered from memory, the same way, for `REFUSED_TTL_S`; a
    /// failed one for `FAILED_TTL_S`; then the host is asked again.
    #[tokio::test]
    async fn failed_fetches_are_not_repeated_on_every_lookup() {
        let now = UnixTime(1_000_000);
        for (status, want, ttl) in [
            (404, Ok(None), picture::REFUSED_TTL_S),
            (503, Err(PictureError::Provider), picture::FAILED_TTL_S),
            (0, Err(PictureError::Provider), picture::FAILED_TTL_S),
        ] {
            let (lookup, host) = setup(status);
            let s = session(1, now);
            assert_eq!(lookup.picture(&s, now).await, want, "{status}");
            assert_eq!(asked(&host), 1);
            // Again, and for another session with the same picture: no new fetch.
            assert_eq!(lookup.picture(&s, now).await, want, "{status}");
            let other = session(2, now);
            let later = UnixTime(now.0 + ttl - 1);
            assert_eq!(lookup.picture(&other, later).await, want, "{status}");
            assert_eq!(asked(&host), 1, "{status}: fetched again");
            // Once remembered long enough, the host is asked again; a picture is stored.
            *host.status.lock().unwrap() = 200;
            let expired = UnixTime(now.0 + ttl);
            assert_eq!(
                lookup.picture(&s, expired).await,
                Ok(Some(PNG.to_vec())),
                "{status}"
            );
            assert_eq!(asked(&host), 2, "{status}");
            assert!(lookup.failures.is_empty(), "{status}");
            assert_eq!(
                lookup.picture(&s, expired).await,
                Ok(Some(PNG.to_vec())),
                "{status}"
            );
            assert_eq!(asked(&host), 2, "{status}: served from the store");
        }
    }
}
