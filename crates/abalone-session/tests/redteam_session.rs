//! Red-team findings against the session store (docs/reviews/waveb-oidc.md). Tests marked
//! `#[ignore = "red-team: <id>"]` until fixed assert the contract; all are fixed.
#![allow(
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use abalone_core::policy::{ClaimData, ProviderIdentity, UnixTime};
use abalone_core::secret::{Key32, SecretBytes};
use abalone_session::{
    Backend, CentralRecord, MemoryBackend, RevokeReason, Sealed, Sealer, SessionSettings, Sessions,
    StoreError, StoreKey, StoreKeys,
};

const ISS: &str = "https://idp.example.com";

/// A memory backend whose next index write (`delete_many` or `compare_and_set`, whichever
/// comes first once armed) pauses until released, so a test can run another store
/// operation in the gap between a read of the index and the write that follows it. The
/// original code deleted the index key; the fix removes members by compare-and-set.
#[derive(Debug, Default)]
struct GatedBackend {
    inner: MemoryBackend,
    armed: AtomicBool,
    reached: AtomicBool,
    released: AtomicBool,
}

impl Backend for GatedBackend {
    async fn put(&self, key: &StoreKey, value: Sealed, ttl: Duration) -> Result<(), StoreError> {
        self.inner.put(key, value, ttl).await
    }
    async fn put_if_absent(
        &self,
        key: &StoreKey,
        value: Sealed,
        ttl: Duration,
    ) -> Result<bool, StoreError> {
        self.inner.put_if_absent(key, value, ttl).await
    }
    async fn get_many(&self, keys: &[StoreKey]) -> Result<Vec<Option<Sealed>>, StoreError> {
        self.inner.get_many(keys).await
    }
    async fn take_many(&self, keys: &[StoreKey]) -> Result<Vec<Option<Sealed>>, StoreError> {
        self.inner.take_many(keys).await
    }
    async fn compare_and_set(
        &self,
        key: &StoreKey,
        expected: &Sealed,
        new: Sealed,
        ttl: Duration,
    ) -> Result<bool, StoreError> {
        self.gate().await;
        self.inner.compare_and_set(key, expected, new, ttl).await
    }
    async fn delete_many(&self, keys: &[StoreKey]) -> Result<(), StoreError> {
        self.gate().await;
        self.inner.delete_many(keys).await
    }
    async fn wait_replicated(&self, replicas: u32, timeout: Duration) -> Result<(), StoreError> {
        self.inner.wait_replicated(replicas, timeout).await
    }
    async fn scan_prefix(&self, prefix: &[u8], limit: usize) -> Result<Vec<StoreKey>, StoreError> {
        self.inner.scan_prefix(prefix, limit).await
    }
}

impl GatedBackend {
    async fn gate(&self) {
        if self.armed.swap(false, Ordering::SeqCst) {
            self.reached.store(true, Ordering::SeqCst);
            while !self.released.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
    }
}

fn central(sub: &str, t: UnixTime) -> CentralRecord {
    CentralRecord {
        provider: "idp-a".parse().unwrap(),
        identity: ProviderIdentity {
            iss: ISS.into(),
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
        id_token: SecretBytes::new(b"id-token".to_vec()),
        created_at: t,
        last_seen: t,
        absolute_expiry: UnixTime(t.0 + 3600),
    }
}

/// RT-OIDC-8. endpoints.md §3.4 / §7.1: back-channel logout and `sessions revoke --user`
/// find sessions through `idx-sub`. `revoke_by_provider` read the index, revoked the
/// members it saw, then deleted the whole index key. A login of the same user that landed
/// between the read and the delete added its digest to the index and lost it: the next
/// revocation for that user found nothing and the new session stayed valid. Fixed: only
/// the revoked members are removed, by compare-and-set.
#[tokio::test]
async fn rt_revoke_by_provider_drops_concurrent_login_from_index() {
    let s = Sessions::with_settings(
        GatedBackend::default(),
        Sealer::new(StoreKeys::derive(&Key32::new([7; 32]), None).unwrap()),
        SessionSettings::default(),
    );
    let t = UnixTime::now();
    s.create_central(central("alice", t)).await.unwrap();
    s.backend().armed.store(true, Ordering::SeqCst);
    let revoke = s.revoke_by_provider(ISS, Some("alice"), None, RevokeReason::ProviderBackchannel);
    let concurrent_login = async {
        while !s.backend().reached.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let id = s.create_central(central("alice", t)).await.unwrap();
        s.backend().released.store(true, Ordering::SeqCst);
        id
    };
    let (first, new_id) = tokio::join!(revoke, concurrent_login);
    assert_eq!(first.unwrap(), 1);
    // The provider (or an operator) revokes alice again: the new session must go.
    let second = s
        .revoke_by_provider(ISS, Some("alice"), None, RevokeReason::ProviderBackchannel)
        .await
        .unwrap();
    assert_eq!(second, 1, "the concurrent login is no longer in idx-sub");
    assert!(s.central_by_id(&new_id, t).await.unwrap().is_none());
}
