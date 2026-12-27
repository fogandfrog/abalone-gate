//! The session store chosen by configuration: memory or Redis (configuration.md §2.5).
//! Everything above `Backend` is generic; this is the one place that picks at runtime.

use std::time::Duration;

use abalone_session::{
    Backend, Lease, MemoryBackend, RedisBackend, ScanCursor, Sealed, SlotStore, StoreError,
    StoreKey,
};

/// Memory or Redis.
#[derive(Debug)]
pub enum AnyBackend {
    Memory(MemoryBackend),
    Redis(RedisBackend),
}

impl Backend for AnyBackend {
    async fn put(&self, key: &StoreKey, value: Sealed, ttl: Duration) -> Result<(), StoreError> {
        match self {
            Self::Memory(b) => b.put(key, value, ttl).await,
            Self::Redis(b) => b.put(key, value, ttl).await,
        }
    }

    async fn put_if_absent(
        &self,
        key: &StoreKey,
        value: Sealed,
        ttl: Duration,
    ) -> Result<bool, StoreError> {
        match self {
            Self::Memory(b) => b.put_if_absent(key, value, ttl).await,
            Self::Redis(b) => b.put_if_absent(key, value, ttl).await,
        }
    }

    async fn get_many(&self, keys: &[StoreKey]) -> Result<Vec<Option<Sealed>>, StoreError> {
        match self {
            Self::Memory(b) => b.get_many(keys).await,
            Self::Redis(b) => b.get_many(keys).await,
        }
    }

    async fn take_many(&self, keys: &[StoreKey]) -> Result<Vec<Option<Sealed>>, StoreError> {
        match self {
            Self::Memory(b) => b.take_many(keys).await,
            Self::Redis(b) => b.take_many(keys).await,
        }
    }

    async fn compare_and_set(
        &self,
        key: &StoreKey,
        expected: &Sealed,
        new: Sealed,
        ttl: Duration,
    ) -> Result<bool, StoreError> {
        match self {
            Self::Memory(b) => b.compare_and_set(key, expected, new, ttl).await,
            Self::Redis(b) => b.compare_and_set(key, expected, new, ttl).await,
        }
    }

    async fn delete_many(&self, keys: &[StoreKey]) -> Result<(), StoreError> {
        match self {
            Self::Memory(b) => b.delete_many(keys).await,
            Self::Redis(b) => b.delete_many(keys).await,
        }
    }

    async fn scan_prefix(&self, prefix: &[u8], limit: usize) -> Result<Vec<StoreKey>, StoreError> {
        match self {
            Self::Memory(b) => b.scan_prefix(prefix, limit).await,
            Self::Redis(b) => b.scan_prefix(prefix, limit).await,
        }
    }

    async fn scan_page(
        &self,
        prefix: &[u8],
        cursor: ScanCursor,
    ) -> Result<(Vec<StoreKey>, Option<ScanCursor>), StoreError> {
        match self {
            Self::Memory(b) => b.scan_page(prefix, cursor).await,
            Self::Redis(b) => b.scan_page(prefix, cursor).await,
        }
    }

    async fn wait_replicated(&self, replicas: u32, timeout: Duration) -> Result<(), StoreError> {
        match self {
            Self::Memory(b) => b.wait_replicated(replicas, timeout).await,
            Self::Redis(b) => b.wait_replicated(replicas, timeout).await,
        }
    }

    /// Redis revocations run on a connection of their own (configuration.md §2.5).
    async fn lease(&self, replicas: u32) -> Result<Lease<'_, Self>, StoreError> {
        match self {
            Self::Memory(_) => Ok(Lease::shared(self)),
            Self::Redis(b) => Ok(b.lease(replicas).await?.rebind(self)),
        }
    }

    fn slot_store(&self) -> Option<SlotStore> {
        match self {
            Self::Memory(b) => b.slot_store(),
            Self::Redis(b) => b.slot_store(),
        }
    }
}
