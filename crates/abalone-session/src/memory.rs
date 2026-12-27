//! In-memory backend: one replica only (configuration.md §2.5 refuses it with
//! `replicas_hint > 1`). Values are sealed exactly as in Redis (resolution F11).

use std::collections::HashMap;
use std::ops::{Deref, DerefMut};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::{Backend, Sealed, StoreError, StoreKey};

/// Above this many entries, operations sweep expired entries out of the map, at most once
/// per [`SWEEP_INTERVAL`].
pub const SWEEP_THRESHOLD: usize = 4096;

/// The shortest time between two sweeps. A sweep walks the whole map under the store's
/// single mutex; an unauthenticated client can add records (hops and flows, within the
/// login-start limits), so a sweep on every operation would make the cost of every
/// request grow with the map (red-team S6). Like the other bounded maps (identity-jwt.md
/// §6), the sweep runs at most once a minute; between sweeps expired entries only take
/// memory, since no read ever returns one.
pub const SWEEP_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Debug)]
struct Entry {
    value: Sealed,
    expires: Option<Instant>,
}

/// The map and its sweep schedule, under one mutex. Dereferences to the map.
#[derive(Debug, Default)]
struct Store {
    entries: HashMap<Vec<u8>, Entry>,
    /// When the last sweep ran (`None`: never).
    last_sweep: Option<Instant>,
    /// Sweeps run so far, explicit ones included.
    sweeps: u64,
}

impl Store {
    fn sweep(&mut self, now: Instant) {
        self.entries
            .retain(|_, e| e.expires.is_none_or(|x| x > now));
        self.last_sweep = Some(now);
        self.sweeps = self.sweeps.saturating_add(1);
    }
}

impl Deref for Store {
    type Target = HashMap<Vec<u8>, Entry>;

    fn deref(&self) -> &Self::Target {
        &self.entries
    }
}

impl DerefMut for Store {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.entries
    }
}

/// The in-memory store. An expired entry is never returned; expired entries are dropped
/// when touched, by [`Self::sweep`], and by a sweep at most once per [`SWEEP_INTERVAL`]
/// once the map holds more than [`SWEEP_THRESHOLD`] entries.
#[derive(Debug, Default)]
pub struct MemoryBackend {
    map: Mutex<Store>,
    /// Test hook: when set, every operation fails with this error.
    fail: Mutex<Option<StoreError>>,
}

fn deadline(ttl: Duration) -> Option<Instant> {
    Instant::now().checked_add(ttl)
}

impl MemoryBackend {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> Result<MutexGuard<'_, Store>, StoreError> {
        if let Some(e) = *self.fail.lock().map_err(|_| StoreError::Protocol)? {
            return Err(e);
        }
        let mut map = self.map.lock().map_err(|_| StoreError::Protocol)?;
        let now = Instant::now();
        // Bounded work per operation (red-team S6): the O(n) sweep runs at most once per
        // interval, not on every operation of a large map.
        let due = map
            .last_sweep
            .is_none_or(|t| now.saturating_duration_since(t) >= SWEEP_INTERVAL);
        if map.len() > SWEEP_THRESHOLD && due {
            map.sweep(now);
        }
        Ok(map)
    }

    fn live(e: &Entry) -> bool {
        e.expires.is_none_or(|x| x > Instant::now())
    }

    /// Drops expired entries now.
    pub fn sweep(&self) {
        if let Ok(mut map) = self.map.lock() {
            map.sweep(Instant::now());
        }
    }

    /// How many sweeps have run (tests and diagnostics).
    pub fn sweep_count(&self) -> u64 {
        self.map.lock().map_or(0, |m| m.sweeps)
    }

    /// Makes every later operation fail with `error` (`None` restores). Tests only use it
    /// to check fail-closed behaviour; it is harmless otherwise.
    pub fn set_failure(&self, error: Option<StoreError>) {
        if let Ok(mut f) = self.fail.lock() {
            *f = error;
        }
    }

    /// Raw read and write, for tests that tamper with stored values (as a Redis writer
    /// could).
    pub fn raw_get(&self, key: &StoreKey) -> Option<Sealed> {
        self.map
            .lock()
            .ok()?
            .get(&key.0)
            .filter(|e| Self::live(e))
            .map(|e| e.value.clone())
    }

    /// See [`Self::raw_get`].
    pub fn raw_put(&self, key: &StoreKey, value: Sealed) {
        if let Ok(mut map) = self.map.lock() {
            map.insert(
                key.0.clone(),
                Entry {
                    value,
                    expires: None,
                },
            );
        }
    }

    /// Every stored key and value (store-dump tests).
    pub fn dump(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.map.lock().map_or_else(
            |_| Vec::new(),
            |m| {
                m.iter()
                    .filter(|(_, e)| Self::live(e))
                    .map(|(k, e)| (k.clone(), e.value.0.clone()))
                    .collect()
            },
        )
    }
}

impl Backend for MemoryBackend {
    async fn put(&self, key: &StoreKey, value: Sealed, ttl: Duration) -> Result<(), StoreError> {
        self.lock()?.insert(
            key.0.clone(),
            Entry {
                value,
                expires: deadline(ttl),
            },
        );
        Ok(())
    }

    async fn put_if_absent(
        &self,
        key: &StoreKey,
        value: Sealed,
        ttl: Duration,
    ) -> Result<bool, StoreError> {
        let mut map = self.lock()?;
        if map.get(&key.0).is_some_and(Self::live) {
            return Ok(false);
        }
        map.insert(
            key.0.clone(),
            Entry {
                value,
                expires: deadline(ttl),
            },
        );
        Ok(true)
    }

    async fn get_many(&self, keys: &[StoreKey]) -> Result<Vec<Option<Sealed>>, StoreError> {
        let map = self.lock()?;
        Ok(keys
            .iter()
            .map(|k| {
                map.get(&k.0)
                    .filter(|e| Self::live(e))
                    .map(|e| e.value.clone())
            })
            .collect())
    }

    async fn take_many(&self, keys: &[StoreKey]) -> Result<Vec<Option<Sealed>>, StoreError> {
        let mut map = self.lock()?;
        Ok(keys
            .iter()
            .map(|k| map.remove(&k.0).filter(Self::live).map(|e| e.value))
            .collect())
    }

    async fn compare_and_set(
        &self,
        key: &StoreKey,
        expected: &Sealed,
        new: Sealed,
        ttl: Duration,
    ) -> Result<bool, StoreError> {
        let mut map = self.lock()?;
        match map.get_mut(&key.0) {
            Some(e) if Self::live(e) && e.value == *expected => {
                e.value = new;
                e.expires = deadline(ttl);
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    async fn delete_many(&self, keys: &[StoreKey]) -> Result<(), StoreError> {
        let mut map = self.lock()?;
        for k in keys {
            map.remove(&k.0);
        }
        Ok(())
    }

    async fn scan_prefix(&self, prefix: &[u8], limit: usize) -> Result<Vec<StoreKey>, StoreError> {
        Ok(self
            .lock()?
            .iter()
            .filter(|(k, e)| k.starts_with(prefix) && Self::live(e))
            .take(limit)
            .map(|(k, _)| StoreKey(k.clone()))
            .collect())
    }

    async fn wait_replicated(&self, _replicas: u32, _timeout: Duration) -> Result<(), StoreError> {
        drop(self.lock()?);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::arithmetic_side_effects)]

    use super::*;

    fn key(i: usize) -> StoreKey {
        StoreKey(format!("k:{i}").into_bytes())
    }

    /// Red-team S6: once the map is past the threshold, operations no longer sweep it each
    /// time, so the work of one operation does not grow with the map: 2,000 operations
    /// within the interval run at most one sweep. An expired entry is never returned,
    /// swept or not, and the next sweep after the interval drops it.
    #[tokio::test]
    async fn sweeps_are_bounded_and_expiry_stays_exact() {
        let b = MemoryBackend::new();
        let hour = Duration::from_secs(3600);
        for i in 0..SWEEP_THRESHOLD + 100 {
            b.put(&key(i), Sealed(vec![1]), hour).await.unwrap();
        }
        let gone = StoreKey(b"k:gone".to_vec());
        b.put(&gone, Sealed(vec![2]), Duration::ZERO).await.unwrap();
        let before = b.sweep_count();
        for i in 0..2_000 {
            assert_eq!(
                b.get_many(&[key(i)]).await.unwrap(),
                vec![Some(Sealed(vec![1]))]
            );
        }
        let swept = b.sweep_count() - before;
        assert!(
            swept <= 1,
            "{swept} sweeps of a {}-entry map for 2,000 operations",
            SWEEP_THRESHOLD + 101
        );

        // Not swept yet, still never returned.
        assert!(b.map.lock().unwrap().entries.contains_key(&gone.0));
        assert_eq!(
            b.get_many(std::slice::from_ref(&gone)).await.unwrap(),
            vec![None]
        );
        assert!(
            !b.scan_prefix(b"k:", usize::MAX)
                .await
                .unwrap()
                .contains(&gone)
        );
        assert!(
            !b.compare_and_set(&gone, &Sealed(vec![2]), Sealed(vec![3]), hour)
                .await
                .unwrap()
        );
        assert_eq!(b.raw_get(&gone), None);

        // Once the interval has passed, the next operation sweeps.
        b.map.lock().unwrap().last_sweep = Instant::now().checked_sub(SWEEP_INTERVAL);
        let before = b.sweep_count();
        b.get_many(&[key(0)]).await.unwrap();
        assert_eq!(b.sweep_count() - before, 1);
        assert!(!b.map.lock().unwrap().entries.contains_key(&gone.0));
        assert_eq!(b.map.lock().unwrap().len(), SWEEP_THRESHOLD + 100);
    }

    /// Below the threshold no operation sweeps; expired entries are dropped when touched.
    #[tokio::test]
    async fn small_maps_are_not_swept() {
        let b = MemoryBackend::new();
        let gone = StoreKey(b"k:gone".to_vec());
        b.put(&gone, Sealed(vec![2]), Duration::ZERO).await.unwrap();
        for i in 0..100 {
            b.put(&key(i), Sealed(vec![1]), Duration::from_secs(60))
                .await
                .unwrap();
        }
        assert_eq!(b.sweep_count(), 0);
        assert_eq!(
            b.take_many(std::slice::from_ref(&gone)).await.unwrap(),
            vec![None]
        );
        assert!(!b.map.lock().unwrap().entries.contains_key(&gone.0));
    }
}
