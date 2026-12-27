//! Concurrent request limits counted together by several replicas, in Redis (ADR 0016).
//!
//! Each caller of a limit has a sorted set of slots: a random id per open request, scored
//! with its expiry on Redis's clock. [`TAKE`] drops expired slots, counts the others and
//! adds one if there is room, atomically. One task per replica renews the slots of the
//! requests still open and removes those of the requests that ended, in batches, so the
//! slots of a crashed replica expire on their own.
//!
//! Every replica also remembers the slots it holds. When Redis fails, it counts those
//! against the whole limit and asks Redis nothing more on behalf of a request. The task
//! probes Redis meanwhile, and puts every open slot back before counting there again.

use std::collections::{HashMap, HashSet};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use abalone_core::request_limit::{Caller, ClientKey, SharedSlots, Slot, SlotRequest, SlotsTaken};
use abalone_core::secret::Key32;
use abalone_core::units::Id;
use aws_lc_rs::hmac;
use aws_lc_rs::rand;
use redis::aio::ConnectionManager;
use redis::{Cmd, FromRedisValue};
use tokio::sync::Notify;
use tokio::task::AbortHandle;
use tokio::time::Instant;

use crate::redis_backend::{bounded, millis};
use crate::{StoreError, hex};

/// Key prefix after `key_prefix` (endpoints.md §7.1).
const KEY_PREFIX: &str = "r:";
/// The key probes use. No limit has an empty id.
const PROBE_KEY: &str = "r::probe";
/// The longest a request waits for Redis to count it, below `redis_timeout` if that is
/// longer: a limit is not worth more.
const MAX_WAIT: Duration = Duration::from_secs(1);
/// Slots renewed or removed in one round trip, so a script stays short.
const BATCH: usize = 500;
/// Ended requests whose slot Redis has yet to remove. Past that, slots are left to expire.
const MAX_RELEASES: usize = 16_384;
/// Slots a take removes on its way, per limit.
const RELEASES_PER_TAKE: usize = 64;

// The scripts write after `TIME`, which needs Redis 5 or later.

// ARGV: the lifetime, then per key: slot id, maximum, 1 if enforced, number of ended slots
// and their ids. Answers 1 or 0 per key, up to the first enforced limit without room.
const TAKE: &str = r"
local t = redis.call('TIME')
local now = t[1] * 1000 + math.floor(t[2] / 1000)
local ttl = tonumber(ARGV[1])
local asks, at = {}, 2
for i, key in ipairs(KEYS) do
  asks[i] = { id = ARGV[at], max = tonumber(ARGV[at + 1]), enforce = ARGV[at + 2] == '1' }
  local last = at + 3 + tonumber(ARGV[at + 3])
  for j = at + 4, last do redis.call('ZREM', key, ARGV[j]) end
  at = last + 1
end
local taken = {}
for i, key in ipairs(KEYS) do
  redis.call('ZREMRANGEBYSCORE', key, '-inf', now)
  if redis.call('ZCARD', key) < asks[i].max then
    redis.call('ZADD', key, now + ttl, asks[i].id)
    redis.call('PEXPIRE', key, ttl)
    taken[i] = 1
  else
    taken[i] = 0
    if asks[i].enforce then
      for j = 1, i - 1 do redis.call('ZREM', KEYS[j], asks[j].id) end
      break
    end
  end
end
return taken
";

// ARGV: the lifetime, then per key: number of slots and their ids. A slot that expired is
// put back whatever the count: its request is still open.
const RENEW: &str = r"
local t = redis.call('TIME')
local now = t[1] * 1000 + math.floor(t[2] / 1000)
local ttl = tonumber(ARGV[1])
local at = 2
for _, key in ipairs(KEYS) do
  local last = at + tonumber(ARGV[at])
  for j = at + 1, last do redis.call('ZADD', key, now + ttl, ARGV[j]) end
  redis.call('PEXPIRE', key, ttl)
  at = last + 1
end
return 1
";

// ARGV: per key: number of slots and their ids.
const RELEASE: &str = r"
local at = 1
for _, key in ipairs(KEYS) do
  local last = at + tonumber(ARGV[at])
  for j = at + 1, last do redis.call('ZREM', key, ARGV[j]) end
  at = last + 1
end
return 1
";

/// How long slots live and how often the task works. Fixed; tests shorten them.
#[derive(Clone, Copy, Debug)]
pub struct SlotTimes {
    /// A slot expires this long after it was taken or last renewed.
    pub expiry: Duration,
    /// A third of the expiry. A failed renewal is tried again after `retry`.
    pub renewal: Duration,
    /// How long a replica counts alone before it asks Redis again.
    pub retry: Duration,
}

impl Default for SlotTimes {
    fn default() -> Self {
        Self {
            expiry: Duration::from_secs(30),
            renewal: Duration::from_secs(10),
            retry: Duration::from_secs(1),
        }
    }
}

/// Hears when a replica starts to count alone, and why, and `None` when it counts with the
/// others again.
pub type OnChange = Box<dyn Fn(Option<StoreError>) + Send + Sync>;

type Key = Arc<[u8]>;
type SlotId = [u8; 16];
/// Slot ids by key.
type Batch = Vec<(Key, Vec<SlotId>)>;

/// The Redis connection slots are counted on.
#[derive(Clone)]
pub struct SlotStore {
    conn: ConnectionManager,
    timeout: Duration,
}

impl std::fmt::Debug for SlotStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SlotStore")
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

/// One slot to take.
struct Ask {
    key: Key,
    id: SlotId,
    max: u32,
    enforce: bool,
}

fn eval(script: &str, keys: usize) -> Cmd {
    let mut cmd = redis::cmd("EVAL");
    cmd.arg(script).arg(keys);
    cmd
}

/// The keys, `ttl` if given, then the ids of each key after their number.
fn batch_cmd(script: &str, ttl: Option<Duration>, batch: &Batch) -> Cmd {
    let mut cmd = eval(script, batch.len());
    for (key, _) in batch {
        cmd.arg(&key[..]);
    }
    if let Some(ttl) = ttl {
        cmd.arg(millis(ttl));
    }
    for (_, ids) in batch {
        cmd.arg(ids.len());
        for id in ids {
            cmd.arg(&id[..]);
        }
    }
    cmd
}

impl SlotStore {
    pub(crate) fn new(conn: ConnectionManager, timeout: Duration) -> Self {
        Self {
            conn,
            timeout: timeout.min(MAX_WAIT),
        }
    }

    async fn run<T: FromRedisValue>(&self, cmd: &Cmd) -> Result<T, StoreError> {
        let mut c = self.conn.clone();
        bounded(self.timeout, cmd.query_async(&mut c)).await
    }

    /// Which of `asks` got a slot, up to the first enforced one that did not. `gone` holds
    /// ended slots of the same keys, in the same order.
    async fn take(
        &self,
        ttl: Duration,
        asks: &[Ask],
        gone: &Batch,
    ) -> Result<Vec<bool>, StoreError> {
        let mut cmd = eval(TAKE, asks.len());
        for a in asks {
            cmd.arg(&a.key[..]);
        }
        cmd.arg(millis(ttl));
        for (i, a) in asks.iter().enumerate() {
            let gone = gone.get(i).map_or(&[][..], |(_, ids)| ids);
            cmd.arg(&a.id[..])
                .arg(a.max)
                .arg(u8::from(a.enforce))
                .arg(gone.len());
            for id in gone {
                cmd.arg(&id[..]);
            }
        }
        let taken: Vec<bool> = self.run(&cmd).await?;
        let complete = taken.len() == asks.len() || refused(asks, &taken);
        if taken.is_empty() || taken.len() > asks.len() || !complete {
            return Err(StoreError::Protocol);
        }
        Ok(taken)
    }

    async fn renew(&self, ttl: Duration, batch: &Batch) -> Result<(), StoreError> {
        self.run::<i64>(&batch_cmd(RENEW, Some(ttl), batch))
            .await
            .map(drop)
    }

    async fn release(&self, batch: &Batch) -> Result<(), StoreError> {
        self.run::<i64>(&batch_cmd(RELEASE, None, batch))
            .await
            .map(drop)
    }
}

/// Whether the last answer is that of an enforced limit without room.
fn refused(asks: &[Ask], taken: &[bool]) -> bool {
    taken.last() == Some(&false)
        && taken
            .len()
            .checked_sub(1)
            .and_then(|i| asks.get(i))
            .is_some_and(|a| a.enforce)
}

fn random_id() -> Result<SlotId, StoreError> {
    let mut id = [0u8; 16];
    rand::fill(&mut id).map_err(|_| StoreError::Protocol)?;
    Ok(id)
}

/// A slot of this replica.
struct Held {
    /// Its request was let in. Until then, only Redis's answer is awaited.
    admitted: bool,
    /// Redis was asked to store it, so it must be asked to remove it.
    sent: bool,
}

/// This replica's slots of one key.
#[derive(Default)]
struct Open {
    slots: HashMap<SlotId, Held>,
    admitted: u32,
}

#[derive(Default)]
struct State {
    open: HashMap<Key, Open>,
    /// Slots of ended requests that Redis may still hold.
    gone: HashMap<Key, HashSet<SlotId>>,
    /// Entries of `gone`.
    releases: usize,
    /// Redis failed: this replica counts alone.
    alone: bool,
}

impl State {
    /// Registers a slot before anything is asked, so that it is given back however the
    /// request ends.
    fn enter(&mut self, ask: &Ask, sent: bool) {
        self.open
            .entry(Arc::clone(&ask.key))
            .or_default()
            .slots
            .insert(
                ask.id,
                Held {
                    admitted: false,
                    sent,
                },
            );
    }

    fn admit(&mut self, ask: &Ask) {
        if let Some(open) = self.open.get_mut(&ask.key)
            && let Some(held) = open.slots.get_mut(&ask.id)
            && !std::mem::replace(&mut held.admitted, true)
        {
            open.admitted = open.admitted.saturating_add(1);
        }
    }

    /// Redis answered `asks`: what it took is admitted, and it holds nothing of the rest.
    fn answered(&mut self, asks: &[Ask], taken: &[bool]) {
        let refused = refused(asks, taken);
        for (i, ask) in asks.iter().enumerate() {
            if !refused && taken.get(i) == Some(&true) {
                self.admit(ask);
            } else if let Some(held) = self
                .open
                .get_mut(&ask.key)
                .and_then(|o| o.slots.get_mut(&ask.id))
            {
                held.sent = false;
            }
        }
    }

    /// [`TAKE`] on the slots of this replica alone.
    fn take_alone(&mut self, asks: &[Ask]) -> Vec<bool> {
        let mut taken = Vec::with_capacity(asks.len());
        for ask in asks {
            let room = self.open.get(&ask.key).map_or(0, |o| o.admitted) < ask.max;
            taken.push(room);
            if !room && ask.enforce {
                return taken;
            }
        }
        for (ask, _) in asks.iter().zip(&taken).filter(|(_, taken)| **taken) {
            self.admit(ask);
        }
        taken
    }

    /// The request of a slot ended. Whether there is something for the task to do.
    fn leave(&mut self, key: &Key, id: &SlotId) -> bool {
        let Some(open) = self.open.get_mut(key) else {
            return false;
        };
        let Some(held) = open.slots.remove(id) else {
            return false;
        };
        if held.admitted {
            open.admitted = open.admitted.saturating_sub(1);
        }
        if open.slots.is_empty() {
            self.open.remove(key);
        }
        if !held.sent || self.releases >= MAX_RELEASES {
            return false;
        }
        self.gone.entry(Arc::clone(key)).or_default().insert(*id);
        self.releases = self.releases.saturating_add(1);
        !self.alone
    }

    /// The ended slots a take removes on its way, one entry per ask.
    fn gone_for(&self, asks: &[Ask]) -> Batch {
        asks.iter()
            .map(|a| {
                let ids = self.gone.get(&a.key).map_or_else(Vec::new, |ids| {
                    ids.iter().take(RELEASES_PER_TAKE).copied().collect()
                });
                (Arc::clone(&a.key), ids)
            })
            .collect()
    }

    /// Up to [`BATCH`] ended slots.
    fn some_gone(&self) -> Batch {
        let mut room = BATCH;
        let mut batch = Batch::new();
        for (key, ids) in &self.gone {
            if room == 0 {
                break;
            }
            let ids: Vec<SlotId> = ids.iter().take(room).copied().collect();
            room = room.saturating_sub(ids.len());
            batch.push((Arc::clone(key), ids));
        }
        batch
    }

    /// Redis removed these.
    fn released(&mut self, batch: &Batch) {
        for (key, ids) in batch {
            let Some(gone) = self.gone.get_mut(key) else {
                continue;
            };
            for id in ids {
                if gone.remove(id) {
                    self.releases = self.releases.saturating_sub(1);
                }
            }
            if gone.is_empty() {
                self.gone.remove(key);
            }
        }
    }

    /// The slots of admitted requests, or only those Redis was never sent.
    fn admitted(&self, unsent_only: bool) -> Vec<(Key, SlotId)> {
        self.open
            .iter()
            .flat_map(|(key, open)| {
                open.slots
                    .iter()
                    .filter(move |(_, h)| h.admitted && !(unsent_only && h.sent))
                    .map(move |(id, _)| (Arc::clone(key), *id))
            })
            .collect()
    }

    /// Those of `slots`, grouped by key, whose request is still open, about to be sent.
    fn still_open(&mut self, slots: &[(Key, SlotId)]) -> Batch {
        let mut batch = Batch::new();
        for (key, id) in slots {
            let Some(held) = self.open.get_mut(key).and_then(|o| o.slots.get_mut(id)) else {
                continue;
            };
            held.sent = true;
            match batch.last_mut() {
                Some((last, ids)) if *last == *key => ids.push(*id),
                _ => batch.push((Arc::clone(key), vec![*id])),
            }
        }
        batch
    }
}

struct Inner {
    store: SlotStore,
    times: SlotTimes,
    key_prefix: String,
    hash_key: hmac::Key,
    state: Mutex<State>,
    /// Something to release, or Redis just failed.
    wake: Notify,
    on_change: OnChange,
}

/// Gives its slot back when dropped. Only memory is touched there; the task tells Redis.
struct Guard {
    inner: Arc<Inner>,
    key: Key,
    id: SlotId,
}

impl Drop for Guard {
    fn drop(&mut self) {
        if self.inner.state().leave(&self.key, &self.id) {
            self.inner.wake.notify_one();
        }
    }
}

impl Inner {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The key of a limit's caller: the limit's id, then a keyed hash, so that a reader of
    /// Redis learns no address and no user, nor that two limits count the same one.
    fn key(&self, limit: &Id, caller: &Caller) -> Key {
        let mut ctx = hmac::Context::with_key(&self.hash_key);
        ctx.update(limit.as_str().as_bytes());
        match caller {
            Caller::Client(ClientKey::V4(a)) => {
                ctx.update(b"\0ip4\0");
                ctx.update(a);
            }
            Caller::Client(ClientKey::V6(p)) => {
                ctx.update(b"\0ip6\0");
                ctx.update(p);
            }
            Caller::User(sub) => {
                ctx.update(b"\0user\0");
                ctx.update(sub.as_bytes());
            }
            Caller::Everyone => ctx.update(b"\0total\0"),
        }
        let hash = hex(ctx.sign().as_ref());
        format!("{}{KEY_PREFIX}{limit}:{hash}", self.key_prefix)
            .into_bytes()
            .into()
    }

    /// Redis failed: count alone from now on, starting with `asks`.
    fn failed(&self, e: StoreError, asks: &[Ask]) -> Vec<bool> {
        let (first, taken) = {
            let mut state = self.state();
            let first = !std::mem::replace(&mut state.alone, true);
            // Under the same lock, so that the recovery sees what is admitted here.
            (first, state.take_alone(asks))
        };
        if first {
            self.wake.notify_one();
            (self.on_change)(Some(e));
        }
        taken
    }

    async fn take(self: &Arc<Self>, wanted: Vec<SlotRequest>) -> SlotsTaken {
        let mut asks = Vec::with_capacity(wanted.len());
        for w in &wanted {
            // Without randomness there is no TLS and no session either.
            let Ok(id) = random_id() else {
                return SlotsTaken::default();
            };
            asks.push(Ask {
                key: self.key(&w.limit, &w.caller),
                id,
                max: w.max,
                enforce: w.enforce,
            });
        }
        let (alone, gone) = {
            let mut state = self.state();
            let alone = state.alone;
            for ask in &asks {
                state.enter(ask, !alone);
            }
            if alone {
                (Some(state.take_alone(&asks)), Batch::new())
            } else {
                // Removed along with the take, or the next request of a caller whose last
                // one just ended could overtake its release and be refused.
                (None, state.gone_for(&asks))
            }
        };
        // From here on, dropping this future gives everything back. Redis answers one
        // connection in order, so the release follows the take it undoes; if the
        // connection was replaced in between, the slot expires.
        let guards: Vec<Guard> = asks
            .iter()
            .map(|a| Guard {
                inner: Arc::clone(self),
                key: Arc::clone(&a.key),
                id: a.id,
            })
            .collect();
        let taken = match alone {
            Some(taken) => taken,
            None => match self.store.take(self.times.expiry, &asks, &gone).await {
                Ok(taken) => {
                    // `gone` stays queued: the task may be renewing one of those slots at
                    // this moment, and only its own release is sure to come after that.
                    self.state().answered(&asks, &taken);
                    taken
                }
                Err(e) => self.failed(e, &asks),
            },
        };
        let refused = refused(&asks, &taken);
        SlotsTaken {
            slots: guards
                .into_iter()
                .zip(&taken)
                .filter(|(_, taken)| **taken && !refused)
                .map(|(guard, _)| Slot::new(guard))
                .collect(),
            full: taken
                .iter()
                .enumerate()
                .filter(|(_, taken)| !**taken)
                .map(|(i, _)| i)
                .collect(),
        }
    }

    /// Extends or puts back `slots`, except those whose request has ended.
    async fn renew(&self, slots: &[(Key, SlotId)]) -> Result<(), StoreError> {
        for chunk in slots.chunks(BATCH) {
            // Only the task renews, and it releases after renewing: no slot comes back
            // once its request has ended.
            let batch = self.state().still_open(chunk);
            if !batch.is_empty() {
                self.store.renew(self.times.expiry, &batch).await?;
            }
            self.release_some().await?;
        }
        Ok(())
    }

    /// Removes a batch of ended slots. `false`: there were none.
    async fn release_some(&self) -> Result<bool, StoreError> {
        let batch = self.state().some_gone();
        if batch.is_empty() {
            return Ok(false);
        }
        self.store.release(&batch).await?;
        self.state().released(&batch);
        Ok(true)
    }

    /// Asks Redis again after a failure. Once it has every open slot of this replica and
    /// accepts a take, requests are counted there again.
    async fn recover(&self) -> Result<(), StoreError> {
        let slots = self.state().admitted(false);
        self.renew(&slots).await?;
        // `MAX_RELEASES` bounds these rounds; what is left goes out soon after.
        while self.release_some().await? && self.state().releases > BATCH {}
        self.probe().await?;
        // Requests let in meanwhile. On a busy gateway there are always some more, so the
        // last ones follow right after the switch.
        for last in [false, false, true] {
            let (slots, together) = {
                let mut state = self.state();
                let slots = state.admitted(true);
                let together = last || slots.is_empty();
                if together {
                    state.alone = false;
                }
                (slots, together)
            };
            if together {
                (self.on_change)(None);
            }
            self.renew(&slots).await?;
            if together {
                break;
            }
        }
        Ok(())
    }

    /// Takes and gives back a slot nobody counts, so that a Redis that refuses the scripts
    /// (its ACL, for example) is not mistaken for one that recovered.
    async fn probe(&self) -> Result<(), StoreError> {
        let key: Key = format!("{}{PROBE_KEY}", self.key_prefix)
            .into_bytes()
            .into();
        let id = random_id()?;
        let ask = Ask {
            key: Arc::clone(&key),
            id,
            max: u32::MAX,
            enforce: true,
        };
        let batch = vec![(key, vec![id])];
        self.store
            .take(self.times.expiry, &[ask], &Batch::new())
            .await?;
        self.store.renew(self.times.expiry, &batch).await?;
        self.store.release(&batch).await
    }

    /// The task: renewals on time, releases as they come, probes while Redis fails.
    async fn run(self: Arc<Self>) {
        let after = |d: Duration| {
            let now = Instant::now();
            now.checked_add(d).unwrap_or(now)
        };
        let mut next = after(self.times.renewal);
        loop {
            if self.state().alone {
                tokio::time::sleep(self.times.retry).await;
                match self.recover().await {
                    Ok(()) => next = after(self.times.renewal),
                    // News only if it had just switched back.
                    Err(e) => {
                        self.failed(e, &[]);
                    }
                }
                continue;
            }
            let done = if Instant::now() >= next {
                next = after(self.times.renewal);
                let slots = self.state().admitted(false);
                self.renew(&slots).await.map(|()| true)
            } else {
                self.release_some().await
            };
            match done {
                Ok(true) => {}
                Ok(false) => {
                    let _ = tokio::time::timeout_at(next, self.wake.notified()).await;
                }
                Err(e) => {
                    self.failed(e, &[]);
                }
            }
        }
    }
}

/// [`SharedSlots`] in Redis. Dropping it stops the renewals: slots still held then expire.
pub struct RedisSlots {
    inner: Arc<Inner>,
    task: OnceLock<AbortHandle>,
}

impl std::fmt::Debug for RedisSlots {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RedisSlots")
    }
}

impl RedisSlots {
    /// `hash_key` derives the key names ([`crate::seal::INFO_STORE_SLOTS`]). Nothing runs
    /// before the first request.
    #[must_use]
    pub fn new(
        store: SlotStore,
        times: SlotTimes,
        key_prefix: &str,
        hash_key: &Key32,
        on_change: OnChange,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                store,
                times,
                key_prefix: key_prefix.to_owned(),
                hash_key: hmac::Key::new(hmac::HMAC_SHA256, hash_key.expose()),
                state: Mutex::default(),
                wake: Notify::new(),
                on_change,
            }),
            task: OnceLock::new(),
        }
    }

    /// Stops the renewals and removes the slots of the requests that ended, once no request
    /// is open any more. What cannot be removed expires.
    pub async fn close(&self) {
        if let Some(task) = self.task.get() {
            task.abort();
        }
        if !self.inner.state().alone {
            while let Ok(true) = self.inner.release_some().await {}
        }
    }
}

impl Drop for RedisSlots {
    fn drop(&mut self) {
        if let Some(task) = self.task.get() {
            task.abort();
        }
    }
}

impl SharedSlots for RedisSlots {
    fn take(
        &self,
        wanted: Vec<SlotRequest>,
    ) -> Pin<Box<dyn Future<Output = SlotsTaken> + Send + '_>> {
        Box::pin(async move {
            self.task
                .get_or_init(|| tokio::spawn(Arc::clone(&self.inner).run()).abort_handle());
            self.inner.take(wanted).await
        })
    }
}

#[cfg(test)]
mod tests;
