//! Rate and concurrency limits per route (ADR 0016, configuration.md §2.18). Rates are
//! counted in this replica's memory, and so are open requests, unless several replicas
//! count them together ([`SharedSlots`]).
//!
//! The gate asks once per [`LimitKey`], from the narrowest to the broadest, so a caller
//! cannot spend a shared budget with requests its own limit refuses. Counts belong to the
//! limit: every route that names it shares them.

use std::any::Any;
use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use http::Method;

use crate::bucket::{Rate, TokenBucket};
use crate::config::{Config, LimitAction, LimitKey, LimitKind, RequestLimit};
use crate::policy::Subject;
use crate::route::RouteIndex;
use crate::units::Id;

/// Callers one rate limit remembers.
pub const MAX_CALLERS: usize = 65_536;
/// `Retry-After` when a concurrent limit is reached: when a slot frees up is unknown.
pub const CONCURRENT_RETRY_AFTER: u64 = 5;
/// Buckets compared to choose the one a full table forgets.
const EVICTION_SAMPLE: usize = 8;
/// Buckets checked for having refilled each time a caller is added. More than one, so the
/// table shrinks back to the active callers.
const SWEEP: usize = 2;

/// A client address as limits count it: IPv6 per /64, the smallest block a client is
/// usually given, so nobody gets a fresh budget per address; an IPv4-mapped address is
/// the IPv4 one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ClientKey {
    V4([u8; 4]),
    /// The /64 prefix.
    V6([u8; 8]),
}

impl From<IpAddr> for ClientKey {
    fn from(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(a) => Self::V4(a.octets()),
            IpAddr::V6(a) => match a.to_ipv4_mapped() {
                Some(v4) => Self::V4(v4.octets()),
                None => {
                    let mut p = [0u8; 8];
                    for (d, s) in p.iter_mut().zip(a.octets()) {
                        *d = s;
                    }
                    Self::V6(p)
                }
            },
        }
    }
}

/// Whom a request is counted for.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Caller {
    Client(ClientKey),
    /// The Abalone subject: a hash of the provider's issuer and subject (identity-jwt.md §4).
    User(Arc<str>),
    /// `key = "total"`: one count for everybody.
    Everyone,
}

impl From<IpAddr> for Caller {
    fn from(ip: IpAddr) -> Self {
        Self::Client(ip.into())
    }
}

impl From<&Subject> for Caller {
    fn from(sub: &Subject) -> Self {
        Self::User(sub.0.as_str().into())
    }
}

/// What the limits need to know about a request.
#[derive(Clone, Copy, Debug)]
pub struct LimitedRequest<'a> {
    pub route: RouteIndex,
    pub method: &'a Method,
    pub now: Instant,
}

/// An enforced limit refused the request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LimitReached {
    /// The shared slots of a `total` limit are taken: 503, since the caller is not at
    /// fault. Otherwise 429.
    pub overloaded: bool,
    /// Seconds.
    pub retry_after: u64,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Debug)]
struct Entry {
    caller: Caller,
    bucket: TokenBucket,
    last: Instant,
}

/// The buckets of one rate limit: at most `max`, in a `Vec` so that a random one can be
/// picked without walking the table.
#[derive(Debug)]
struct Buckets {
    index: HashMap<Caller, usize>,
    entries: Vec<Entry>,
    max: usize,
    /// Where the sweep for refilled buckets continues.
    cursor: usize,
    /// State of the generator that picks eviction candidates (SplitMix64). Seeded from the
    /// standard library's random hasher keys and never observable: callers cannot steer it.
    random: u64,
}

impl Buckets {
    fn new(max: usize) -> Self {
        Self {
            index: HashMap::new(),
            entries: Vec::new(),
            max,
            cursor: 0,
            random: RandomState::new().hash_one(0u8),
        }
    }

    fn take(&mut self, rate: &Rate, caller: Caller, now: Instant) -> Result<(), u64> {
        if let Some(e) = self
            .index
            .get(&caller)
            .and_then(|&i| self.entries.get_mut(i))
        {
            let elapsed = now.saturating_duration_since(e.last);
            // `now` was read before the lock was taken: never move backwards.
            e.last = e.last.max(now);
            return e.bucket.take(rate, elapsed);
        }
        self.sweep(rate, now);
        if self.entries.len() >= self.max {
            self.evict(rate, now);
        }
        let mut bucket = TokenBucket::full(rate);
        let taken = bucket.take(rate, Duration::ZERO);
        self.index.insert(caller.clone(), self.entries.len());
        self.entries.push(Entry {
            caller,
            bucket,
            last: now,
        });
        taken
    }

    /// Drops refilled buckets among the next [`SWEEP`]: a full bucket and an absent one
    /// are the same.
    fn sweep(&mut self, rate: &Rate, now: Instant) {
        for _ in 0..SWEEP {
            if self.cursor >= self.entries.len() {
                self.cursor = 0;
            }
            let Some(e) = self.entries.get(self.cursor) else {
                return;
            };
            if e.bucket
                .is_full_after(rate, now.saturating_duration_since(e.last))
            {
                // The last entry takes this place and is looked at next.
                self.remove(self.cursor);
            } else {
                self.cursor = self.cursor.saturating_add(1);
            }
        }
    }

    /// Forgets the fullest of a few random buckets. That gives back the fewest tokens, and
    /// heavy callers keep their empty bucket.
    fn evict(&mut self, rate: &Rate, now: Instant) {
        let fullest = (0..EVICTION_SAMPLE)
            .filter_map(|_| {
                let i = self.pick()?;
                let e = self.entries.get(i)?;
                let elapsed = now.saturating_duration_since(e.last);
                Some((e.bucket.level_after(rate, elapsed), i))
            })
            .max();
        if let Some((_, i)) = fullest {
            self.remove(i);
        }
    }

    /// A random position.
    fn pick(&mut self) -> Option<usize> {
        self.random = self.random.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.random;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        let len = u64::try_from(self.entries.len()).ok()?;
        usize::try_from(z.checked_rem(len)?).ok()
    }

    fn remove(&mut self, i: usize) {
        if i >= self.entries.len() {
            return;
        }
        let gone = self.entries.swap_remove(i);
        self.index.remove(&gone.caller);
        if let Some(moved) = self.entries.get(i) {
            self.index.insert(moved.caller.clone(), i);
        }
    }
}

/// The open requests of one concurrent limit. A caller has an entry only while it holds a
/// slot, so the table is as small as the number of open requests.
#[derive(Debug)]
struct Open {
    max: u32,
    callers: Mutex<HashMap<Caller, u32>>,
}

impl Open {
    fn acquire(self: &Arc<Self>, caller: Caller) -> Option<Slot> {
        let mut callers = lock(&self.callers);
        let held = callers.get(&caller).copied().unwrap_or(0);
        if held >= self.max {
            return None;
        }
        callers.insert(caller.clone(), held.saturating_add(1));
        drop(callers);
        Some(Slot::new(LocalSlot {
            open: Arc::clone(self),
            caller,
        }))
    }
}

/// One request's place in a concurrent limit, given back when dropped.
#[derive(Debug)]
pub struct Slot {
    _guard: Box<dyn Any + Send + Sync>,
}

impl Slot {
    /// A slot that `guard` gives back when dropped. That can happen outside a runtime and
    /// during shutdown, so it must neither block nor panic.
    pub fn new(guard: impl Any + Send + Sync) -> Self {
        Self {
            _guard: Box::new(guard),
        }
    }
}

/// A slot counted in this replica's memory.
#[derive(Debug)]
struct LocalSlot {
    open: Arc<Open>,
    caller: Caller,
}

impl Drop for LocalSlot {
    fn drop(&mut self) {
        let mut callers = lock(&self.open.callers);
        if let Some(held) = callers.get_mut(&self.caller) {
            *held = held.saturating_sub(1);
            if *held == 0 {
                callers.remove(&self.caller);
            }
        }
    }
}

/// A slot asked of [`SharedSlots`].
#[derive(Clone, Debug)]
pub struct SlotRequest {
    pub limit: Id,
    pub caller: Caller,
    pub max: u32,
    /// Whether a full limit refuses the request (`action = "enforce"`).
    pub enforce: bool,
}

/// The answer to a list of [`SlotRequest`]s.
#[derive(Debug, Default)]
pub struct SlotsTaken {
    /// The slots taken. Empty if an enforced limit was full.
    pub slots: Vec<Slot>,
    /// Positions of the full limits among the requests, in order. Nothing after an
    /// enforced one was asked.
    pub full: Vec<usize>,
}

/// Concurrent limits counted together by several replicas.
pub trait SharedSlots: std::fmt::Debug + Send + Sync {
    /// Takes one slot of each limit, in order, up to the first enforced one that is full.
    /// That one gives back the slots taken before it. A caller that stops waiting for the
    /// answer keeps no slot.
    fn take(
        &self,
        wanted: Vec<SlotRequest>,
    ) -> Pin<Box<dyn Future<Output = SlotsTaken> + Send + '_>>;
}

#[derive(Debug)]
enum Counter {
    Rate { rate: Rate, buckets: Mutex<Buckets> },
    Concurrent(Arc<Open>),
}

#[derive(Debug)]
struct Limit {
    id: Id,
    key: LimitKey,
    action: LimitAction,
    /// `None`: every method.
    methods: Option<Vec<Method>>,
    counter: Counter,
}

impl Limit {
    /// `None` for a limit that validation refuses.
    fn new(l: &RequestLimit, replicas: u32) -> Option<Self> {
        let counter = match l.kind()? {
            LimitKind::Rate {
                requests,
                per,
                burst,
            } => {
                // `total` protects the application from the sum of the traffic, so each
                // replica gets its share: the same tokens over a longer period, which
                // divides without rounding. The other keys are not divided: a persistent
                // connection can pin a caller to one replica (ADR 0016).
                let share = if l.key == LimitKey::Total {
                    replicas.max(1)
                } else {
                    1
                };
                Counter::Rate {
                    rate: Rate::per_replica(requests, per.get(), burst, share),
                    buckets: Mutex::new(Buckets::new(MAX_CALLERS)),
                }
            }
            LimitKind::Concurrent(max) => Counter::Concurrent(Arc::new(Open {
                max,
                callers: Mutex::new(HashMap::new()),
            })),
        };
        Some(Self {
            id: l.id.clone(),
            key: l.key,
            action: l.action,
            methods: l.methods.as_ref().map(|m| {
                m.iter()
                    .filter_map(|m| Method::from_bytes(m.as_bytes()).ok())
                    .collect()
            }),
            counter,
        })
    }

    fn applies(&self, key: LimitKey, req: &LimitedRequest<'_>) -> bool {
        self.key == key
            && self
                .methods
                .as_ref()
                .is_none_or(|m| m.iter().any(|m| m == req.method))
    }

    /// The refusal once every slot is taken.
    fn full(&self) -> LimitReached {
        LimitReached {
            overloaded: self.key == LimitKey::Total,
            retry_after: CONCURRENT_RETRY_AFTER,
        }
    }
}

/// Every configured limit and the routes that use them.
#[derive(Debug, Default)]
pub struct RequestLimits {
    /// In the order of the configuration's routes.
    routes: Vec<Vec<Arc<Limit>>>,
    /// Counts the concurrent limits instead of this replica's memory.
    shared: Option<Arc<dyn SharedSlots>>,
}

/// Shared slots to ask for in one go, and the limits they belong to.
#[derive(Default)]
struct Pending<'a> {
    limits: Vec<&'a Limit>,
    wanted: Vec<SlotRequest>,
}

impl RequestLimits {
    #[must_use]
    pub fn from_config(c: &Config) -> Self {
        let limits: Vec<Arc<Limit>> = c
            .request_limits
            .iter()
            .filter_map(|l| Limit::new(l, c.session_store.replicas_hint).map(Arc::new))
            .collect();
        let of_route = |ids: &[Id]| {
            ids.iter()
                .filter_map(|id| limits.iter().find(|l| &l.id == id).map(Arc::clone))
                .collect()
        };
        Self {
            routes: c
                .routes
                .iter()
                .map(|r| of_route(&r.request_limits))
                .collect(),
            shared: None,
        }
    }

    /// Whether a route uses a concurrent limit.
    #[must_use]
    pub fn has_concurrent(&self) -> bool {
        self.routes
            .iter()
            .flatten()
            .any(|l| matches!(l.counter, Counter::Concurrent(_)))
    }

    /// Counts the concurrent limits with the other replicas from now on.
    #[must_use]
    pub fn shared_through(mut self, shared: Arc<dyn SharedSlots>) -> Self {
        self.shared = Some(shared);
        self
    }

    /// Counts a request against the route's limits with these `keys`, key by key and then
    /// in the order the route lists them, up to the first that refuses it. Slots taken go
    /// into `held`: the request must keep them until it ends, or drop them if it is refused
    /// later. `reached` hears of every limit reached, also of those that only observe.
    /// Waits only for shared slots; neighbours among them are asked for together.
    pub async fn check(
        &self,
        keys: &[LimitKey],
        caller: impl Fn(LimitKey) -> Caller,
        req: &LimitedRequest<'_>,
        held: &mut Vec<Slot>,
        mut reached: impl FnMut(&Id, LimitAction),
    ) -> Result<(), LimitReached> {
        let limits = self.routes.get(req.route.0).map_or(&[][..], Vec::as_slice);
        let mut pending = Pending::default();
        for key in keys {
            for limit in limits.iter().filter(|l| l.applies(*key, req)) {
                let refusal = match (&limit.counter, &self.shared) {
                    (Counter::Concurrent(open), Some(_)) => {
                        pending.wanted.push(SlotRequest {
                            limit: limit.id.clone(),
                            caller: caller(*key),
                            max: open.max,
                            enforce: limit.action == LimitAction::Enforce,
                        });
                        pending.limits.push(limit);
                        continue;
                    }
                    (Counter::Concurrent(open), None) => match open.acquire(caller(*key)) {
                        Some(slot) => {
                            held.push(slot);
                            None
                        }
                        None => Some(limit.full()),
                    },
                    (Counter::Rate { rate, buckets }, _) => {
                        // Slots listed before this rate come first: a request they refuse
                        // takes no token.
                        self.take_shared(&mut pending, held, &mut reached).await?;
                        lock(buckets)
                            .take(rate, caller(*key), req.now)
                            .err()
                            .map(|retry_after| LimitReached {
                                overloaded: false,
                                retry_after,
                            })
                    }
                };
                if let Some(refusal) = refusal {
                    reached(&limit.id, limit.action);
                    if limit.action == LimitAction::Enforce {
                        return Err(refusal);
                    }
                }
            }
        }
        self.take_shared(&mut pending, held, &mut reached).await
    }

    async fn take_shared(
        &self,
        pending: &mut Pending<'_>,
        held: &mut Vec<Slot>,
        reached: &mut impl FnMut(&Id, LimitAction),
    ) -> Result<(), LimitReached> {
        let Some(shared) = self.shared.as_ref().filter(|_| !pending.wanted.is_empty()) else {
            return Ok(());
        };
        let Pending { limits, wanted } = std::mem::take(pending);
        let taken = shared.take(wanted).await;
        held.extend(taken.slots);
        for limit in taken.full.iter().filter_map(|&i| limits.get(i)) {
            reached(&limit.id, limit.action);
            if limit.action == LimitAction::Enforce {
                return Err(limit.full());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
