//! Login-start limits (configuration.md §2.12, endpoints.md §2.1, threat-model T9): a token
//! bucket per client address for sign-in hops and OIDC flows started, and a ceiling on the
//! pending hop and flow records this replica created. Over either: 429.
//!
//! The client address is [`abalone_core::policy::RequestMeta::client_ip`], resolved by the
//! proxy's trusted-proxy rules (routing.md §7); no header is read here. IPv6 addresses
//! share a bucket per /64, the smallest block a client is usually given, so an attacker
//! cannot mint a fresh bucket per address.
//!
//! Memory is bounded: at most [`MAX_TRACKED_CLIENTS`] buckets (past it, buckets that have
//! refilled are dropped, since a full bucket and an absent one are the same; when every
//! tracked client is active, new clients share one overflow bucket), and the pending
//! count is kept per expiry second, so its size is bounded by the record TTLs.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use abalone_core::bucket::{Rate, TokenBucket};
use abalone_core::config::Config;
use abalone_core::policy::UnixTime;
use abalone_core::request_limit::ClientKey;

/// Bound on per-client buckets kept in memory.
pub const MAX_TRACKED_CLIENTS: usize = 65_536;
/// A full sweep of idle buckets runs at most this often (seconds) once the table is full.
const PRUNE_INTERVAL_SECS: u64 = 1;

/// The configured limits, per replica.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoginLimits {
    /// `limits.login_starts_per_ip`: starts per minute per client, burst of the same size.
    pub starts_per_minute: u32,
    /// `limits.max_pending_logins / session_store.replicas_hint`: pending hop and flow
    /// records this replica may have created and not yet seen expire.
    pub max_pending: u64,
}

impl Default for LoginLimits {
    /// The configuration defaults (30 per minute, 100 000 pending, one replica).
    fn default() -> Self {
        Self {
            starts_per_minute: 30,
            max_pending: 100_000,
        }
    }
}

impl LoginLimits {
    /// From the configuration: the pending ceiling is divided by `replicas_hint`, at least 1.
    #[must_use]
    pub fn from_config(config: &Config) -> Self {
        let replicas = u64::from(config.session_store.replicas_hint.max(1));
        let total = u64::from(config.limits.max_pending_logins);
        Self {
            starts_per_minute: config.limits.login_starts_per_ip,
            max_pending: total.checked_div(replicas).unwrap_or(total).max(1),
        }
    }
}

/// Why a login start was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitRefusal {
    /// The client's token bucket is empty.
    Rate,
    /// The pending-login ceiling is reached.
    Pending,
}

#[derive(Clone, Copy, Debug)]
struct Bucket {
    tokens: TokenBucket,
    last: u64,
}

impl Bucket {
    /// Refills to `now` and takes one token if there is one.
    fn take(&mut self, rate: &Rate, now: u64) -> bool {
        let elapsed = Duration::from_secs(now.saturating_sub(self.last));
        self.last = self.last.max(now);
        self.tokens.take(rate, elapsed).is_ok()
    }
}

#[derive(Debug, Default)]
struct State {
    buckets: HashMap<ClientKey, Bucket>,
    overflow: Option<Bucket>,
    last_prune: u64,
    /// Expiry second → records expiring then.
    pending: BTreeMap<u64, u64>,
    pending_total: u64,
}

/// The limiter. One per [`crate::endpoints::AuthService`].
#[derive(Debug)]
pub struct LoginLimiter {
    limits: LoginLimits,
    /// `starts_per_minute`, burst of the same size.
    rate: Rate,
    state: Mutex<State>,
}

impl LoginLimiter {
    #[must_use]
    pub fn new(limits: LoginLimits) -> Self {
        let starts = u64::from(limits.starts_per_minute);
        Self {
            limits,
            rate: Rate::new(starts, Duration::from_secs(60), starts),
            state: Mutex::new(State::default()),
        }
    }

    #[must_use]
    pub fn limits(&self) -> LoginLimits {
        self.limits
    }

    /// Admits one login start (a hop or an OIDC flow) for `ip` at `now`: refused if the
    /// pending ceiling is reached (no token taken), or if the client's bucket is empty.
    pub fn admit(&self, ip: IpAddr, now: UnixTime) -> Result<(), LimitRefusal> {
        let now = now.0;
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        // Pending records whose TTL has passed are no longer counted.
        let live = st.pending.split_off(&now.saturating_add(1));
        let expired: u64 = st.pending.values().sum();
        st.pending = live;
        st.pending_total = st.pending_total.saturating_sub(expired);
        if st.pending_total >= self.limits.max_pending {
            return Err(LimitRefusal::Pending);
        }
        if self.limits.starts_per_minute == 0 {
            return Err(LimitRefusal::Rate);
        }
        let key = ClientKey::from(ip);
        let full = Bucket {
            tokens: TokenBucket::full(&self.rate),
            last: now,
        };
        if !st.buckets.contains_key(&key) && st.buckets.len() >= MAX_TRACKED_CLIENTS {
            if now >= st.last_prune.saturating_add(PRUNE_INTERVAL_SECS) {
                // An empty bucket refills completely in 60 s whatever the rate.
                st.buckets.retain(|_, b| now.saturating_sub(b.last) < 60);
                st.last_prune = now;
            }
            if st.buckets.len() >= MAX_TRACKED_CLIENTS {
                let ok = st.overflow.get_or_insert(full).take(&self.rate, now);
                return if ok { Ok(()) } else { Err(LimitRefusal::Rate) };
            }
        }
        let ok = st.buckets.entry(key).or_insert(full).take(&self.rate, now);
        if ok { Ok(()) } else { Err(LimitRefusal::Rate) }
    }

    /// Counts a pending record this replica stored, until `expires`.
    pub fn record_pending(&self, expires: UnixTime) {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let n = st.pending.entry(expires.0).or_insert(0);
        *n = n.saturating_add(1);
        st.pending_total = st.pending_total.saturating_add(1);
    }

    /// Tracked client buckets (tests).
    #[must_use]
    pub fn tracked_clients(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .buckets
            .len()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::arithmetic_side_effects)]
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    fn limiter(rate: u32, pending: u64) -> LoginLimiter {
        LoginLimiter::new(LoginLimits {
            starts_per_minute: rate,
            max_pending: pending,
        })
    }

    #[test]
    fn burst_then_refill_per_client() {
        let l = limiter(3, 1000);
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let other: IpAddr = "192.0.2.2".parse().unwrap();
        let t = UnixTime(1_000_000);
        for _ in 0..3 {
            assert_eq!(l.admit(ip, t), Ok(()));
        }
        assert_eq!(l.admit(ip, t), Err(LimitRefusal::Rate));
        assert_eq!(l.admit(other, t), Ok(()), "per client");
        assert_eq!(
            l.admit(ip, UnixTime(t.0 + 20)),
            Ok(()),
            "one token per 20 s"
        );
        assert_eq!(l.admit(ip, UnixTime(t.0 + 21)), Err(LimitRefusal::Rate));
        // An idle minute refills the burst, not more.
        let later = UnixTime(t.0 + 3600);
        for _ in 0..3 {
            assert_eq!(l.admit(ip, later), Ok(()));
        }
        assert_eq!(l.admit(ip, later), Err(LimitRefusal::Rate));
    }

    #[test]
    fn ipv6_shares_a_bucket_per_64_and_mapped_v4_is_v4() {
        let l = limiter(2, 1000);
        let t = UnixTime(1_000_000);
        let a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:ffff::9".parse().unwrap();
        let c: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(l.admit(a, t), Ok(()));
        assert_eq!(l.admit(b, t), Ok(()));
        assert_eq!(l.admit(a, t), Err(LimitRefusal::Rate), "same /64");
        assert_eq!(l.admit(c, t), Ok(()), "another /64");
        let v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
        let mapped = IpAddr::V6(Ipv4Addr::new(198, 51, 100, 7).to_ipv6_mapped());
        assert_eq!(l.admit(v4, t), Ok(()));
        assert_eq!(l.admit(mapped, t), Ok(()));
        assert_eq!(l.admit(v4, t), Err(LimitRefusal::Rate));
    }

    #[test]
    fn pending_ceiling_counts_until_expiry() {
        let l = limiter(1000, 3);
        let t = UnixTime(1_000_000);
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        for i in 0..3 {
            assert_eq!(l.admit(ip, t), Ok(()));
            l.record_pending(UnixTime(t.0 + 300 + i));
        }
        let other: IpAddr = "192.0.2.9".parse().unwrap();
        assert_eq!(l.admit(other, t), Err(LimitRefusal::Pending));
        assert_eq!(
            l.admit(other, UnixTime(t.0 + 299)),
            Err(LimitRefusal::Pending)
        );
        // The first record expires at t + 300.
        assert_eq!(l.admit(other, UnixTime(t.0 + 300)), Ok(()));
        assert_eq!(l.admit(other, UnixTime(t.0 + 1000)), Ok(()));
    }

    #[test]
    fn zero_rate_refuses_everything() {
        let l = limiter(0, 10);
        assert_eq!(
            l.admit("192.0.2.1".parse().unwrap(), UnixTime(1)),
            Err(LimitRefusal::Rate)
        );
    }

    #[test]
    fn memory_is_bounded_and_full_buckets_are_forgotten() {
        let l = limiter(1, u64::MAX);
        let t = UnixTime(1_000_000);
        let n = u32::try_from(MAX_TRACKED_CLIENTS).unwrap();
        for i in 0..n {
            let ip = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i));
            assert_eq!(l.admit(ip, t), Ok(()));
        }
        assert_eq!(l.tracked_clients(), MAX_TRACKED_CLIENTS);
        // Every tracked client is active: new clients share the overflow bucket.
        let fresh =
            |i: u32| IpAddr::V6(Ipv6Addr::from(0x2001_0db8_u128 << 96 | u128::from(i) << 64));
        assert_eq!(l.admit(fresh(1), t), Ok(()));
        assert_eq!(l.admit(fresh(2), t), Err(LimitRefusal::Rate));
        assert_eq!(l.tracked_clients(), MAX_TRACKED_CLIENTS);
        // A tracked client keeps its own (empty) bucket meanwhile.
        assert_eq!(
            l.admit(IpAddr::V4(Ipv4Addr::from(0x0a00_0000)), t),
            Err(LimitRefusal::Rate)
        );
        // A minute later every bucket has refilled: they are dropped and new clients get
        // their own bucket again.
        let later = UnixTime(t.0 + 61);
        assert_eq!(l.admit(fresh(3), later), Ok(()));
        assert!(l.tracked_clients() <= 2);
    }
}
