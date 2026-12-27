//! The token bucket of every rate limit: requests per route ([`crate::request_limit`]),
//! login starts (`abalone-oidc`) and the lookup API (`abalone-jwt`).
//!
//! The arithmetic is exact. A token is worth as many units as the period has nanoseconds,
//! so one nanosecond refills exactly `tokens` units and nothing is rounded away however
//! often a bucket is asked. The caller keeps the time of the last call and passes in what
//! has elapsed since: there is no clock here.

use std::time::Duration;

const NANOS_PER_SEC: u64 = 1_000_000_000;

fn nanos(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

/// `tokens` per period, and the size of the bucket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rate {
    tokens: u64,
    /// Units of one token: nanoseconds in the period.
    token: u64,
    /// Units of a full bucket. Saturates: above 2^64 ns of tokens (300 million tokens per
    /// minute) the burst is smaller than asked for, which no limit of Abalone reaches.
    capacity: u64,
}

impl Rate {
    /// Split a shared budget without rounding the refill rate.
    pub(crate) fn per_replica(tokens: u32, per: Duration, burst: u32, replicas: u32) -> Self {
        let share = replicas.max(1);
        let burst = burst.checked_div(share).unwrap_or(burst).max(1);
        Self::new(
            u64::from(tokens),
            per.saturating_mul(share),
            u64::from(burst),
        )
    }

    /// Both refill and burst must leave room for other clients. Compare fractions
    /// exactly, including sub-second differences. Each product fits in 128 bits.
    pub(crate) fn stricter_than(self, total: Self) -> bool {
        let scale = |n: u64, d: u64| u128::from(n).saturating_mul(u128::from(d));
        scale(self.tokens, total.token) < scale(total.tokens, self.token)
            && scale(self.capacity, total.token) < scale(total.capacity, self.token)
    }

    #[must_use]
    pub fn new(tokens: u64, per: Duration, burst: u64) -> Self {
        let token = nanos(per).max(1);
        Self {
            tokens,
            token,
            capacity: burst.saturating_mul(token),
        }
    }
}

/// How full a bucket is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TokenBucket {
    level: u64,
}

impl TokenBucket {
    #[must_use]
    pub const fn full(rate: &Rate) -> Self {
        Self {
            level: rate.capacity,
        }
    }

    /// The level once `elapsed` has refilled it, comparable between buckets of one rate.
    #[must_use]
    pub fn level_after(self, rate: &Rate, elapsed: Duration) -> u64 {
        self.level
            .saturating_add(nanos(elapsed).saturating_mul(rate.tokens))
            .min(rate.capacity)
    }

    /// Whether the bucket is full after `elapsed`: the same as one never used.
    #[must_use]
    pub fn is_full_after(self, rate: &Rate, elapsed: Duration) -> bool {
        self.level_after(rate, elapsed) >= rate.capacity
    }

    /// Refills for the time `elapsed` since the last call and takes one token, or returns
    /// the whole seconds until there is one (rounded up, at least 1).
    pub fn take(&mut self, rate: &Rate, elapsed: Duration) -> Result<(), u64> {
        self.level = self.level_after(rate, elapsed);
        if let Some(left) = self.level.checked_sub(rate.token) {
            self.level = left;
            return Ok(());
        }
        let missing = rate.token.saturating_sub(self.level);
        Err(missing
            .div_ceil(rate.tokens.max(1))
            .div_ceil(NANOS_PER_SEC)
            .max(1))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::arithmetic_side_effects)]
    use super::*;

    const S: Duration = Duration::from_secs(1);

    #[test]
    fn burst_then_the_configured_rate() {
        // 30 per minute, burst 3: a token every 2 s.
        let rate = Rate::new(30, 60 * S, 3);
        let mut b = TokenBucket::full(&rate);
        for _ in 0..3 {
            assert_eq!(b.take(&rate, Duration::ZERO), Ok(()));
        }
        assert_eq!(b.take(&rate, Duration::ZERO), Err(2));
        assert_eq!(b.take(&rate, Duration::from_millis(500)), Err(2));
        assert_eq!(b.take(&rate, Duration::from_millis(500)), Err(1));
        assert_eq!(b.take(&rate, S), Ok(()));
        // An hour refills the burst, not more.
        assert!(b.is_full_after(&rate, 3600 * S));
        assert_eq!(b.take(&rate, 3600 * S), Ok(()));
        assert_eq!(b.take(&rate, Duration::ZERO), Ok(()));
        assert_eq!(b.take(&rate, Duration::ZERO), Ok(()));
        assert!(b.take(&rate, Duration::ZERO).is_err());
    }

    /// Asking often must not slow the refill down: nothing is lost to rounding.
    #[test]
    fn polling_does_not_lose_tokens() {
        let rate = Rate::new(1, 3600 * S, 1);
        let mut b = TokenBucket::full(&rate);
        assert_eq!(b.take(&rate, Duration::ZERO), Ok(()));
        for _ in 0..3599 {
            assert!(b.take(&rate, S).is_err());
        }
        assert_eq!(b.take(&rate, S), Ok(()));
    }

    /// `Retry-After` is honest: a client that waits that long gets its token, and one that
    /// waits a second less does not.
    #[test]
    fn the_wait_is_enough_and_not_a_second_too_long() {
        for (tokens, per) in [(1, 1), (7, 60), (1000, 3600), (1, 3600), (1_000_000, 1)] {
            let rate = Rate::new(tokens, per * S, 1);
            let mut b = TokenBucket::full(&rate);
            assert_eq!(b.take(&rate, Duration::ZERO), Ok(()));
            let wait = b.take(&rate, Duration::ZERO).unwrap_err();
            let mut early = b;
            assert_eq!(b.take(&rate, Duration::from_secs(wait)), Ok(()));
            if wait > 1 {
                assert!(early.take(&rate, Duration::from_secs(wait - 1)).is_err());
            }
        }
    }

    #[test]
    fn the_largest_configurable_limit_does_not_saturate() {
        let rate = Rate::new(1_000_000, 3600 * S, 1_000_000);
        let mut b = TokenBucket::full(&rate);
        for _ in 0..1_000_000 {
            assert_eq!(b.take(&rate, Duration::ZERO), Ok(()));
        }
        assert!(b.take(&rate, Duration::ZERO).is_err());
        assert!(b.is_full_after(&rate, Duration::MAX));
    }
}
