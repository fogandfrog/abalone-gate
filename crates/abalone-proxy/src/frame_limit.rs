//! An admission budget for HTTP/2 control frames, before hyper processes them.
//!
//! This reads only the fixed connection preface and nine-byte frame envelope, never
//! HPACK, payloads, stream semantics or HTTP requests; hyper remains the protocol parser.
//! A partial envelope uses fixed memory. Payloads are skipped by their declared length.
//! HTTP/1 and upgraded WebSocket bytes are left alone.

use std::sync::{Arc, Mutex, PoisonError};

use tokio::time::Instant;

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const PER_CONNECTION_RATE: u64 = 1_000;
const PER_LISTENER_RATE: u64 = 20_000;
// Four seconds of burst capacity permits connection setup and batches of stream resets.
const BURST_SECONDS: u64 = 4;
// A peer acknowledges the data it reads with WINDOW_UPDATE frames (Go's client sends a
// stream and a connection update per 4 KiB read), so their number grows with what Abalone
// writes. Each KiB written earns one free WINDOW_UPDATE; the credit is capped so a
// connection cannot bank a flood. Updates beyond the credit are charged like any other
// control frame.
const WINDOW_UPDATE_CREDIT_BYTES: u64 = 1024;
const WINDOW_UPDATE_CREDIT_CAP: u64 = 4 * 1024 * 1024;

#[derive(Debug)]
struct Bucket {
    milli: u64,
    rate: u64,
    last: Instant,
}

impl Bucket {
    fn new(rate: u64, now: Instant) -> Self {
        Self {
            milli: rate.saturating_mul(BURST_SECONDS).saturating_mul(1000),
            rate,
            last: now,
        }
    }

    fn take(&mut self, cost: u64, now: Instant) -> bool {
        let ms =
            u64::try_from(now.saturating_duration_since(self.last).as_millis()).unwrap_or(u64::MAX);
        if ms > 0 {
            self.milli = self
                .milli
                .saturating_add(ms.saturating_mul(self.rate))
                .min(self.rate.saturating_mul(BURST_SECONDS).saturating_mul(1000));
            self.last = now;
        }
        let cost = cost.saturating_mul(1000);
        if self.milli < cost {
            return false;
        }
        self.milli = self.milli.saturating_sub(cost);
        true
    }
}

/// Shared by all connections of a listener, so reconnecting cannot reset it.
#[derive(Debug)]
pub(crate) struct FrameBudget(Mutex<Bucket>);

impl FrameBudget {
    pub fn new() -> Arc<Self> {
        Arc::new(Self(Mutex::new(Bucket::new(
            PER_LISTENER_RATE,
            Instant::now(),
        ))))
    }
}

/// One byte stream, starting before the connection preface.
pub(crate) struct FrameLimit {
    preface: usize,
    http1: bool,
    header: [u8; 9],
    used: usize,
    remaining: usize,
    local: Bucket,
    shared: Arc<FrameBudget>,
    /// Bytes written to the peer not yet spent on WINDOW_UPDATE frames, capped.
    written: u64,
}

impl FrameLimit {
    pub fn new(shared: Arc<FrameBudget>) -> Self {
        Self {
            preface: 0,
            http1: false,
            header: [0; 9],
            used: 0,
            remaining: 0,
            local: Bucket::new(PER_CONNECTION_RATE, Instant::now()),
            shared,
            written: 0,
        }
    }

    /// Records `n` bytes written to the peer, which earn WINDOW_UPDATE credit.
    pub fn wrote(&mut self, n: usize) {
        if self.http1 {
            return;
        }
        self.written = self
            .written
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX))
            .min(WINDOW_UPDATE_CREDIT_CAP);
    }

    /// False closes the connection before these bytes reach hyper. A control frame
    /// costs one token plus one per 16 payload bytes (large SETTINGS frames cost more).
    pub fn admit(&mut self, mut bytes: &[u8], now: Instant) -> bool {
        if self.http1 {
            return true;
        }
        while let Some((&byte, rest)) = bytes.split_first() {
            if self.preface < PREFACE.len() {
                if PREFACE.get(self.preface) != Some(&byte) {
                    self.http1 = true;
                    return true;
                }
                self.preface = self.preface.saturating_add(1);
                bytes = rest;
                continue;
            }
            if self.remaining > 0 {
                let skip = self.remaining.min(bytes.len());
                self.remaining = self.remaining.saturating_sub(skip);
                bytes = bytes.get(skip..).unwrap_or_default();
                continue;
            }
            let Some(slot) = self.header.get_mut(self.used) else {
                return false;
            };
            *slot = byte;
            self.used = self.used.saturating_add(1);
            bytes = rest;
            if self.used != self.header.len() {
                continue;
            }
            self.used = 0;
            let mut len = 0usize;
            for b in self.header.iter().take(3) {
                len = len.saturating_mul(256).saturating_add(usize::from(*b));
            }
            self.remaining = len;
            // DATA, HEADERS and CONTINUATION have separate stream/body/header limits.
            // Count all other types, including unknown extensions and acknowledgements.
            // A well-formed WINDOW_UPDATE (4-byte payload) within the credit is free.
            if self.header.get(3) == Some(&8)
                && len == 4
                && self.written >= WINDOW_UPDATE_CREDIT_BYTES
            {
                self.written = self.written.saturating_sub(WINDOW_UPDATE_CREDIT_BYTES);
                continue;
            }
            if !matches!(self.header.get(3), Some(0 | 1 | 9)) {
                let cost = 1u64.saturating_add(u64::try_from(len / 16).unwrap_or(u64::MAX));
                if !self.local.take(cost, now)
                    || !self
                        .shared
                        .0
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .take(cost, now)
                {
                    return false;
                }
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const PING: &[u8] = &[0, 0, 8, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

    #[test]
    fn fragmented_frames_are_counted_and_refill_is_bounded() {
        let mut l = FrameLimit::new(FrameBudget::new());
        let now = Instant::now();
        for b in PREFACE {
            assert!(l.admit(&[*b], now));
        }
        for _ in 0..PER_CONNECTION_RATE.saturating_mul(BURST_SECONDS) {
            for b in PING {
                assert!(l.admit(&[*b], now));
            }
        }
        assert!(l.admit(PING, now + Duration::from_millis(1)));
        assert!(!l.admit(PING, now + Duration::from_millis(1)));
    }

    #[test]
    fn new_connections_share_the_replica_budget() {
        let budget = FrameBudget::new();
        let now = Instant::now();
        for _ in 0..20 {
            let mut l = FrameLimit::new(Arc::clone(&budget));
            assert!(l.admit(PREFACE, now));
            for _ in 0..4000 {
                assert!(l.admit(PING, now));
            }
        }
        let mut l = FrameLimit::new(budget);
        assert!(l.admit(PREFACE, now));
        assert!(!l.admit(PING, now));
    }

    #[test]
    fn payloads_and_http1_are_not_interpreted_as_frames() {
        let now = Instant::now();
        let mut h1 = FrameLimit::new(FrameBudget::new());
        assert!(h1.admit(b"GET / HTTP/1.1\r\n", now));
        for _ in 0..10_000 {
            assert!(h1.admit(PING, now));
        }
        let mut h2 = FrameLimit::new(FrameBudget::new());
        assert!(h2.admit(PREFACE, now));
        // A DATA payload containing frame-shaped bytes consumes no control-frame budget.
        for _ in 0..10_000 {
            assert!(h2.admit(&[0, 0, 17, 0, 0, 0, 0, 0, 1], now));
            assert!(h2.admit(PING, now));
        }
        assert!(h2.admit(PING, now));
    }

    #[test]
    fn resets_extensions_and_acknowledgements_all_consume_the_budget() {
        for kind in [2, 3, 4, 6, 7, 8, 10, 255] {
            let mut l = FrameLimit::new(FrameBudget::new());
            let now = Instant::now();
            assert!(l.admit(PREFACE, now));
            let header = [0, 0, 0, kind, 1, 0, 0, 0, 0];
            for _ in 0..4000 {
                assert!(l.admit(&header, now));
            }
            assert!(!l.admit(&header, now), "type {kind}");
        }
    }

    #[test]
    fn window_updates_for_written_data_are_free_and_capped() {
        const WINDOW_UPDATE: &[u8] = &[0, 0, 4, 8, 0, 0, 0, 0, 1, 0, 0, 0x10, 0];
        let budget = FrameBudget::new();
        let now = Instant::now();
        let mut l = FrameLimit::new(Arc::clone(&budget));
        assert!(l.admit(PREFACE, now));
        // A fast download: 1 GiB written in one instant, acknowledged with two updates per
        // 4 KiB as Go's client does, far past both buckets' burst.
        for _ in 0..(1u32 << 18) {
            l.wrote(4096);
            for _ in 0..2 {
                assert!(l.admit(WINDOW_UPDATE, now));
            }
        }
        // The shared budget is untouched: a new connection still gets its full burst.
        let mut other = FrameLimit::new(budget);
        assert!(other.admit(PREFACE, now));
        for _ in 0..PER_CONNECTION_RATE.saturating_mul(BURST_SECONDS) {
            assert!(other.admit(PING, now));
        }
        // Credit is capped: past it, updates are charged and a flood is closed.
        l.wrote(usize::MAX);
        let free = WINDOW_UPDATE_CREDIT_CAP / WINDOW_UPDATE_CREDIT_BYTES;
        let charged = PER_CONNECTION_RATE.saturating_mul(BURST_SECONDS);
        for _ in 0..free.saturating_add(charged) {
            assert!(l.admit(WINDOW_UPDATE, now));
        }
        assert!(!l.admit(WINDOW_UPDATE, now));
    }

    #[test]
    fn large_control_payloads_cost_more_before_they_are_read() {
        let mut l = FrameLimit::new(FrameBudget::new());
        let now = Instant::now();
        assert!(l.admit(PREFACE, now));
        l.local.milli = 16_000;
        // 256-byte SETTINGS payload: one unit plus 256 / 16 = 17 units.
        assert!(!l.admit(&[0, 1, 0, 4, 0, 0, 0, 0, 0], now));
    }
}
