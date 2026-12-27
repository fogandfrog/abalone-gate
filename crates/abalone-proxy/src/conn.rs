//! Per-connection limits that hyper does not give in the form Abalone needs:
//!
//! - `limits.header_read_timeout`, applied only while a request head is arriving. hyper's
//!   own HTTP/1 header timeout also runs while a keep-alive connection is idle (it re-arms
//!   in `poll_read_head` as soon as the previous response ends), so it would close every
//!   idle keep-alive connection after 10 s and make `idle_timeout` meaningless; the edge
//!   would then reuse closed connections (endpoints.md §6, "Edge keep-alive"). On HTTP/2,
//!   where Abalone does not see where a header block starts, it bounds the time from the
//!   first byte of the connection to its first complete request (connection preface,
//!   `SETTINGS`, the first header block and its `CONTINUATION` frames).
//! - `limits.idle_timeout`: no bytes in either direction; and on HTTP/2, no open request,
//!   whatever frames (`PING`, `SETTINGS`, `WINDOW_UPDATE`, `PRIORITY`) keep bytes flowing.
//!
//! The IO wrapper records activity; the handler marks request boundaries; a watchdog in
//! the connection task closes the connection when a limit is exceeded.
//!
//! The connection state also carries why the connection closed ([`ClosedBy`]), for the
//! summaries of the requests still running on it, the tunnel of an accepted upgrade
//! until hyper hands the socket over, and the [`Watch`] of its HTTP/1.1 responses
//! (watchdog.rs).

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep};

use crate::upstream::BoxError;
use crate::watchdog::Watch;

/// How long the report of a request aborted on an HTTP/2 connection waits, at most, for
/// the connection to tell why (Codex review CX-F2-03): hyper's keep-alive timeout ends the
/// streams before the connection future returns it. Also the delay of an HTTP/2 client
/// abort's report.
pub(crate) const ABORT_HOLD: Duration = Duration::from_secs(1);

const IDLE: u8 = 0;
const HEAD: u8 = 1;
const BUSY: u8 = 2;

/// [`ConnState::first_read_ms`] before any byte arrived.
const NEVER: u64 = u64::MAX;

/// The HTTP/2 connection preface starts with this (RFC 9113 §3.4).
const H2_PREFACE: &[u8; 4] = b"PRI ";

/// Shared state of one client connection.
#[derive(Debug)]
pub(crate) struct ConnState {
    start: Instant,
    phase: AtomicU8,
    phase_since_ms: AtomicU64,
    last_activity_ms: AtomicU64,
    /// When the first byte arrived ([`NEVER`] before).
    first_read_ms: AtomicU64,
    /// Open requests and when the last one ended, changed together under one lock so the
    /// watchdog never sees the last request gone without its quiet period restarted
    /// (Codex review CX-P2-01).
    requests: Mutex<Requests>,
    h2: AtomicBool,
    /// Bytes of the preface seen so far (0–4), then 5 once decided.
    preface_seen: AtomicU8,
    /// Why the connection task closed the connection, if it did ([`ClosedBy`]).
    closed_by: AtomicU8,
    /// Reports of aborted requests held until the cause of the abort is known
    /// ([`HeldReports`]).
    reports: Mutex<HeldReports>,
    /// At most this many reports are held; beyond, a report runs at once.
    max_held: usize,
    /// The tunnel of an accepted upgrade, run by the connection task once hyper hands the
    /// socket over, so the connection keeps its `max_connections` permit and the listener
    /// tracks it until it closes. Dropped unrun if the connection task ends first
    /// ([`TunnelGuard`]).
    tunnel: TunnelSlot,
    /// The bound of the HTTP/1.1 response being sent, polled by the connection task
    /// (watchdog.rs). HTTP/2 streams have watches of their own.
    watch: Arc<Watch>,
}

/// The request count of a connection.
#[derive(Debug, Default)]
struct Requests {
    /// Requests whose handler started and whose response is not done.
    open: usize,
    /// Whether any request has started on this connection.
    any: bool,
    /// When `open` last fell to zero.
    quiet_since_ms: u64,
}

/// A WebSocket tunnel's future.
pub(crate) type Tunnel = Pin<Box<dyn Future<Output = ()> + Send>>;

#[derive(Default)]
struct TunnelSlot(Mutex<Option<Tunnel>>);

impl std::fmt::Debug for TunnelSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TunnelSlot")
    }
}

/// The report of a request that did not reach its end, run with why the connection
/// closed, if it did.
pub(crate) type HeldReport = Box<dyn FnOnce(Option<ClosedBy>) + Send>;

/// hyper tells the streams of an HTTP/2 connection that it closes for a keep-alive `PING`
/// timeout while it is being polled, before the connection future returns the timeout,
/// and returns it only once its `GOAWAY` is written: a later poll if the socket is full,
/// while the stream tasks, which run on their own, may already have ended. The report of
/// a request that ends without a known cause is therefore held:
///
/// - on any connection, for the rest of the current poll of the connection future (Codex
///   review CX-P4-03);
/// - on an HTTP/2 connection, until the connection task records a cause or ends, or for
///   [`ABORT_HOLD`], whichever comes first (Codex review CX-F2-03). The connection task
///   releases expired reports ([`ConnState::poll_release`]).
///
/// At most `max_held` reports are held at once; the connection task's end releases the
/// rest with its cause ([`ReportsGuard`]).
#[derive(Default)]
struct HeldReports {
    polling: bool,
    /// The connection task ended: nothing is held any more.
    finished: bool,
    /// Held reports in arrival order, each with when it is released at the latest.
    held: VecDeque<(Instant, HeldReport)>,
    /// The connection task, woken to time a newly held report.
    waker: Option<Waker>,
}

impl std::fmt::Debug for HeldReports {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeldReports")
            .field("polling", &self.polling)
            .field("finished", &self.finished)
            .field("held", &self.held.len())
            .finish_non_exhaustive()
    }
}

impl HeldReports {
    /// The reports due at `now`: all of them once the cause is known.
    fn take_due(&mut self, cause_known: bool, now: Instant) -> Vec<HeldReport> {
        let mut due = Vec::new();
        while let Some((at, _)) = self.held.front() {
            if !cause_known && *at > now {
                break;
            }
            if let Some((_, report)) = self.held.pop_front() {
                due.push(report);
            }
        }
        due
    }
}

/// Why the watchdog closed a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Expired {
    HeadTimeout,
    Idle,
}

/// Why the connection task closed a connection while requests on it may still be running,
/// so their summaries report it instead of a client abort.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ClosedBy {
    /// `header_read_timeout`, `idle_timeout`, or the HTTP/2 keep-alive `PING` that the
    /// client did not acknowledge in time (hyper closes the connection).
    Timeout,
    /// The shutdown grace period ended.
    Shutdown,
}

/// One request in progress on a connection: created when its handler starts, dropped when
/// hyper is done with its response (or the handler is dropped).
#[derive(Debug)]
pub(crate) struct ActiveRequest(Arc<ConnState>);

impl Drop for ActiveRequest {
    fn drop(&mut self) {
        self.0.request_ended();
    }
}

impl ConnState {
    /// The state of a new connection, holding at most `max_held` aborted requests'
    /// reports at once ([`HeldReports`]; the HTTP/2 stream limit).
    pub fn new(max_held: usize) -> Arc<Self> {
        Arc::new(Self {
            start: Instant::now(),
            phase: AtomicU8::new(IDLE),
            phase_since_ms: AtomicU64::new(0),
            last_activity_ms: AtomicU64::new(0),
            first_read_ms: AtomicU64::new(NEVER),
            requests: Mutex::new(Requests::default()),
            h2: AtomicBool::new(false),
            preface_seen: AtomicU8::new(0),
            closed_by: AtomicU8::new(0),
            reports: Mutex::new(HeldReports::default()),
            max_held,
            tunnel: TunnelSlot::default(),
            watch: Arc::default(),
        })
    }

    /// The watch of this connection's HTTP/1.1 responses (watchdog.rs).
    pub fn watch(&self) -> &Arc<Watch> {
        &self.watch
    }

    /// Hands the tunnel of an accepted upgrade to the connection task.
    pub fn set_tunnel(&self, tunnel: Tunnel) {
        let previous = self
            .tunnel
            .0
            .lock()
            .ok()
            .and_then(|mut slot| slot.replace(tunnel));
        // Never more than one upgrade per connection; dropped outside the lock anyway.
        drop(previous);
    }

    /// The tunnel to run after the connection future completed, if any.
    pub fn take_tunnel(&self) -> Option<Tunnel> {
        self.tunnel.0.lock().ok().and_then(|mut slot| slot.take())
    }

    /// A guard that drops the stored tunnel, if any, when the connection task ends.
    pub fn tunnel_guard(self: &Arc<Self>) -> TunnelGuard {
        TunnelGuard(Arc::clone(self))
    }

    /// Runs `report` with why the connection closed: at once if that is known, otherwise
    /// held as [`HeldReports`] says.
    pub fn report_when_cause_known(&self, report: HeldReport) {
        let woken = {
            let mut reports = lock(&self.reports);
            let h2 = self.h2.load(Ordering::Relaxed);
            let hold = !reports.finished
                && self.closed_by().is_none()
                && (reports.polling || h2)
                && reports.held.len() < self.max_held;
            if hold {
                let now = Instant::now();
                let at = if h2 {
                    now.checked_add(ABORT_HOLD).unwrap_or(now)
                } else {
                    now
                };
                reports.held.push_back((at, report));
                // The connection task times it ([`Self::poll_release`]).
                reports.waker.clone()
            } else {
                drop(reports);
                report(self.closed_by());
                return;
            }
        };
        if let Some(w) = woken {
            w.wake();
        }
    }

    /// Runs the held reports that are due, and arranges to be woken when the next one is;
    /// polled by the connection task, never ready.
    pub fn poll_release(&self, cx: &mut Context<'_>, mut sleep: Pin<&mut Sleep>) {
        loop {
            let (due, cause, next) = {
                let mut reports = lock(&self.reports);
                if !reports
                    .waker
                    .as_ref()
                    .is_some_and(|w| w.will_wake(cx.waker()))
                {
                    reports.waker = Some(cx.waker().clone());
                }
                let cause = self.closed_by();
                let due = reports.take_due(cause.is_some(), Instant::now());
                (due, cause, reports.held.front().map(|(at, _)| *at))
            };
            for report in due {
                report(cause);
            }
            let Some(next) = next else {
                return;
            };
            if sleep.deadline() != next {
                sleep.as_mut().reset(next);
            }
            if sleep.as_mut().poll(cx).is_pending() {
                return;
            }
        }
    }

    /// A guard that releases the held reports, with the cause recorded, when the
    /// connection task ends; reports are no longer held after that.
    pub fn reports_guard(self: &Arc<Self>) -> ReportsGuard {
        ReportsGuard(Arc::clone(self))
    }

    /// `conn`, the connection future, polled with the reports of aborted requests held
    /// for at least the length of each poll ([`HeldReports`]): a keep-alive timeout that
    /// the poll returns is recorded before they run.
    pub fn fenced<'a, F>(&'a self, conn: Pin<&'a mut F>) -> Fenced<'a, F> {
        Fenced { state: self, conn }
    }

    /// Records why the connection task is closing the connection.
    pub fn set_closed_by(&self, why: ClosedBy) {
        let code = match why {
            ClosedBy::Timeout => 1,
            ClosedBy::Shutdown => 2,
        };
        self.closed_by.store(code, Ordering::SeqCst);
    }

    /// Why the connection task closed the connection, if it did.
    pub fn closed_by(&self) -> Option<ClosedBy> {
        match self.closed_by.load(Ordering::SeqCst) {
            1 => Some(ClosedBy::Timeout),
            2 => Some(ClosedBy::Shutdown),
            _ => None,
        }
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn on_read(&self, bytes: &[u8]) {
        let now = self.now_ms();
        self.last_activity_ms.store(now, Ordering::Relaxed);
        let _ =
            self.first_read_ms
                .compare_exchange(NEVER, now, Ordering::Relaxed, Ordering::Relaxed);
        self.detect_h2(bytes);
        if self.h2.load(Ordering::Relaxed) {
            return;
        }
        // Bytes on an idle connection start a request head. Bytes while busy are the
        // body (bounded by `body_read_timeout`) or a pipelined head; a pipelined head that
        // stalls after the response is held at most `idle_timeout`, which any client can
        // already do with an idle keep-alive connection.
        if self.phase.load(Ordering::Relaxed) == IDLE {
            self.phase_since_ms.store(now, Ordering::Relaxed);
            self.phase.store(HEAD, Ordering::Relaxed);
        }
    }

    fn detect_h2(&self, bytes: &[u8]) {
        let seen = self.preface_seen.load(Ordering::Relaxed);
        if seen > 4 {
            return;
        }
        let mut pos = usize::from(seen);
        for &b in bytes {
            if pos >= H2_PREFACE.len() {
                break;
            }
            if H2_PREFACE.get(pos) != Some(&b) {
                self.preface_seen.store(5, Ordering::Relaxed);
                return;
            }
            pos = pos.saturating_add(1);
        }
        if pos >= H2_PREFACE.len() {
            self.h2.store(true, Ordering::Relaxed);
            self.preface_seen.store(5, Ordering::Relaxed);
        } else {
            self.preface_seen
                .store(u8::try_from(pos).unwrap_or(5), Ordering::Relaxed);
        }
    }

    fn on_write(&self) {
        self.last_activity_ms
            .store(self.now_ms(), Ordering::Relaxed);
    }

    /// A request head has been parsed: the request is open until the guard drops.
    pub fn request_started(self: &Arc<Self>) -> ActiveRequest {
        self.phase.store(BUSY, Ordering::Relaxed);
        self.request_opened();
        ActiveRequest(Arc::clone(self))
    }

    fn request_opened(&self) {
        let mut r = lock(&self.requests);
        r.open = r.open.saturating_add(1);
        r.any = true;
    }

    /// The response has been written (its body dropped by hyper), or the handler dropped.
    fn request_ended(&self) {
        self.phase.store(IDLE, Ordering::Relaxed);
        self.request_ended_at(self.now_ms());
    }

    /// The last request to end restarts the quiet period in the same step, so a
    /// connection always gets a full `idle_timeout` after its last request.
    fn request_ended_at(&self, now: u64) {
        let mut r = lock(&self.requests);
        if let Some(open) = r.open.checked_sub(1) {
            r.open = open;
            if open == 0 {
                r.quiet_since_ms = now;
            }
        }
    }

    /// Waits until a limit is exceeded.
    pub async fn expired(&self, head_timeout: Duration, idle_timeout: Duration) -> Expired {
        let tick = head_timeout
            .min(idle_timeout)
            .checked_div(4)
            .unwrap_or(Duration::from_millis(50))
            .max(Duration::from_millis(5));
        loop {
            tokio::time::sleep(tick).await;
            if let Some(e) = self.check_at(self.now_ms(), head_timeout, idle_timeout) {
                return e;
            }
        }
    }

    /// The limit exceeded at `now` (milliseconds since the connection started), if any.
    fn check_at(
        &self,
        now: u64,
        head_timeout: Duration,
        idle_timeout: Duration,
    ) -> Option<Expired> {
        let head_ms = u64::try_from(head_timeout.as_millis()).unwrap_or(u64::MAX);
        let idle_ms = u64::try_from(idle_timeout.as_millis()).unwrap_or(u64::MAX);
        let since = |at: &AtomicU64| now.saturating_sub(at.load(Ordering::Relaxed));
        if since(&self.last_activity_ms) >= idle_ms {
            return Some(Expired::Idle);
        }
        if !self.h2.load(Ordering::Relaxed) {
            let head = self.phase.load(Ordering::Relaxed) == HEAD;
            return (head && since(&self.phase_since_ms) >= head_ms)
                .then_some(Expired::HeadTimeout);
        }
        let (open, any, quiet_since) = {
            let r = lock(&self.requests);
            (r.open, r.any, r.quiet_since_ms)
        };
        if open > 0 {
            return None;
        }
        if !any {
            // The preface, `SETTINGS` and the first request's header block.
            let first = self.first_read_ms.load(Ordering::Relaxed);
            return (first != NEVER && now.saturating_sub(first) >= head_ms)
                .then_some(Expired::HeadTimeout);
        }
        (now.saturating_sub(quiet_since) >= idle_ms).then_some(Expired::Idle)
    }
}

/// Locks `m`, also after a panic elsewhere: every critical section in this crate leaves
/// its data consistent.
pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The connection future polled through [`ConnState::fenced`].
pub(crate) struct Fenced<'a, F> {
    state: &'a ConnState,
    conn: Pin<&'a mut F>,
}

impl<F> Future for Fenced<'_, F>
where
    F: Future<Output = Result<(), BoxError>>,
{
    type Output = F::Output;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let state = self.state;
        let held = HoldReports::new(state);
        let res = self.conn.as_mut().poll(cx);
        if let Poll::Ready(Err(e)) = &res
            && e.downcast_ref::<hyper::Error>()
                .is_some_and(hyper::Error::is_timeout)
        {
            // hyper's HTTP/2 keep-alive: the client did not acknowledge a `PING` in time.
            state.set_closed_by(ClosedBy::Timeout);
        }
        drop(held);
        res
    }
}

/// Holds the reports of aborted requests while it lives; when dropped (also when the poll
/// panics), runs those that are due: all once the cause is known, otherwise those not
/// held for an HTTP/2 connection ([`HeldReports`]).
struct HoldReports<'a>(&'a ConnState);

impl<'a> HoldReports<'a> {
    fn new(state: &'a ConnState) -> Self {
        lock(&state.reports).polling = true;
        Self(state)
    }
}

impl Drop for HoldReports<'_> {
    fn drop(&mut self) {
        let (due, cause) = {
            let mut reports = lock(&self.0.reports);
            reports.polling = false;
            let cause = self.0.closed_by();
            (reports.take_due(cause.is_some(), Instant::now()), cause)
        };
        for report in due {
            report(cause);
        }
    }
}

/// Releases the held reports with the recorded cause when the connection task ends,
/// however it ends; reports of requests that end later (HTTP/2 streams finishing after
/// the connection) then run at once.
#[derive(Debug)]
pub(crate) struct ReportsGuard(Arc<ConnState>);

impl Drop for ReportsGuard {
    fn drop(&mut self) {
        let (held, cause) = {
            let mut reports = lock(&self.0.reports);
            reports.finished = true;
            (std::mem::take(&mut reports.held), self.0.closed_by())
        };
        for (_, report) in held {
            report(cause);
        }
    }
}

/// Drops the tunnel left in its connection's slot when the connection task ends, however
/// it ends (watchdog, shutdown, abort): hyper never handed the socket over, so the tunnel
/// will never run. Dropping it releases its upgrade slot and the upstream connection and
/// reports its request with the recorded [`ClosedBy`] (Codex review CX-P4-01).
#[derive(Debug)]
pub(crate) struct TunnelGuard(Arc<ConnState>);

impl Drop for TunnelGuard {
    fn drop(&mut self) {
        drop(self.0.take_tunnel());
    }
}

/// The client socket, recording activity in a [`ConnState`].
pub(crate) struct WatchedIo<T> {
    inner: T,
    state: Arc<ConnState>,
    frames: crate::frame_limit::FrameLimit,
}

impl<T> WatchedIo<T> {
    pub fn new(
        inner: T,
        state: Arc<ConnState>,
        budget: Arc<crate::frame_limit::FrameBudget>,
    ) -> Self {
        Self {
            inner,
            state,
            frames: crate::frame_limit::FrameLimit::new(budget),
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for WatchedIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = res
            && let Some(new) = buf.filled().get(before..)
            && !new.is_empty()
        {
            if !self.frames.admit(new, Instant::now()) {
                return Poll::Ready(Err(io::Error::other("HTTP/2 control frame rate exceeded")));
            }
            self.state.on_read(new);
        }
        res
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for WatchedIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = res
            && n > 0
        {
            self.frames.wrote(n);
            self.state.on_write();
        }
        res
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(n)) = res
            && n > 0
        {
            self.frames.wrote(n);
            self.state.on_write();
        }
        res
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preface_detection() {
        let s = ConnState::new(8);
        s.on_read(b"PR");
        assert!(!s.h2.load(Ordering::Relaxed));
        s.on_read(b"I * HTTP/2.0");
        assert!(s.h2.load(Ordering::Relaxed));

        let s = ConnState::new(8);
        s.on_read(b"GET / HTTP/1.1\r\n");
        assert!(!s.h2.load(Ordering::Relaxed));
        assert_eq!(s.phase.load(Ordering::Relaxed), HEAD);
        let active = s.request_started();
        s.on_read(b"body bytes");
        assert_eq!(s.phase.load(Ordering::Relaxed), BUSY);
        drop(active);
        assert_eq!(s.phase.load(Ordering::Relaxed), IDLE);
    }

    /// HTTP/2: the first request must start within the head timeout of the first byte;
    /// afterwards, a connection without an open request is idle whatever bytes flow.
    #[test]
    fn h2_rules() {
        let head = Duration::from_secs(10);
        let idle = Duration::from_secs(60);
        let s = ConnState::new(8);
        // No byte yet: only `idle_timeout` applies.
        assert_eq!(s.check_at(30_000, head, idle), None);
        s.on_read(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        let first = s.first_read_ms.load(Ordering::Relaxed);
        assert_eq!(s.check_at(first + 9_999, head, idle), None);
        assert_eq!(
            s.check_at(first + 10_000, head, idle),
            Some(Expired::HeadTimeout)
        );
        let a = s.request_started();
        let b = s.request_started();
        // Open requests: only bytes count.
        assert_eq!(s.check_at(first + 59_000, head, idle), None);
        drop(a);
        assert_eq!(s.check_at(first + 59_000, head, idle), None);
        drop(b);
        assert_eq!(lock(&s.requests).open, 0);
        let quiet = lock(&s.requests).quiet_since_ms;
        // Bytes keep flowing (a PING every second), yet no request is open: idle.
        for t in [30_000, 59_000, 60_000] {
            s.last_activity_ms.store(quiet + t, Ordering::Relaxed);
            let expected = (t >= 60_000).then_some(Expired::Idle);
            assert_eq!(s.check_at(quiet + t, head, idle), expected, "{t}");
        }
    }

    #[test]
    fn h1_head_rule() {
        let head = Duration::from_secs(10);
        let idle = Duration::from_secs(60);
        let s = ConnState::new(8);
        s.on_read(b"GET / HT");
        let at = s.phase_since_ms.load(Ordering::Relaxed);
        s.last_activity_ms.store(at + 9_000, Ordering::Relaxed);
        assert_eq!(s.check_at(at + 9_999, head, idle), None);
        assert_eq!(
            s.check_at(at + 10_000, head, idle),
            Some(Expired::HeadTimeout)
        );
        let _active = s.request_started();
        assert_eq!(s.check_at(at + 10_000, head, idle), None);
    }

    #[test]
    fn closed_by() {
        let s = ConnState::new(8);
        assert_eq!(s.closed_by(), None);
        s.set_closed_by(ClosedBy::Shutdown);
        assert_eq!(s.closed_by(), Some(ClosedBy::Shutdown));
    }

    /// An HTTP/2 request that outlives `idle_timeout` (its bytes keep the connection
    /// active): when it ends, the connection gets a full `idle_timeout` from that moment.
    #[test]
    fn last_request_end_restarts_the_quiet_period() {
        let head = Duration::from_secs(10);
        let idle = Duration::from_secs(60);
        let s = ConnState::new(8);
        s.on_read(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        s.request_opened();
        // Ten minutes later, with bytes until now, the request ends.
        let end = 600_000;
        s.last_activity_ms.store(end, Ordering::Relaxed);
        assert_eq!(s.check_at(end, head, idle), None);
        s.request_ended_at(end);
        assert_eq!(s.check_at(end, head, idle), None);
        s.last_activity_ms.store(end + 59_999, Ordering::Relaxed);
        assert_eq!(s.check_at(end + 59_999, head, idle), None);
        assert_eq!(s.check_at(end + 60_000, head, idle), Some(Expired::Idle));
    }

    /// CX-P2-01: the watchdog, running concurrently with the end of a long request, never
    /// sees the request gone with the quiet period from before it.
    #[test]
    fn watchdog_never_sees_a_half_ended_request() {
        let head = Duration::from_secs(10);
        let idle = Duration::from_secs(60);
        let s = ConnState::new(8);
        s.on_read(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        // The check runs at `now`; the previous quiet period started at 0, long expired.
        let now = 600_000;
        s.last_activity_ms.store(now, Ordering::Relaxed);
        s.request_opened();
        s.request_ended_at(now);
        let done = AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                for _ in 0..200_000 {
                    s.request_opened();
                    lock(&s.requests).quiet_since_ms = 0;
                    s.request_ended_at(now);
                }
                done.store(true, Ordering::SeqCst);
            });
            let mut checks = 0u64;
            while !done.load(Ordering::SeqCst) {
                assert_eq!(s.check_at(now, head, idle), None, "after {checks} checks");
                checks += 1;
            }
        });
    }

    /// CX-P4-03: a request that ends while the connection future is being polled is
    /// reported when the poll returns, with the cause recorded during the poll; outside a
    /// poll it is reported at once.
    #[tokio::test]
    async fn reports_held_for_the_length_of_a_poll() {
        let s = ConnState::new(8);
        let seen: Arc<Mutex<Vec<Option<ClosedBy>>>> = Arc::default();
        let record = |seen: &Arc<Mutex<Vec<Option<ClosedBy>>>>| -> HeldReport {
            let seen = Arc::clone(seen);
            Box::new(move |cause| seen.lock().unwrap().push(cause))
        };
        s.report_when_cause_known(record(&seen));
        assert_eq!(*seen.lock().unwrap(), [None]);

        let conn = std::future::poll_fn(|_| {
            // A stream aborted by the connection closing, then the cause.
            s.report_when_cause_known(record(&seen));
            assert_eq!(seen.lock().unwrap().len(), 1, "held during the poll");
            s.set_closed_by(ClosedBy::Timeout);
            Poll::Ready(Ok::<(), BoxError>(()))
        });
        let mut conn = std::pin::pin!(conn);
        s.fenced(conn.as_mut()).await.unwrap();
        assert_eq!(*seen.lock().unwrap(), [None, Some(ClosedBy::Timeout)]);
    }

    type Seen = Arc<Mutex<Vec<Option<ClosedBy>>>>;

    fn record(seen: &Seen) -> HeldReport {
        let seen = Arc::clone(seen);
        Box::new(move |cause| seen.lock().unwrap().push(cause))
    }

    fn h2_state(max_held: usize) -> Arc<ConnState> {
        let s = ConnState::new(max_held);
        s.on_read(H2_PREFACE);
        assert!(s.h2.load(Ordering::Relaxed));
        s
    }

    /// CX-F2-03: hyper's keep-alive timeout ends the streams in one poll of the connection
    /// future and returns the timeout in a later one (its `GOAWAY` waited for a full
    /// socket); a stream task reporting in between waits for the cause.
    #[tokio::test]
    async fn h2_reports_wait_for_a_cause_returned_by_a_later_poll() {
        let s = h2_state(8);
        let seen: Seen = Arc::default();
        let mut polls = 0;
        let conn = std::future::poll_fn(|cx| {
            polls += 1;
            if polls == 1 {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            s.set_closed_by(ClosedBy::Timeout);
            Poll::Ready(Ok::<(), BoxError>(()))
        });
        let mut conn = std::pin::pin!(conn);
        let mut fenced = std::pin::pin!(s.fenced(conn.as_mut()));
        let first = std::future::poll_fn(|cx| Poll::Ready(fenced.as_mut().poll(cx))).await;
        assert!(first.is_pending());
        // A stream task, between two polls of the connection future.
        s.report_when_cause_known(record(&seen));
        assert!(seen.lock().unwrap().is_empty(), "held");
        fenced.await.unwrap();
        assert_eq!(*seen.lock().unwrap(), [Some(ClosedBy::Timeout)]);
    }

    /// A held report whose cause never comes runs after [`ABORT_HOLD`] as a client abort,
    /// released by the connection task.
    #[tokio::test]
    async fn h2_reports_released_after_the_hold() {
        let s = h2_state(8);
        let seen: Seen = Arc::default();
        let start = Instant::now();
        s.report_when_cause_known(record(&seen));
        let conn_task = {
            let s = Arc::clone(&s);
            tokio::spawn(async move {
                let mut release = std::pin::pin!(tokio::time::sleep(Duration::ZERO));
                std::future::poll_fn(|cx| {
                    s.poll_release(cx, release.as_mut());
                    Poll::<()>::Pending
                })
                .await;
            })
        };
        while seen.lock().unwrap().is_empty() {
            assert!(start.elapsed() < ABORT_HOLD * 3, "never released");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(start.elapsed() >= ABORT_HOLD, "{:?}", start.elapsed());
        assert_eq!(*seen.lock().unwrap(), [None]);
        conn_task.abort();
    }

    /// At most `max_held` reports wait; the connection task's end releases them with the
    /// cause, and later reports run at once.
    #[test]
    fn held_reports_bounded_and_released_at_the_end() {
        let s = h2_state(1);
        let guard = s.reports_guard();
        let seen: Seen = Arc::default();
        s.report_when_cause_known(record(&seen));
        assert!(seen.lock().unwrap().is_empty(), "held");
        s.report_when_cause_known(record(&seen));
        assert_eq!(*seen.lock().unwrap(), [None], "over the bound: at once");
        s.set_closed_by(ClosedBy::Shutdown);
        drop(guard);
        assert_eq!(*seen.lock().unwrap(), [None, Some(ClosedBy::Shutdown)]);
        let late: Seen = Arc::default();
        let s2 = h2_state(8);
        drop(s2.reports_guard());
        s2.report_when_cause_known(record(&late));
        assert_eq!(*late.lock().unwrap(), [None], "after the end: at once");
    }

    /// CX-P4-01: a tunnel still in its slot when the connection task ends is dropped.
    #[test]
    fn tunnel_guard_drops_a_stored_tunnel() {
        struct Flag(Arc<AtomicBool>);
        impl Drop for Flag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let dropped = Arc::new(AtomicBool::new(false));
        let s = ConnState::new(8);
        let guard = s.tunnel_guard();
        let flag = Flag(Arc::clone(&dropped));
        s.set_tunnel(Box::pin(async move {
            let _flag = flag;
        }));
        assert!(!dropped.load(Ordering::SeqCst));
        drop(guard);
        assert!(dropped.load(Ordering::SeqCst));
        assert!(s.take_tunnel().is_none());
    }
}
