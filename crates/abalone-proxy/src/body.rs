//! Body wrappers: request body limits (`max_body`, `body_read_timeout`) and response body
//! bounds: `request_timeout`, and for streaming responses `limits.idle_timeout` between
//! frames and the long-lived close (session re-checks, `stream_max_duration`, shutdown).
//!
//! A wrapper that gives up returns an error frame: hyper then aborts the stream (HTTP/1.1
//! closes the connection, HTTP/2 sends `RST_STREAM`). Wrappers forward `size_hint` and
//! `is_end_stream` so `Content-Length` survives (spike finding 6).
//!
//! A response's [`Bound`] is shared with the watch of the task that sends it
//! (watchdog.rs), which ends the response when the bound fires also while hyper does not
//! poll the body (Codex reviews CX-F2-01, CX-FN-02). The request goes with it, also while
//! hyper does not poll the request body: the client's body is released at once, and the
//! task forwarding it upstream is dropped (Codex review CX-F3-01; upstream.rs).

use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::Bytes;
use http::HeaderMap;
use http_body::{Body, Frame, SizeHint};
use http_body_util::{BodyExt, Empty, Full};
use tokio::time::{Instant, Sleep};

use crate::conn::lock;
use crate::observe::{CloseReason, Completion};
use crate::upstream::{BoxError, ProxyBody};

pub(crate) fn empty() -> ProxyBody {
    Empty::<Bytes>::new()
        .map_err(|e: Infallible| -> BoxError { match e {} })
        .boxed_unsync()
}

pub(crate) fn full(b: Bytes) -> ProxyBody {
    Full::new(b)
        .map_err(|e: Infallible| -> BoxError { match e {} })
        .boxed_unsync()
}

/// Why a body was cut.
#[derive(Debug, thiserror::Error)]
pub(crate) enum BodyCut {
    #[error("request body over max_body")]
    TooLarge,
    #[error("request body read timeout")]
    ReadTimeout,
    /// The response ended early: `request_timeout` (`MaxDuration`), `limits.idle_timeout`
    /// between the frames of a streaming response (`Idle`), or the long-lived close
    /// (re-check, `stream_max_duration`, shutdown). The request body, if still being
    /// read, ends with it.
    #[error("response ended")]
    Closed(CloseReason),
}

impl BodyCut {
    /// The request's completion when its body is cut this way.
    pub(crate) const fn completion(&self) -> Completion {
        match self {
            Self::TooLarge => Completion::TooLarge,
            Self::ReadTimeout => Completion::Timeout,
            Self::Closed(reason) => reason.completion(),
        }
    }
}

const fn reason_code(reason: CloseReason) -> u8 {
    match reason {
        CloseReason::Recheck => 1,
        CloseReason::MaxDuration => 2,
        CloseReason::Idle => 3,
        CloseReason::Peer => 4,
        CloseReason::Shutdown => 5,
    }
}

const fn reason_of(code: u8) -> Option<CloseReason> {
    match code {
        1 => Some(CloseReason::Recheck),
        2 => Some(CloseReason::MaxDuration),
        3 => Some(CloseReason::Idle),
        4 => Some(CloseReason::Peer),
        5 => Some(CloseReason::Shutdown),
        _ => None,
    }
}

/// The client's request body while it is forwarded, shared by the [`RequestBody`] that
/// reads it and the [`RequestProgress`] that releases it when the response's bound ends
/// the request.
type Upload<B> = Mutex<Option<B>>;

/// A request body slot that can be emptied without knowing the body's type.
trait Release: Send + Sync {
    /// Drops the body, if it is still there.
    fn release(&self);
}

impl<B: Send> Release for Upload<B> {
    fn release(&self) {
        let body = lock(self).take();
        // Dropped outside the lock.
        drop(body);
    }
}

/// What the client's request body did, and whether the response's [`Bound`] ended the
/// request, shared with the request's summary.
#[derive(Default)]
pub(crate) struct RequestProgress {
    /// Body bytes read from the client.
    bytes: AtomicU64,
    /// 0, or the limit the body broke: 1 `max_body`, 2 `body_read_timeout`.
    cut: AtomicU8,
    /// 0, or why the response's bound ended the request ([`reason_code`]).
    ended: AtomicU8,
    /// The task reading the request body, woken when the request is ended.
    reader: Mutex<Option<Waker>>,
    /// The client's request body while a [`RequestBody`] forwards it.
    upload: Mutex<Option<Weak<dyn Release>>>,
    /// The upstream client's task sending the request body (upstream.rs), woken when the
    /// request is ended so that it drops itself.
    upload_task: Mutex<Option<Waker>>,
}

impl std::fmt::Debug for RequestProgress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequestProgress")
            .field("bytes", &self.bytes())
            .field("cut", &self.cut())
            .field("ended", &self.response_ended())
            .finish_non_exhaustive()
    }
}

impl RequestProgress {
    /// The response's bound ended the request (or a re-check did before the response
    /// head): records why, for the summary, and ends the request body if it is still
    /// being read, so the upstream request goes too.
    ///
    /// hyper may not be polling the request body then: its HTTP/2 client holds a chunk
    /// already read, and the body, while it waits for an upstream that withholds upload
    /// capacity (Codex review CX-F3-01). So the client's body is released here, which
    /// resets the client's stream once the response's is gone too, and a [`RequestBody`]
    /// polled later ends with an error; and the upstream client's task sending it is
    /// woken to drop itself, which resets the upstream stream with the chunk it held.
    pub fn end_response(&self, reason: CloseReason) {
        let _ =
            self.ended
                .compare_exchange(0, reason_code(reason), Ordering::SeqCst, Ordering::SeqCst);
        self.release_upload();
        let reader = lock(&self.reader).take();
        if let Some(w) = reader {
            w.wake();
        }
        let task = lock(&self.upload_task).take();
        if let Some(w) = task {
            w.wake();
        }
    }

    /// Why the response's bound ended the request, if it did.
    pub fn response_ended(&self) -> Option<CloseReason> {
        reason_of(self.ended.load(Ordering::SeqCst))
    }

    /// `Ready` once the response's bound has ended the request; the caller is woken then.
    /// Polled by the upstream client's task that sends the request body (upstream.rs).
    pub fn poll_ended(&self, cx: &mut Context<'_>) -> Poll<()> {
        if self.response_ended().is_some() {
            return Poll::Ready(());
        }
        {
            let mut task = lock(&self.upload_task);
            if !task.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
                *task = Some(cx.waker().clone());
            }
        }
        // Checked again after registering, so an end recorded in between is not missed.
        if self.response_ended().is_some() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }

    /// Holds the client's request body for [`Self::end_response`]; released at once if
    /// the request has already ended.
    fn hold_upload(&self, upload: Weak<dyn Release>) {
        *lock(&self.upload) = Some(upload);
        if self.response_ended().is_some() {
            self.release_upload();
        }
    }

    fn release_upload(&self) {
        let upload = lock(&self.upload).take().and_then(|u| u.upgrade());
        if let Some(u) = upload {
            u.release();
        }
    }

    fn wake_reader_on_end(&self, waker: &Waker) {
        let mut reader = lock(&self.reader);
        if !reader.as_ref().is_some_and(|w| w.will_wake(waker)) {
            *reader = Some(waker.clone());
        }
    }

    pub fn add_bytes(&self, n: u64) {
        // An explicit CAS loop preserves the Rust 1.97 minimum: fetch_update is
        // deprecated in 1.100, while its replacement is unavailable on 1.97.
        let mut observed = self.bytes.load(Ordering::Relaxed);
        while let Err(current) = self.bytes.compare_exchange_weak(
            observed,
            observed.saturating_add(n),
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            observed = current;
        }
    }

    pub fn bytes(&self) -> u64 {
        self.bytes.load(Ordering::Relaxed)
    }

    fn set_cut(&self, cut: &BodyCut) {
        let code = match cut {
            BodyCut::TooLarge => 1,
            _ => 2,
        };
        self.cut.store(code, Ordering::SeqCst);
    }

    /// The limit the request body broke, as the request's completion.
    pub fn cut(&self) -> Option<Completion> {
        match self.cut.load(Ordering::SeqCst) {
            1 => Some(Completion::TooLarge),
            2 => Some(Completion::Timeout),
            _ => None,
        }
    }
}

/// What a body does with its trailers: `None` drops them, `Some` runs header hygiene on
/// them (routing.md §6.2 step 2a, §6.3 step 5). Trailers left empty are dropped.
pub(crate) type TrailerFilter = Option<Box<dyn Fn(&mut HeaderMap) + Send + Sync>>;

/// Applies `filter` to a trailers frame; `None` when the frame must not be forwarded.
/// Other frames pass unchanged.
fn filter_trailers(frame: Frame<Bytes>, filter: &TrailerFilter) -> Option<Frame<Bytes>> {
    match frame.into_trailers() {
        Ok(mut trailers) => {
            let f = filter.as_ref()?;
            f(&mut trailers);
            (!trailers.is_empty()).then(|| Frame::trailers(trailers))
        }
        Err(frame) => Some(frame),
    }
}

/// The client's request body on its way upstream.
pub(crate) struct RequestBody<B> {
    /// The client's body, emptied when the response's bound ends the request
    /// ([`RequestProgress::end_response`]), whether or not hyper polls this body then.
    inner: Arc<Upload<B>>,
    trailers: TrailerFilter,
    remaining: u64,
    read_timeout: Duration,
    sleep: Pin<Box<Sleep>>,
    /// Counts the bytes read and records a broken limit, so the handler resets the client
    /// stream instead of answering 502, and the summary says why.
    progress: Arc<RequestProgress>,
    done: bool,
}

impl<B: Send + 'static> RequestBody<B> {
    pub fn new(
        inner: B,
        max: u64,
        read_timeout: Duration,
        progress: Arc<RequestProgress>,
        trailers: TrailerFilter,
    ) -> Self {
        let inner = Arc::new(Mutex::new(Some(inner)));
        let weak: Weak<Upload<B>> = Arc::downgrade(&inner);
        progress.hold_upload(weak);
        Self {
            inner,
            trailers,
            remaining: max,
            read_timeout,
            sleep: Box::pin(tokio::time::sleep(read_timeout)),
            progress,
            done: false,
        }
    }
}

impl<B> RequestBody<B> {
    fn fail(&mut self, cut: BodyCut) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        self.progress.set_cut(&cut);
        self.done = true;
        Poll::Ready(Some(Err(Box::new(cut))))
    }

    /// The response ended the request: the body ends too, without a limit of its own to
    /// report.
    fn ended(&mut self, reason: CloseReason) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        self.done = true;
        Poll::Ready(Some(Err(Box::new(BodyCut::Closed(reason)))))
    }
}

impl<B> Body for RequestBody<B>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: Into<BoxError>,
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        if self.done {
            return Poll::Ready(None);
        }
        if let Some(reason) = self.progress.response_ended() {
            return self.ended(reason);
        }
        // hyper's HTTP/2 client polls a body once in its connection task, then spawns the
        // task that sends the rest of it: that task is the one to drop when the response's
        // bound ends the request (upstream.rs, CX-F3-01).
        crate::upstream::upload_polled(&self.progress);
        let polled = lock(&self.inner)
            .as_mut()
            .map(|inner| Pin::new(inner).poll_frame(cx));
        let Some(polled) = polled else {
            // Released by `end_response`, which records why first.
            let reason = self.progress.response_ended().unwrap_or(CloseReason::Peer);
            return self.ended(reason);
        };
        match polled {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    let n = u64::try_from(data.len()).unwrap_or(u64::MAX);
                    // Read from the client, also when it breaks the limit (audit-events.md
                    // §7, `request_bytes`).
                    self.progress.add_bytes(n);
                    match self.remaining.checked_sub(n) {
                        Some(left) => self.remaining = left,
                        None => return self.fail(BodyCut::TooLarge),
                    }
                }
                let deadline = Instant::now().checked_add(self.read_timeout);
                if let Some(deadline) = deadline {
                    self.sleep.as_mut().reset(deadline);
                }
                match filter_trailers(frame, &self.trailers) {
                    Some(frame) => Poll::Ready(Some(Ok(frame))),
                    // Trailers end the body.
                    None => {
                        self.done = true;
                        Poll::Ready(None)
                    }
                }
            }
            Poll::Ready(Some(Err(e))) => {
                self.done = true;
                Poll::Ready(Some(Err(e.into())))
            }
            Poll::Ready(None) => {
                self.done = true;
                Poll::Ready(None)
            }
            Poll::Pending => {
                if self.sleep.as_mut().poll(cx).is_ready() {
                    return self.fail(BodyCut::ReadTimeout);
                }
                // Woken if the response ends the request meanwhile; checked again after
                // registering, so an end recorded in between is not missed.
                self.progress.wake_reader_on_end(cx.waker());
                if let Some(reason) = self.progress.response_ended() {
                    return self.ended(reason);
                }
                Poll::Pending
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        // A released body is not at its end: hyper must poll it and get the error, not
        // end the upstream request as if the body were complete.
        self.done
            || lock(&self.inner)
                .as_ref()
                .is_some_and(http_body::Body::is_end_stream)
    }

    fn size_hint(&self) -> SizeHint {
        lock(&self.inner)
            .as_ref()
            .map_or_else(SizeHint::default, http_body::Body::size_hint)
    }
}

/// A request body that counts its data as each frame is read from the client, so a body
/// that is then refused or cut short still reports what was read (audit-events.md §7,
/// `request_bytes`). For bodies Abalone reads itself (its endpoints).
pub(crate) struct Counted<B> {
    inner: B,
    progress: Arc<RequestProgress>,
}

impl<B> Counted<B> {
    pub fn new(inner: B, progress: Arc<RequestProgress>) -> Self {
        Self { inner, progress }
    }
}

impl<B> Body for Counted<B>
where
    B: Body<Data = Bytes> + Unpin,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, B::Error>>> {
        let res = Pin::new(&mut self.inner).poll_frame(cx);
        if let Poll::Ready(Some(Ok(frame))) = &res
            && let Some(data) = frame.data_ref()
        {
            self.progress
                .add_bytes(u64::try_from(data.len()).unwrap_or(u64::MAX));
        }
        res
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// A future that completes when a long-lived stream must close, with the reason.
pub(crate) type CloseSignal = Pin<Box<dyn Future<Output = CloseReason> + Send>>;

/// When a response must end, whether or not its body is being polled: shared by the body
/// and the watch of the task that sends the response (watchdog.rs). Both poll it from that
/// one task, so its timers wake that task whichever polled last.
pub(crate) struct Bound {
    state: Mutex<BoundState>,
    /// Told when the bound fires: the summary reports why, the request body ends.
    progress: Arc<RequestProgress>,
}

enum BoundState {
    /// Non-streaming: the whole response by `request_timeout`.
    Deadline {
        at: Instant,
        sleep: Pin<Box<Sleep>>,
    },
    /// Streaming: re-check that closes, `stream_max_duration` or shutdown.
    Close(CloseSignal),
    Fired(CloseReason),
}

impl std::fmt::Debug for Bound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bound")
            .field("fired", &self.fired())
            .finish_non_exhaustive()
    }
}

impl Bound {
    /// A non-streaming response, ended at `at` (`request_timeout`).
    pub fn deadline(at: Instant, progress: Arc<RequestProgress>) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(BoundState::Deadline {
                at,
                sleep: Box::pin(tokio::time::sleep_until(at)),
            }),
            progress,
        })
    }

    /// A long-lived response, ended when `close` completes.
    pub fn close(close: CloseSignal, progress: Arc<RequestProgress>) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(BoundState::Close(close)),
            progress,
        })
    }

    /// `Ready` with the reason once the bound has fired.
    pub fn poll_end(&self, cx: &mut Context<'_>) -> Poll<CloseReason> {
        let mut state = lock(&self.state);
        let reason = match &mut *state {
            BoundState::Fired(reason) => return Poll::Ready(*reason),
            BoundState::Deadline { sleep, .. } => {
                std::task::ready!(sleep.as_mut().poll(cx));
                CloseReason::MaxDuration
            }
            BoundState::Close(close) => std::task::ready!(close.as_mut().poll(cx)),
        };
        let previous = std::mem::replace(&mut *state, BoundState::Fired(reason));
        drop(state);
        // The close signal (a re-check in flight) is dropped outside the lock.
        drop(previous);
        self.progress.end_response(reason);
        Poll::Ready(reason)
    }

    /// Whether the deadline has passed, read from the clock: a body whose frames are
    /// always ready is forwarded without ever waiting on the deadline's timer, so each
    /// frame is checked against it (Codex review CX-FN-02).
    pub fn expired_now(&self) -> Option<CloseReason> {
        let mut state = lock(&self.state);
        match &*state {
            BoundState::Fired(reason) => return Some(*reason),
            BoundState::Deadline { at, .. } if Instant::now() >= *at => {}
            BoundState::Deadline { .. } | BoundState::Close(_) => return None,
        }
        let reason = CloseReason::MaxDuration;
        let previous = std::mem::replace(&mut *state, BoundState::Fired(reason));
        drop(state);
        drop(previous);
        self.progress.end_response(reason);
        Some(reason)
    }

    /// Why the bound fired, if it did.
    pub fn fired(&self) -> Option<CloseReason> {
        match &*lock(&self.state) {
            BoundState::Fired(reason) => Some(*reason),
            BoundState::Deadline { .. } | BoundState::Close(_) => None,
        }
    }
}

/// Called once with the reason when the body ends (or when it is dropped early: the
/// bound's reason if it fired, otherwise `Peer`).
pub(crate) type OnEnd = Box<dyn FnOnce(CloseReason) + Send>;

/// The upstream's response body on its way to the client.
pub(crate) struct ResponseBody<B> {
    inner: B,
    trailers: TrailerFilter,
    bound: Arc<Bound>,
    /// Streaming responses: at most `limits.idle_timeout` between upstream frames.
    idle: Option<(Duration, Pin<Box<Sleep>>)>,
    on_end: Option<OnEnd>,
    done: bool,
}

impl<B> ResponseBody<B> {
    pub fn new(
        inner: B,
        bound: Arc<Bound>,
        idle: Option<Duration>,
        on_end: Option<OnEnd>,
        trailers: TrailerFilter,
    ) -> Self {
        let idle = idle.map(|d| {
            let at = Instant::now().checked_add(d).unwrap_or_else(Instant::now);
            (d, Box::pin(tokio::time::sleep_until(at)))
        });
        Self {
            inner,
            trailers,
            bound,
            idle,
            on_end,
            done: false,
        }
    }

    fn finish(&mut self, reason: CloseReason) {
        self.done = true;
        if let Some(f) = self.on_end.take() {
            f(reason);
        }
    }

    /// Ends the body early with an error frame: hyper aborts the stream.
    fn cut(&mut self, reason: CloseReason) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        self.finish(reason);
        Poll::Ready(Some(Err(Box::new(BodyCut::Closed(reason)))))
    }
}

impl<B> Drop for ResponseBody<B> {
    fn drop(&mut self) {
        if let Some(f) = self.on_end.take() {
            // Dropped by the watch (watchdog.rs) after the bound fired, or by hyper.
            f(self.bound.fired().unwrap_or(CloseReason::Peer));
        }
    }
}

impl<B> Body for ResponseBody<B>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: Into<BoxError>,
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        if self.done {
            return Poll::Ready(None);
        }
        if let Poll::Ready(reason) = self.bound.poll_end(cx) {
            return self.cut(reason);
        }
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(reason) = self.bound.expired_now() {
                    return self.cut(reason);
                }
                if let Some((idle, sleep)) = &mut self.idle
                    && let Some(at) = Instant::now().checked_add(*idle)
                {
                    sleep.as_mut().reset(at);
                }
                match filter_trailers(frame, &self.trailers) {
                    Some(frame) => Poll::Ready(Some(Ok(frame))),
                    None => {
                        self.finish(CloseReason::Peer);
                        Poll::Ready(None)
                    }
                }
            }
            Poll::Ready(Some(Err(e))) => {
                // The upstream may fail because the bound ended the request body it was
                // reading.
                let reason = self.bound.fired().unwrap_or(CloseReason::Peer);
                self.finish(reason);
                Poll::Ready(Some(Err(e.into())))
            }
            Poll::Ready(None) => {
                self.finish(CloseReason::Peer);
                Poll::Ready(None)
            }
            Poll::Pending => {
                if let Some((_, sleep)) = &mut self.idle
                    && sleep.as_mut().poll(cx).is_ready()
                {
                    return self.cut(CloseReason::Idle);
                }
                Poll::Pending
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.done || self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_counter_is_atomic_and_saturates() {
        let progress = RequestProgress::default();
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for _ in 0..10_000 {
                        progress.add_bytes(1);
                    }
                });
            }
        });
        assert_eq!(progress.bytes(), 40_000);
        progress.add_bytes(u64::MAX);
        assert_eq!(progress.bytes(), u64::MAX);
        progress.add_bytes(1);
        assert_eq!(progress.bytes(), u64::MAX);
    }

    /// A body whose frames are always ready.
    struct Ready;

    impl Body for Ready {
        type Data = Bytes;
        type Error = Infallible;

        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
            Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"x")))))
        }
    }

    async fn poll_once<B: Body + Unpin>(
        b: &mut B,
    ) -> Poll<Option<Result<Frame<B::Data>, B::Error>>> {
        std::future::poll_fn(|cx| Poll::Ready(Pin::new(&mut *b).poll_frame(cx))).await
    }

    /// CX-FN-02: a body whose frames are always ready is never forwarded past its
    /// deadline, even before the deadline's timer has fired (here the runtime's timer
    /// cannot run: the thread sleeps past the deadline between two polls of one task).
    #[tokio::test(flavor = "current_thread")]
    async fn ready_frames_stop_at_the_deadline() {
        let progress = Arc::new(RequestProgress::default());
        let at = Instant::now() + Duration::from_millis(50);
        let bound = Bound::deadline(at, Arc::clone(&progress));
        let mut body = ResponseBody::new(Ready, Arc::clone(&bound), None, None, None);
        assert!(matches!(
            poll_once(&mut body).await,
            Poll::Ready(Some(Ok(_)))
        ));
        std::thread::sleep(Duration::from_millis(100));
        match poll_once(&mut body).await {
            Poll::Ready(Some(Err(e))) => assert!(matches!(
                e.downcast_ref::<BodyCut>(),
                Some(BodyCut::Closed(CloseReason::MaxDuration))
            )),
            _ => panic!("forwarded past the deadline"),
        }
        assert_eq!(bound.fired(), Some(CloseReason::MaxDuration));
        assert_eq!(progress.response_ended(), Some(CloseReason::MaxDuration));
    }

    /// A body that never sends anything.
    struct Stalled;

    impl Body for Stalled {
        type Data = Bytes;
        type Error = Infallible;

        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
            Poll::Pending
        }
    }

    /// A request body still being read when the response's bound fires ends with it, so
    /// the upstream request goes too.
    #[tokio::test(flavor = "current_thread")]
    async fn response_end_ends_the_request_body() {
        let progress = Arc::new(RequestProgress::default());
        let mut body = RequestBody::new(
            Stalled,
            1024,
            Duration::from_secs(30),
            Arc::clone(&progress),
            None,
        );
        assert!(poll_once(&mut body).await.is_pending());
        progress.end_response(CloseReason::Recheck);
        match poll_once(&mut body).await {
            Poll::Ready(Some(Err(e))) => assert!(matches!(
                e.downcast_ref::<BodyCut>(),
                Some(BodyCut::Closed(CloseReason::Recheck))
            )),
            _ => panic!("the request body did not end"),
        }
        assert!(progress.cut().is_none(), "not a request body limit");
    }

    /// A body that never sends anything and records when it is dropped.
    struct Held(Arc<std::sync::atomic::AtomicBool>);

    impl Drop for Held {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    impl Body for Held {
        type Data = Bytes;
        type Error = Infallible;

        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
            Poll::Pending
        }
    }

    /// CX-F3-01: the response's bound releases the client's request body at once, also
    /// while nothing polls the [`RequestBody`] (hyper's HTTP/2 client holds it while it
    /// waits for upload capacity), and the body then ends with an error, not as complete.
    #[tokio::test(flavor = "current_thread")]
    async fn response_end_releases_an_unpolled_request_body() {
        let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let progress = Arc::new(RequestProgress::default());
        let mut body = RequestBody::new(
            Held(Arc::clone(&dropped)),
            1024,
            Duration::from_secs(30),
            Arc::clone(&progress),
            None,
        );
        assert!(poll_once(&mut body).await.is_pending());
        progress.end_response(CloseReason::MaxDuration);
        assert!(dropped.load(Ordering::SeqCst), "released without a poll");
        assert!(!body.is_end_stream(), "never ends as complete");
        match poll_once(&mut body).await {
            Poll::Ready(Some(Err(e))) => assert!(matches!(
                e.downcast_ref::<BodyCut>(),
                Some(BodyCut::Closed(CloseReason::MaxDuration))
            )),
            _ => panic!("the request body did not end"),
        }
    }

    /// A body made after the request ended is released at once.
    #[tokio::test(flavor = "current_thread")]
    async fn a_body_held_after_the_end_is_released() {
        let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let progress = Arc::new(RequestProgress::default());
        progress.end_response(CloseReason::Recheck);
        let _body = RequestBody::new(
            Held(Arc::clone(&dropped)),
            1024,
            Duration::from_secs(30),
            Arc::clone(&progress),
            None,
        );
        assert!(dropped.load(Ordering::SeqCst));
    }
}
