//! The request summary ([`RequestSummary`]): facts collected along the pipeline, reported
//! exactly once, when the request ends (audit-events.md §7). A request ends when hyper is
//! done with its response body, when its upgraded connection closes, when its stream is
//! reset, or when hyper drops it because the client or the connection went away (for an
//! upgrade that hyper never handed over, when the connection task drops its tunnel).

use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use abalone_core::units::Id;
use bytes::Bytes;
use http::Method;
use http_body::{Body, Frame, SizeHint};
use tokio::time::Instant;

use crate::RequestHold;
use crate::body::{BodyCut, Bound, RequestProgress};
use crate::conn::{ActiveRequest, ClosedBy, ConnState, Tunnel};
use crate::observe::{
    CloseReason, Completion, Observer, Outcome, Reason, RequestId, RequestSummary,
};
use crate::upstream::{BoxError, ProxyBody};
use crate::watchdog::Armed;

/// Builds the tunnel of an accepted upgrade once the request's tracker can move into it.
pub(crate) type TunnelPlan = Box<dyn FnOnce(Tracker) -> Tunnel + Send>;

/// Facts the pipeline collects for the summary.
pub(crate) struct Ctx {
    pub request_id: Option<RequestId>,
    pub route: Option<Id>,
    pub upstream: Option<Id>,
    pub canonical_path: Option<String>,
    pub outcome: Outcome,
    pub reasons: Vec<Reason>,
    pub progress: Arc<RequestProgress>,
    /// Set by the pipeline for an accepted WebSocket upgrade.
    pub tunnel: Option<TunnelPlan>,
    /// The bound of a forwarded response's body, armed in the watch of the task that
    /// sends it (watchdog.rs).
    pub bound: Option<Arc<Bound>>,
    /// The gate's, for as long as the request is open.
    pub hold: Option<RequestHold>,
}

/// One request's summary until it is reported. Dropped unreported (the handler or the
/// response body dropped early), it reports the request as aborted.
pub(crate) struct Tracker {
    observer: Arc<dyn Observer>,
    /// The connection, for why it closed. Weak, because the tracker of an accepted upgrade
    /// lives in the tunnel that the connection holds until hyper hands the socket over: a
    /// strong reference would make a cycle that keeps both alive if the handover never
    /// happens (Codex review CX-P4-01).
    conn: Weak<ConnState>,
    method: Method,
    started: Instant,
    status: u16,
    head_duration: Option<Duration>,
    reported: bool,
    pub ctx: Ctx,
}

impl Tracker {
    pub fn new(
        observer: Arc<dyn Observer>,
        conn: &Arc<ConnState>,
        method: Method,
        started: Instant,
    ) -> Self {
        Self {
            observer,
            conn: Arc::downgrade(conn),
            method,
            started,
            status: 0,
            head_duration: None,
            reported: false,
            ctx: Ctx {
                request_id: None,
                route: None,
                upstream: None,
                canonical_path: None,
                outcome: Outcome::Forwarded,
                reasons: Vec::new(),
                progress: Arc::new(RequestProgress::default()),
                tunnel: None,
                bound: None,
                hold: None,
            },
        }
    }

    /// The response head is ready.
    pub fn head(&mut self, status: u16) {
        self.status = status;
        self.head_duration = Some(self.started.elapsed());
    }

    /// The summary, at the end of the request.
    fn summary(
        &mut self,
        completion: Completion,
        response_bytes: u64,
        request_bytes: u64,
    ) -> RequestSummary {
        let duration = self.started.elapsed();
        let c = &mut self.ctx;
        // The request has ended, whatever still waits to be reported.
        c.hold = None;
        RequestSummary {
            request_id: c.request_id,
            method: self.method.clone(),
            route: c.route.take(),
            upstream: c.upstream.take(),
            canonical_path: c.canonical_path.take(),
            status: self.status,
            outcome: c.outcome,
            completion,
            duration,
            head_duration: self.head_duration.unwrap_or(duration),
            request_bytes,
            response_bytes,
            reasons: std::mem::take(&mut c.reasons),
        }
    }

    /// Reports the request, once.
    pub fn report(&mut self, completion: Completion, response_bytes: u64, request_bytes: u64) {
        if std::mem::replace(&mut self.reported, true) {
            return;
        }
        let summary = self.summary(completion, response_bytes, request_bytes);
        self.observer.request_finished(&summary);
    }

    /// Reports the request with the request body's byte count.
    pub fn finish(&mut self, completion: Completion, response_bytes: u64) {
        let received = self.ctx.progress.bytes();
        self.report(completion, response_bytes, received);
    }

    /// Reports a request that did not reach its end: a limit of Abalone's if one fired
    /// (a request body limit, or the response's bound), otherwise why the connection task
    /// or hyper closed the connection, otherwise a client abort. That cause may be in the
    /// making (hyper's keep-alive timeout), so the report may wait for it, for a bounded
    /// time ([`ConnState::report_when_cause_known`]; Codex reviews CX-P4-03, CX-F2-03).
    pub fn abort(&mut self, response_bytes: u64) {
        if let Some(c) = self.ctx.progress.cut() {
            self.finish(c, response_bytes);
            return;
        }
        if let Some(reason) = self.ctx.progress.response_ended() {
            self.finish(reason.completion(), response_bytes);
            return;
        }
        let Some(conn) = self.conn.upgrade() else {
            self.finish(Completion::ClientAbort, response_bytes);
            return;
        };
        if std::mem::replace(&mut self.reported, true) {
            return;
        }
        let request_bytes = self.ctx.progress.bytes();
        let mut summary = self.summary(Completion::ClientAbort, response_bytes, request_bytes);
        let observer = Arc::clone(&self.observer);
        conn.report_when_cause_known(Box::new(move |cause| {
            summary.completion = match cause {
                Some(ClosedBy::Timeout) => Completion::Timeout,
                Some(ClosedBy::Shutdown) => Completion::Shutdown,
                None => Completion::ClientAbort,
            };
            observer.request_finished(&summary);
        }));
    }

    /// How a request whose response body failed with `error` ended.
    fn failed(&self, error: &BoxError) -> Completion {
        if let Some(c) = self.ctx.progress.cut() {
            return c;
        }
        // The upstream connection may fail first, as the request body it was sending ended.
        if let Some(reason) = self.ctx.progress.response_ended() {
            return reason.completion();
        }
        match error.downcast_ref::<BodyCut>() {
            Some(cut) => cut.completion(),
            None => Completion::UpstreamAbort,
        }
    }
}

impl Drop for Tracker {
    fn drop(&mut self) {
        if !self.reported {
            self.abort(0);
        }
    }
}

/// The response body as hyper sees it: counts the bytes sent and reports the summary when
/// hyper is done with the body (drops it), or at once when it fails, then releases the
/// connection's request slot.
///
/// The response's bound stays armed until hyper drops the body, not merely until the body
/// yields its last frame: hyper's HTTP/2 server polls a frame before it waits for the
/// stream's flow-control window, and holds the last one, with the body, until the client
/// grants some (Codex review CX-F3-02). A bound that fires meanwhile resets the stream, and
/// the summary reports the bound's completion, not `complete`. HTTP/1.1 drops the body as
/// soon as its last bytes are in the connection's write buffer.
pub(crate) struct ClientBody {
    inner: ProxyBody,
    tracker: Option<Tracker>,
    sent: u64,
    /// A response that carries no body (`HEAD`, 204, 304): hyper may drop it unread.
    bodiless: bool,
    /// The body yielded its last frame (or its end).
    ended: bool,
    /// The response's bound in the sending task's watch, until hyper drops the body.
    armed: Option<Armed>,
    _active: Option<ActiveRequest>,
}

impl ClientBody {
    pub fn new(
        inner: ProxyBody,
        tracker: Option<Tracker>,
        bodiless: bool,
        armed: Option<Armed>,
        active: Option<ActiveRequest>,
    ) -> Self {
        Self {
            inner,
            tracker,
            sent: 0,
            bodiless,
            ended: false,
            armed,
            _active: active,
        }
    }
}

impl Drop for ClientBody {
    fn drop(&mut self) {
        // hyper is done with the body: its bound is no longer needed.
        self.armed = None;
        let Some(mut t) = self.tracker.take() else {
            return;
        };
        // hyper drops a body as soon as `is_end_stream` says it is done, without polling
        // for the end.
        let ended = self.ended || self.bodiless || self.inner.is_end_stream();
        if !ended {
            t.abort(self.sent);
            return;
        }
        // Complete, unless the bound fired after the last frame was yielded and before
        // hyper could send it (HTTP/2, no window): the stream was reset then, and the
        // bound's completion is the one reported (CX-F3-02).
        let completion = t
            .ctx
            .progress
            .response_ended()
            .map_or(Completion::Complete, CloseReason::completion);
        t.finish(completion, self.sent);
    }
}

impl Body for ClientBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    let n = u64::try_from(data.len()).unwrap_or(u64::MAX);
                    self.sent = self.sent.saturating_add(n);
                }
                // Reported when hyper drops the body: it may still hold this frame.
                if self.inner.is_end_stream() {
                    self.ended = true;
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(e))) => {
                if let Some(mut t) = self.tracker.take() {
                    let completion = t.failed(&e);
                    t.finish(completion, self.sent);
                }
                Poll::Ready(Some(Err(e)))
            }
            Poll::Ready(None) => {
                self.ended = true;
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}
