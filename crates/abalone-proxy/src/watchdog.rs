//! Ends responses that hyper is not polling (Codex reviews CX-F2-01, CX-FN-02).
//!
//! hyper polls a response body only when it can send more of it. A client that stops
//! reading (HTTP/1.1: its socket buffers are full; HTTP/2: it keeps the stream's
//! flow-control window at zero, while still acknowledging `PING`s) therefore stops the
//! polling, and with it every bound the body checks: session re-checks,
//! `stream_max_duration`, `request_timeout`. So each response's [`Bound`] is also armed in
//! a [`Watch`], which the task that sends the response polls whether or not hyper polls
//! the body:
//!
//! - HTTP/1.1: the connection task, with one watch per connection (a connection sends one
//!   response at a time). A bound that fires closes the connection: HTTP/1.1 has no other
//!   way to end a response early.
//! - HTTP/2: the stream's own task, which hyper spawns through [`StreamExec`], with one
//!   watch per stream. A bound that fires drops the stream's future: the response body and
//!   the upstream response go with it (the upstream connection or stream is released), the
//!   request ends ([`crate::body::RequestProgress::end_response`]: the client's request
//!   body is released, and the upstream client's task still sending it is dropped, Codex
//!   review CX-F3-01), and once no handle to the stream is left h2 sends `RST_STREAM`
//!   (`CANCEL`) and discards the data it still queued for it. The connection and its
//!   other streams carry on.
//!
//! The bound stays armed until hyper drops the response body
//! ([`crate::report::ClientBody`]): hyper's HTTP/2 server holds the body's last frame, and
//! the body, while it waits for the stream's flow-control window (Codex review CX-F3-02).
//!
//! The watch and the body poll the same [`Bound`] from the same task, so its timers wake
//! that task whichever polled last. Nothing here runs a task of its own: an ordinary
//! response costs the one timer of its deadline, as before.

use std::future::Future;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use crate::body::Bound;
use crate::conn::lock;
use crate::observe::CloseReason;

tokio::task_local! {
    /// The watch of the HTTP/2 stream whose task is running ([`StreamExec`]).
    static STREAM: Arc<Watch>;
}

/// Where a response's [`Bound`] is armed, polled by the task that sends the response.
#[derive(Debug, Default)]
pub(crate) struct Watch {
    slot: Mutex<Slot>,
}

#[derive(Default)]
struct Slot {
    /// The armed bound and its arming number.
    armed: Option<(u64, Arc<Bound>)>,
    next: u64,
    /// The task polling the watch, woken when a bound is armed so it polls it at once.
    waker: Option<Waker>,
}

impl std::fmt::Debug for Slot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Slot")
            .field("armed", &self.armed.as_ref().map(|(id, _)| id))
            .finish_non_exhaustive()
    }
}

/// A bound armed in a [`Watch`]; disarms it when dropped (the response ended).
#[derive(Debug)]
pub(crate) struct Armed {
    watch: Arc<Watch>,
    id: u64,
}

impl Drop for Armed {
    fn drop(&mut self) {
        self.watch.disarm(self.id);
    }
}

impl Watch {
    /// Arms `bound`, replacing whatever was armed before.
    pub fn arm(self: &Arc<Self>, bound: Arc<Bound>) -> Armed {
        let (id, previous, waker) = {
            let mut slot = lock(&self.slot);
            let id = slot.next;
            slot.next = slot.next.wrapping_add(1);
            let previous = slot.armed.replace((id, bound));
            (id, previous, slot.waker.clone())
        };
        drop(previous);
        if let Some(w) = waker {
            w.wake();
        }
        Armed {
            watch: Arc::clone(self),
            id,
        }
    }

    fn disarm(&self, id: u64) {
        let previous = {
            let mut slot = lock(&self.slot);
            if slot.armed.as_ref().is_some_and(|(armed, _)| *armed == id) {
                slot.armed.take()
            } else {
                None
            }
        };
        drop(previous);
    }

    /// `Ready` with the reason when the armed bound fires; the bound is then disarmed.
    pub fn poll_fired(&self, cx: &mut Context<'_>) -> Poll<CloseReason> {
        let (id, bound) = {
            let mut slot = lock(&self.slot);
            if !slot.waker.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
                slot.waker = Some(cx.waker().clone());
            }
            match &slot.armed {
                Some((id, bound)) => (*id, Arc::clone(bound)),
                None => return Poll::Pending,
            }
        };
        // Polled outside the watch's lock: the bound has its own.
        let reason = std::task::ready!(bound.poll_end(cx));
        self.disarm(id);
        Poll::Ready(reason)
    }

    /// Completes when the armed bound fires.
    pub async fn fired(&self) -> CloseReason {
        std::future::poll_fn(|cx| self.poll_fired(cx)).await
    }
}

/// The watch of the HTTP/2 stream the caller runs in, if it runs in one.
pub(crate) fn stream_watch() -> Option<Arc<Watch>> {
    STREAM.try_with(Arc::clone).ok()
}

/// The executor hyper spawns HTTP/2 streams with: each stream gets a task of its own, as
/// with hyper's Tokio executor, and a [`Watch`] that drops the stream's future when the
/// bound armed in it fires.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct StreamExec;

impl<F> hyper::rt::Executor<F> for StreamExec
where
    F: Future<Output = ()> + Send + 'static,
{
    fn execute(&self, fut: F) {
        tokio::spawn(guarded(fut));
    }
}

/// Runs `stream` with a fresh watch until it ends or the bound armed in the watch fires.
async fn guarded<F: Future<Output = ()>>(stream: F) {
    let watch = Arc::new(Watch::default());
    let stream = STREAM.scope(Arc::clone(&watch), stream);
    // The stream first: a bound armed while it runs is then polled in the same pass.
    tokio::select! {
        biased;
        () = stream => {}
        _ = watch.fired() => {}
    }
}
