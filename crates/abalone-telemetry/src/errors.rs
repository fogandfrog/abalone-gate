//! Internal errors: Abalone's own bugs, that is panics and requests that failed closed
//! where they never should (audit-events.md §8). Each is counted, logged at `error` and,
//! with `telemetry.error_reporting`, sent to Sentry or GlitchTip by the [`Reporter`].
//!
//! The content rules (audit-events.md §4) hold by construction: a report has a fixed code,
//! a source position, a compile-time message and the request ID. The text of a formatted
//! panic message can hold request data, so it is never read.

use std::collections::HashMap;
use std::panic::{Location, PanicHookInfo};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, TryLockError};
use std::time::{Duration, Instant, SystemTime};

use abalone_core::dsn::Dsn;
use abalone_core::secret::SecretString;
use opentelemetry_http::{Bytes, HttpClient, Request};
use serde_json::json;
use tokio::sync::{mpsc, oneshot};

use crate::otlp::https_client;
use crate::sink::Telemetry;
use crate::time::rfc3339_millis;

/// `code` of a panic.
pub const PANIC: &str = "panic";
const PANIC_FORMATTED: &str = "panic (message withheld: it can hold request data)";

/// Reports waiting to be sent.
const QUEUE: usize = 64;
/// One source position is logged and reported at most this often.
const INTERVAL: Duration = Duration::from_secs(60);

/// One internal error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InternalError {
    /// What failed, from a fixed set: `panic`, or `<component>.<check>`.
    pub code: &'static str,
    /// A compile-time text.
    pub message: &'static str,
    pub file: String,
    pub line: u32,
    /// The request it happened in, if known: 32 hex characters.
    pub request_id: Option<String>,
}

impl InternalError {
    /// A failed check at `at`.
    #[must_use]
    pub fn new(code: &'static str, at: &Location<'_>, request_id: Option<String>) -> Self {
        Self {
            code,
            message: "internal error",
            file: source_file(at.file()),
            line: at.line(),
            request_id,
        }
    }

    fn panic(info: &PanicHookInfo<'_>, request_id: Option<String>) -> Self {
        // A `&'static str` payload is a literal; a formatted message is a `String`.
        let message = info
            .payload()
            .downcast_ref::<&'static str>()
            .copied()
            .unwrap_or(PANIC_FORMATTED);
        Self {
            code: PANIC,
            message,
            file: info
                .location()
                .map_or_else(|| "unknown".to_owned(), |l| source_file(l.file())),
            line: info.location().map_or(0, Location::line),
            request_id,
        }
    }
}

/// A dependency's path from its crate directory on, without the build machine's cargo home.
fn source_file(path: &str) -> String {
    path.split_once("/registry/src/")
        .and_then(|(_, rest)| rest.split_once('/'))
        .map_or(path, |(_, file)| file)
        .to_owned()
}

/// Code, file and line.
type Position = (&'static str, String, u32);

/// When each source position was last let through, and how many were held back since.
/// Bounded by the number of positions in the program.
#[derive(Debug, Default)]
pub(crate) struct Throttle(Mutex<HashMap<Position, (Instant, u64)>>);

impl Throttle {
    /// `Some(held back since the last one)` if `e` is due.
    pub(crate) fn due(&self, e: &InternalError, now: Instant) -> Option<u64> {
        // Runs in the panic hook, which must not wait: if the lock is taken, let it through.
        let mut seen = match self.0.try_lock() {
            Ok(g) => g,
            Err(TryLockError::Poisoned(p)) => p.into_inner(),
            Err(TryLockError::WouldBlock) => return Some(0),
        };
        match seen.get_mut(&(e.code, e.file.clone(), e.line)) {
            Some((last, held)) if now.saturating_duration_since(*last) < INTERVAL => {
                *held = held.saturating_add(1);
                None
            }
            Some((last, held)) => {
                *last = now;
                Some(std::mem::take(held))
            }
            None => {
                seen.insert((e.code, e.file.clone(), e.line), (now, 0));
                Some(0)
            }
        }
    }
}

/// Makes every panic of the process an internal error of `t`. `request_id` names the
/// request the panicking task was handling.
///
/// Rust's own message on stderr, which can hold request data, is kept only in debug
/// builds, and once `t` is gone.
pub fn install_panic_hook(t: &Arc<Telemetry>, request_id: fn() -> Option<String>) {
    let t = Arc::downgrade(t);
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let t = t.upgrade();
        if let Some(t) = &t {
            t.internal_error(&InternalError::panic(info, request_id()));
        }
        if t.is_none() || cfg!(debug_assertions) {
            previous(info);
        }
    }));
}

enum Item {
    Report(Vec<u8>),
    Flush(oneshot::Sender<()>),
}

/// Sends internal errors to Sentry or GlitchTip: one event per envelope, through a bounded
/// queue to one task, so a slow server never slows a request. What does not fit the queue
/// or is not accepted is dropped and counted (`abalone_error_reports_dropped_total`).
#[derive(Debug)]
pub struct Reporter {
    tx: mpsc::Sender<Item>,
    dropped: Arc<AtomicU64>,
    deployment: String,
}

impl Reporter {
    /// Must be called inside a Tokio runtime. `deployment` is `telemetry.deployment`.
    pub fn new(dsn: &Dsn, deployment: &str) -> Result<Self, String> {
        let handle = tokio::runtime::Handle::try_current()
            .map_err(|_| "error reporting needs the Tokio runtime".to_owned())?;
        let client = https_client().map_err(|e| format!("error reporting: {e}"))?;
        let dropped = Arc::new(AtomicU64::new(0));
        let (tx, rx) = mpsc::channel(QUEUE);
        handle.spawn(run(
            rx,
            client,
            dsn.endpoint().to_owned(),
            auth_header(dsn),
            Arc::clone(&dropped),
        ));
        Ok(Self {
            tx,
            dropped,
            deployment: deployment.to_owned(),
        })
    }

    pub(crate) fn dropped(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.dropped)
    }

    pub(crate) fn report(&self, e: &InternalError, suppressed: u64) {
        let queued = envelope(e, suppressed, &self.deployment, SystemTime::now())
            .is_some_and(|body| self.tx.try_send(Item::Report(body)).is_ok());
        if !queued {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Returns when everything queued so far was sent or given up on.
    pub(crate) async fn flush(&self) {
        let (tx, rx) = oneshot::channel();
        if self.tx.send(Item::Flush(tx)).await.is_ok() {
            let _ = rx.await;
        }
    }
}

fn auth_header(dsn: &Dsn) -> SecretString {
    SecretString::new(format!(
        "Sentry sentry_version=7, sentry_client=abalone/{}, sentry_key={}",
        env!("CARGO_PKG_VERSION"),
        dsn.key().expose()
    ))
}

async fn run(
    mut rx: mpsc::Receiver<Item>,
    client: impl HttpClient,
    endpoint: String,
    auth: SecretString,
    dropped: Arc<AtomicU64>,
) {
    while let Some(item) = rx.recv().await {
        match item {
            Item::Report(body) => {
                if !send(&client, &endpoint, &auth, body).await {
                    dropped.fetch_add(1, Ordering::Relaxed);
                }
            }
            Item::Flush(done) => {
                let _ = done.send(());
            }
        }
    }
}

/// Whether the server accepted the report. Redirects are not followed.
async fn send(
    client: &impl HttpClient,
    endpoint: &str,
    auth: &SecretString,
    body: Vec<u8>,
) -> bool {
    let request = Request::post(endpoint)
        .header("content-type", "application/x-sentry-envelope")
        .header("x-sentry-auth", auth.expose())
        .body(Bytes::from(body));
    match request {
        Ok(r) => client
            .send_bytes(r)
            .await
            .is_ok_and(|r| r.status().is_success()),
        Err(_) => false,
    }
}

/// A Sentry envelope holding one error event. `None` if the random generator failed.
fn envelope(
    e: &InternalError,
    suppressed: u64,
    deployment: &str,
    now: SystemTime,
) -> Option<Vec<u8>> {
    use std::fmt::Write as _;

    let mut id = [0u8; 16];
    aws_lc_rs::rand::fill(&mut id).ok()?;
    let mut event_id = String::with_capacity(32);
    for b in id {
        let _ = write!(event_id, "{b:02x}");
    }
    let time = rfc3339_millis(now);
    let panicked = e.code == PANIC;
    let mut event = json!({
        "event_id": event_id,
        "timestamp": time,
        "platform": "other",
        "level": if panicked { "fatal" } else { "error" },
        "logger": "abalone",
        "release": concat!("abalone@", env!("CARGO_PKG_VERSION")),
        "tags": { "code": e.code },
        "extra": { "suppressed": suppressed },
        "exception": { "values": [{
            "type": e.code,
            "value": e.message,
            "mechanism": {
                "type": if panicked { "panic" } else { "generic" },
                "handled": !panicked,
            },
            "stacktrace": { "frames": [{
                "filename": e.file,
                "lineno": e.line,
                "in_app": true,
            }] },
        }] },
    });
    // A check keeps its code when its line moves between releases; a panic has only its
    // position.
    let fingerprint = if panicked {
        json!([e.code, e.file, e.line.to_string()])
    } else {
        json!([e.code])
    };
    let fields = event.as_object_mut()?;
    fields.insert("fingerprint".into(), fingerprint);
    if !deployment.is_empty() {
        fields.insert("environment".into(), json!(deployment));
    }
    if let Some(id) = &e.request_id {
        fields.insert("tags".into(), json!({ "code": e.code, "request_id": id }));
    }
    let payload = event.to_string();
    let head = json!({ "event_id": event_id, "sent_at": time });
    let item = json!({
        "type": "event",
        "content_type": "application/json",
        "length": payload.len(),
    });
    Some(format!("{head}\n{item}\n{payload}\n").into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn error(line: u32) -> InternalError {
        InternalError {
            code: "proxy.route_missing",
            message: "internal error",
            file: "a.rs".into(),
            line,
            request_id: None,
        }
    }

    #[test]
    fn one_per_position_and_interval() {
        let t = Throttle::default();
        let start = Instant::now();
        assert_eq!(t.due(&error(1), start), Some(0));
        assert_eq!(t.due(&error(1), start), None);
        assert_eq!(t.due(&error(1), start), None);
        assert_eq!(t.due(&error(2), start), Some(0));
        let later = start.checked_add(INTERVAL).unwrap();
        assert_eq!(t.due(&error(1), later), Some(2));
        assert_eq!(t.due(&error(1), later), None);
    }

    #[test]
    fn dependency_paths_lose_the_cargo_home() {
        assert_eq!(
            source_file("/home/x/.cargo/registry/src/index.crates.io-1/hyper-1.8.1/src/lib.rs"),
            "hyper-1.8.1/src/lib.rs"
        );
        assert_eq!(
            source_file("crates/abalone/src/gate.rs"),
            "crates/abalone/src/gate.rs"
        );
    }
}
