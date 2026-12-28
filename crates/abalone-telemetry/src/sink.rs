//! The telemetry hub of one process: audit events and operational log lines on stdout
//! (always), the optional OTLP exporter, and the metrics.
//!
//! Operational logs are typed too: a static message and fields that are static strings,
//! numbers or booleans. Nothing a client sends can reach them, which is how the content
//! rules of audit-events.md §4 hold for every sink without redaction. Dependency crates'
//! own log output is not collected at all (stricter than the `info` cap of
//! configuration.md §2.13: their records carry header values and commands).

use std::collections::HashMap;
use std::io::Write as _;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use abalone_core::policy::SessionDigest;
use abalone_core::secret::Key32;
use aws_lc_rs::hmac;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;

use crate::errors::{InternalError, Reporter, Throttle};
use crate::metrics::Metrics;
use crate::render::{SinkContext, envelope_fields, event_fields, json_line};
use crate::time::rfc3339_millis;
use crate::{AuditEvent, AuditSink, Envelope, Event, SessionHash};

/// Where lines go. Stdout in production; a capture buffer in tests.
pub trait LineWriter: Send + Sync + 'static {
    /// Writes one line (the newline is added by the writer). `false` if it failed.
    fn write_line(&self, line: &str) -> bool;
}

/// Standard output, one `write_all` per line under the stdout lock.
#[derive(Clone, Copy, Debug, Default)]
pub struct Stdout;

impl LineWriter for Stdout {
    fn write_line(&self, line: &str) -> bool {
        let mut buf = Vec::with_capacity(line.len().saturating_add(1));
        buf.extend_from_slice(line.as_bytes());
        buf.push(b'\n');
        let mut out = std::io::stdout().lock();
        out.write_all(&buf).and_then(|()| out.flush()).is_ok()
    }
}

/// Collects lines in memory (tests).
#[derive(Debug, Default)]
pub struct Capture(Mutex<Vec<String>>);

impl Capture {
    #[must_use]
    pub fn lines(&self) -> Vec<String> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Parsed audit lines (those with a `schema`).
    #[must_use]
    pub fn audit(&self) -> Vec<Value> {
        self.lines()
            .iter()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .filter(|v| v.get("schema").is_some())
            .collect()
    }
}

impl LineWriter for Capture {
    fn write_line(&self, line: &str) -> bool {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(line.to_owned());
        true
    }
}

impl<T: LineWriter> LineWriter for Arc<T> {
    fn write_line(&self, line: &str) -> bool {
        self.as_ref().write_line(line)
    }
}

/// Operational log level (`telemetry.log_level`, `ABALONE_LOG`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

impl Level {
    /// Parses `error`, `warn`, `info`, `debug`, `trace` (case-insensitive).
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "error" => Some(Self::Error),
            "warn" => Some(Self::Warn),
            "info" => Some(Self::Info),
            "debug" => Some(Self::Debug),
            "trace" => Some(Self::Trace),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }
}

/// A typed operational log field value.
#[derive(Clone, Debug, PartialEq)]
pub enum LogValue {
    Str(&'static str),
    /// A configuration identifier, or an address Abalone bound or resolved for a
    /// configured upstream; never request data.
    Config(String),
    /// A value Abalone made itself: a request ID or a source file; never request data.
    Own(String),
    U64(u64),
    Bool(bool),
}

impl LogValue {
    fn json(&self) -> Value {
        match self {
            Self::Str(s) => Value::from(*s),
            Self::Config(s) | Self::Own(s) => Value::from(s.as_str()),
            Self::U64(n) => Value::from(*n),
            Self::Bool(b) => Value::from(*b),
        }
    }
}

/// A finished request, for the trace exporter (fixed span schema, audit-events.md §4).
#[derive(Clone, Debug)]
pub struct SpanRecord {
    /// The request ID, also the trace ID.
    pub request_id: [u8; 16],
    pub method: &'static str,
    pub route: Option<String>,
    pub upstream: Option<String>,
    /// Only for requests that matched a route.
    pub canonical_path: Option<String>,
    pub status: u16,
    pub start: SystemTime,
    pub end: SystemTime,
}

/// The span ID Abalone uses for a request: the first 8 bytes of SHA-256 of the request
/// ID, so the forwarded `traceparent`, the exported span and the audit events of the
/// request agree without shared state.
#[must_use]
pub fn span_id_for(request_id: &[u8; 16]) -> [u8; 8] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, request_id);
    let mut out = [0u8; 8];
    for (o, b) in out.iter_mut().zip(d.as_ref()) {
        *o = *b;
    }
    out
}

/// An optional exporter (OTLP). Calls must not block.
pub trait Exporter: Send + Sync + 'static {
    /// One audit event: its fields as rendered, and the request it belongs to.
    fn audit(
        &self,
        event: &AuditEvent,
        envelope: &[crate::render::Field],
        extra: &[crate::render::Field],
    );
    /// One operational log line.
    fn log(&self, level: Level, message: &'static str, fields: &[(&'static str, LogValue)]);
    /// One finished request span.
    fn span(&self, span: &SpanRecord);
    /// Records dropped since the last call (full queue).
    fn take_dropped(&self) -> u64 {
        0
    }
    /// The meter of the exporter's metric export, if it has one: [`Metrics`] then records
    /// every instrument on it too.
    fn meter(&self) -> Option<opentelemetry::metrics::Meter> {
        None
    }
    /// Flushes what is queued and stops (shutdown).
    fn shutdown(&self) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>>;
}

/// `store.unavailable` throttle: once per 10 s per operation (audit-events.md §3).
const STORE_EVENT_INTERVAL: Duration = Duration::from_secs(10);

/// The process-wide telemetry hub.
pub struct Telemetry {
    ctx: SinkContext,
    writer: Box<dyn LineWriter>,
    metrics: Metrics,
    log_hash: hmac::Key,
    level: Level,
    throttle: Mutex<HashMap<&'static str, (Instant, u64)>>,
    exporter: Option<Box<dyn Exporter>>,
    error_throttle: Throttle,
    reporter: Option<Reporter>,
}

impl std::fmt::Debug for Telemetry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Telemetry")
            .field("ctx", &self.ctx)
            .field("level", &self.level)
            .field("otlp", &self.exporter.is_some())
            .finish_non_exhaustive()
    }
}

impl Telemetry {
    /// `log_hash_key` keys the session hash of audit-events.md §2.
    pub fn new(
        ctx: SinkContext,
        log_hash_key: &Key32,
        level: Level,
        writer: Box<dyn LineWriter>,
        exporter: Option<Box<dyn Exporter>>,
    ) -> Self {
        let meter = exporter.as_ref().and_then(|x| x.meter());
        Self {
            ctx,
            writer,
            metrics: Metrics::with_meter(meter.as_ref()),
            log_hash: hmac::Key::new(hmac::HMAC_SHA256, log_hash_key.expose()),
            level,
            throttle: Mutex::new(HashMap::new()),
            exporter,
            error_throttle: Throttle::default(),
            reporter: None,
        }
    }

    /// Also sends internal errors to Sentry or GlitchTip.
    #[must_use]
    pub fn with_reporter(mut self, reporter: Reporter) -> Self {
        self.metrics.set_reports_dropped(reporter.dropped());
        self.reporter = Some(reporter);
        self
    }

    /// An internal error: always counted; logged and reported once a minute per source
    /// position, with how many were held back since. Runs in the panic hook: no locks held
    /// across it, no waiting.
    pub fn internal_error(&self, e: &InternalError) {
        self.metrics.internal_error(e.code);
        let Some(suppressed) = self.error_throttle.due(e, Instant::now()) else {
            return;
        };
        let mut fields = vec![
            ("code", LogValue::Str(e.code)),
            ("detail", LogValue::Str(e.message)),
            ("file", LogValue::Own(e.file.clone())),
            ("line", LogValue::U64(e.line.into())),
            ("suppressed", LogValue::U64(suppressed)),
        ];
        if let Some(id) = &e.request_id {
            fields.push(("request_id", LogValue::Own(id.clone())));
        }
        self.log(Level::Error, "internal error", &fields);
        if let Some(r) = &self.reporter {
            r.report(e, suppressed);
        }
    }

    #[must_use]
    pub fn context(&self) -> &SinkContext {
        &self.ctx
    }

    #[must_use]
    pub fn metrics(&self) -> &Metrics {
        &self.metrics
    }

    /// Whether an OTLP exporter is configured (the forwarded `traceparent` is then sampled).
    #[must_use]
    pub fn exporting(&self) -> bool {
        self.exporter.is_some()
    }

    /// `sh1.` + base64url(first 16 bytes of HMAC-SHA256(log_hash_key, central digest)).
    #[must_use]
    pub fn session_hash(&self, central: &SessionDigest) -> SessionHash {
        let tag = hmac::sign(&self.log_hash, &central.0);
        let first = tag.as_ref().get(..16).unwrap_or_default();
        SessionHash(format!("sh1.{}", URL_SAFE_NO_PAD.encode(first)))
    }

    /// Emits one audit event now.
    pub fn audit(&self, envelope: Envelope, event: Event) {
        self.emit(AuditEvent { envelope, event });
    }

    fn write(&self, event: &AuditEvent) {
        let time = rfc3339_millis(SystemTime::now());
        if !self.writer.write_line(&json_line(event, &self.ctx, &time)) {
            self.metrics.audit_write_failed();
        }
        self.metrics
            .audit_event(event.event.name(), event.event.outcome().as_str());
        if let Some(x) = &self.exporter {
            let env = envelope_fields(event, &self.ctx, &time);
            let extra = event_fields(&event.event, &self.ctx);
            x.audit(event, &env, &extra);
        }
    }

    /// An operational log line, if `level` is enabled.
    pub fn log(&self, level: Level, message: &'static str, fields: &[(&'static str, LogValue)]) {
        if level > self.level {
            return;
        }
        let mut m = serde_json::Map::new();
        m.insert(
            "time".into(),
            Value::from(rfc3339_millis(SystemTime::now())),
        );
        m.insert("level".into(), Value::from(level.as_str()));
        m.insert("message".into(), Value::from(message));
        for (k, v) in fields {
            // Reserved names cannot be overwritten, and `schema` is never written: it
            // marks audit lines (audit-events.md §1).
            if !matches!(*k, "time" | "level" | "message" | "schema") {
                m.insert((*k).to_owned(), v.json());
            }
        }
        let _ = self.writer.write_line(&Value::Object(m).to_string());
        if let Some(x) = &self.exporter {
            x.log(level, message, fields);
        }
    }

    /// A finished request, to the trace exporter.
    pub fn span(&self, span: &SpanRecord) {
        if let Some(x) = &self.exporter {
            x.span(span);
        }
    }

    /// Brings the Prometheus counters kept elsewhere up to date (at scrape time).
    pub fn sync_metrics(&self) {
        if let Some(x) = &self.exporter {
            self.metrics.otlp_dropped(x.take_dropped());
        }
        self.metrics.sync_sources();
    }

    /// Flushes the exporter and the error reporter, for at most `limit`.
    pub async fn shutdown(&self, limit: Duration) {
        let export = async {
            if let Some(x) = &self.exporter {
                let _ = tokio::time::timeout(limit, x.shutdown()).await;
            }
        };
        let reports = async {
            if let Some(r) = &self.reporter {
                let _ = tokio::time::timeout(limit, r.flush()).await;
            }
        };
        tokio::join!(export, reports);
    }
}

impl AuditSink for Telemetry {
    fn emit(&self, mut event: AuditEvent) {
        if let Event::StoreUnavailable {
            operation,
            suppressed,
            ..
        } = &mut event.event
        {
            let now = Instant::now();
            let mut t = self.throttle.lock().unwrap_or_else(PoisonError::into_inner);
            match t.get_mut(operation) {
                Some((last, dropped))
                    if now.saturating_duration_since(*last) < STORE_EVENT_INTERVAL =>
                {
                    *dropped = dropped.saturating_add(1);
                    return;
                }
                Some((last, dropped)) => {
                    *suppressed = *dropped;
                    *last = now;
                    *dropped = 0;
                }
                None => {
                    t.insert(operation, (now, 0));
                }
            }
        }
        self.write(&event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hub() -> (Arc<Capture>, Telemetry) {
        let cap = Arc::new(Capture::default());
        let t = Telemetry::new(
            SinkContext::default(),
            &Key32::new([7; 32]),
            Level::Info,
            Box::new(Arc::clone(&cap)),
            None,
        );
        (cap, t)
    }

    #[test]
    fn session_hash_shape() {
        let (_, t) = hub();
        let a = t.session_hash(&SessionDigest([1; 32]));
        assert!(a.0.starts_with("sh1."));
        assert_eq!(a.0.len(), 4 + 22);
        assert_ne!(a, t.session_hash(&SessionDigest([2; 32])));
    }

    #[test]
    fn store_unavailable_is_throttled() {
        let (cap, t) = hub();
        for _ in 0..5 {
            t.audit(
                Envelope::default(),
                Event::StoreUnavailable {
                    operation: "session_read",
                    reason: "timeout",
                    suppressed: 0,
                },
            );
        }
        t.audit(
            Envelope::default(),
            Event::StoreUnavailable {
                operation: "login",
                reason: "timeout",
                suppressed: 0,
            },
        );
        let audit = cap.audit();
        assert_eq!(audit.len(), 2);
        assert_eq!(audit[0]["suppressed"], 0);
    }

    #[test]
    fn log_lines_have_no_schema_and_respect_level() {
        let (cap, t) = hub();
        t.log(Level::Debug, "hidden", &[]);
        t.log(
            Level::Info,
            "listening",
            &[
                ("schema", LogValue::Str("x")),
                ("port", LogValue::U64(8080)),
            ],
        );
        let lines = cap.lines();
        assert_eq!(lines.len(), 1);
        let v: Value = serde_json::from_str(&lines[0]).unwrap();
        assert!(v.get("schema").is_none());
        assert_eq!(v["port"], 8080);
    }
}
