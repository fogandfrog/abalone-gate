//! OTLP export (ADR 0013, audit-events.md §6): traces, logs and metrics over OTLP/HTTP
//! (protobuf), on only when `OTEL_EXPORTER_OTLP_ENDPOINT` is set. The standard
//! `OTEL_EXPORTER_OTLP_*` variables (endpoint, per-signal endpoints, headers, timeout) and
//! `OTEL_METRIC_EXPORT_INTERVAL` are read by the OpenTelemetry crates.
//!
//! Records go through one bounded queue to a single task on the Tokio runtime that
//! batches and exports them. A record is dropped and counted when the queue is full or its
//! export fails
//! (`abalone_otlp_dropped_total`): a slow collector never slows a request. Stdout stays
//! the complete audit record.
//!
//! Spans are built directly as `SpanData`, so the exported span carries exactly the trace
//! ID (the request ID) and span ID (`span_id_for`) that the forwarded `traceparent` and
//! the audit events of the request carry.
//!
//! Metrics are the Prometheus instruments again (`metrics::otel`), cumulative, collected
//! and exported by the SDK's periodic reader on its own thread; recording one is an
//! in-memory update, so the collector never slows a request here either. Each metric
//! stream's cardinality limit is sized from the configuration ([`SeriesBounds`]), so no
//! label combination is merged into the SDK's overflow series.

use std::borrow::Cow;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use opentelemetry::logs::{AnyValue, LogRecord as _, Logger as _, LoggerProvider as _, Severity};
use opentelemetry::metrics::{Meter, MeterProvider as _};
use opentelemetry::trace::{
    SpanContext, SpanId, SpanKind, Status, TraceFlags, TraceId, TraceState,
};
use opentelemetry::{InstrumentationScope, KeyValue};
use opentelemetry_http::{Bytes, HttpClient, HttpError, Request, Response};
use opentelemetry_otlp::{Protocol, WithExportConfig as _, WithHttpConfig as _};
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::logs::{
    LogBatch, LogExporter as _, SdkLogRecord, SdkLogger, SdkLoggerProvider,
};
use opentelemetry_sdk::metrics::{
    Instrument, PeriodicReader, SdkMeterProvider, Stream, Temporality,
};
use opentelemetry_sdk::trace::{SpanData, SpanEvents, SpanExporter as _, SpanLinks};
use serde_json::Value;
use tokio::sync::{mpsc, oneshot};

use crate::AuditEvent;
pub use crate::metrics::otel::SeriesBounds;
use crate::metrics::{help, otel};
use crate::render::{Field, SinkContext};
use crate::sink::{Exporter, Level, LogValue, SpanRecord, span_id_for};

/// Records waiting for export.
const QUEUE: usize = 8192;
/// Records per export call.
const BATCH: usize = 512;
/// Longest a record waits for a batch to fill.
const FLUSH_EVERY: Duration = Duration::from_secs(2);
/// Per export request.
const EXPORT_TIMEOUT: Duration = Duration::from_secs(10);

/// Records dropped: the queue was full, or the export failed.
#[derive(Debug, Default)]
struct Dropped {
    /// Since the last [`Exporter::take_dropped`] (the Prometheus counter).
    recent: AtomicU64,
    /// Since start (observed by the OTLP counter).
    total: AtomicU64,
}

impl Dropped {
    fn add(&self, n: usize) {
        let n = u64::try_from(n).unwrap_or(u64::MAX);
        self.recent.fetch_add(n, Ordering::Relaxed);
        self.total.fetch_add(n, Ordering::Relaxed);
    }
}

enum Item {
    Span(Box<SpanData>),
    Log(Box<SdkLogRecord>),
    Flush(oneshot::Sender<()>),
}

/// The OTLP exporter.
pub struct Otlp {
    tx: mpsc::Sender<Item>,
    logger: SdkLogger,
    dropped: Arc<Dropped>,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    meters: SdkMeterProvider,
}

/// Sends each export request from the Tokio runtime: the metric reader exports from its
/// own thread, and hyper's client and timeout need the runtime.
#[derive(Debug, Clone)]
struct OnRuntime<C> {
    client: C,
    handle: tokio::runtime::Handle,
}

impl<C: HttpClient + Clone + 'static> HttpClient for OnRuntime<C> {
    // The signature `#[async_trait]` gives the trait method.
    fn send_bytes<'life0, 'async_trait>(
        &'life0 self,
        request: Request<Bytes>,
    ) -> Pin<Box<dyn Future<Output = Result<Response<Bytes>, HttpError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        let client = self.client.clone();
        // A runtime that has shut down cancels the task at once: the export fails, it
        // does not hang.
        let task = self
            .handle
            .spawn(async move { client.send_bytes(request).await });
        Box::pin(async move {
            match task.await {
                Ok(response) => response,
                Err(e) => Err(e.into()),
            }
        })
    }
}

/// The client of every telemetry export: HTTP/1.1, server certificates checked against the
/// Mozilla roots, [`EXPORT_TIMEOUT`] per request.
pub(crate) fn https_client() -> Result<impl HttpClient + Clone + 'static, String> {
    let https = hyper_rustls::HttpsConnectorBuilder::new()
        .with_provider_and_webpki_roots(rustls::crypto::aws_lc_rs::default_provider())
        .map_err(|e| format!("TLS: {e}"))?
        .https_or_http()
        .enable_http1()
        .build();
    Ok(opentelemetry_http::hyper::HyperClient::new(
        https,
        EXPORT_TIMEOUT,
        None,
    ))
}

impl std::fmt::Debug for Otlp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Otlp").finish_non_exhaustive()
    }
}

/// Whether the environment asks for OTLP export.
#[must_use]
pub fn enabled() -> bool {
    let disabled =
        std::env::var("OTEL_SDK_DISABLED").is_ok_and(|v| v.trim().eq_ignore_ascii_case("true"));
    let endpoint = std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT").unwrap_or_default();
    !disabled && !endpoint.trim().is_empty()
}

fn resource(ctx: &SinkContext) -> Resource {
    Resource::builder_empty()
        .with_attributes([
            KeyValue::new("service.name", "abalone"),
            KeyValue::new("service.version", env!("CARGO_PKG_VERSION")),
            KeyValue::new("service.instance.id", ctx.replica.clone()),
            KeyValue::new("deployment.environment.name", ctx.deployment.clone()),
        ])
        .build()
}

fn scope() -> InstrumentationScope {
    InstrumentationScope::builder("abalone")
        .with_version(env!("CARGO_PKG_VERSION"))
        .build()
}

/// The exporter configured by the standard `OTEL_*` environment variables, or `None` when
/// `OTEL_EXPORTER_OTLP_ENDPOINT` is unset or `OTEL_SDK_DISABLED=true`. `bounds` sizes each
/// metric stream ([`SeriesBounds::from_config`]). Must be called inside a Tokio runtime.
///
/// Every endpoint variable that is set must pass [`endpoint_allowed`]; otherwise this
/// fails and Abalone does not start. The message names the variable, not its value.
pub fn from_env(
    ctx: &SinkContext,
    bounds: &SeriesBounds,
    allow_insecure: bool,
) -> Result<Option<Otlp>, String> {
    if !enabled() {
        return Ok(None);
    }
    for name in ENDPOINT_VARS {
        if let Ok(v) = std::env::var(name)
            && !v.trim().is_empty()
            && !endpoint_allowed(&v, allow_insecure)
        {
            return Err(format!(
                "{name}: OTLP export needs an https:// endpoint, or http:// to a loopback collector \
                 (localhost, 127.0.0.0/8, ::1), without credentials in the URL; plain http:// \
                 elsewhere only with [development] allow_insecure"
            ));
        }
    }
    Otlp::with_bounds(ctx, None, bounds).map(Some)
}

/// The endpoint variables the exporter reads: the base URL and the per-signal URLs, which
/// replace it for their signal.
const ENDPOINT_VARS: [&str; 4] = [
    "OTEL_EXPORTER_OTLP_ENDPOINT",
    "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
    "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT",
    "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT",
];

/// Whether an OTLP endpoint may be used (configuration.md §2.13, security review
/// 2026-12-11): `https://`; `http://` only to a loopback collector (`localhost`,
/// 127.0.0.0/8, `::1`), which is a collector in the same pod and cannot present a
/// certificate the Mozilla roots trust, or with `[development] allow_insecure`. Audit
/// events, logs and the collector token in `OTEL_EXPORTER_OTLP_HEADERS` must not cross
/// the network in clear. Credentials in the URL are refused.
#[must_use]
pub fn endpoint_allowed(url: &str, allow_insecure: bool) -> bool {
    let Some((scheme, rest)) = url.trim().split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    if scheme.eq_ignore_ascii_case("https") {
        return true;
    }
    scheme.eq_ignore_ascii_case("http") && (allow_insecure || loopback_authority(authority))
}

/// Whether `host[:port]` names a loopback host: `localhost`, an IPv4 address in
/// 127.0.0.0/8 or `[::1]`.
fn loopback_authority(authority: &str) -> bool {
    let host = match authority.strip_prefix('[') {
        Some(v6) => match v6.split_once(']') {
            Some((h, _)) => h,
            None => return false,
        },
        None => authority.split(':').next().unwrap_or_default(),
    };
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

impl Otlp {
    /// [`Self::with_bounds`] for a configuration with no routes or applications (tests):
    /// every metric stream keeps the SDK's default limit, 2,000 label combinations.
    pub fn new(ctx: &SinkContext, base: Option<&str>) -> Result<Self, String> {
        Self::with_bounds(ctx, base, &SeriesBounds::default())
    }

    /// An exporter to `base` (`<base>/v1/traces`, `<base>/v1/logs`, `<base>/v1/metrics`),
    /// or, with `None`, to what the `OTEL_EXPORTER_OTLP_*` variables name. Each metric
    /// stream keeps as many label combinations as `bounds` allows it
    /// ([`SeriesBounds::cardinality_limit`]). Must be called inside a Tokio runtime.
    pub fn with_bounds(
        ctx: &SinkContext,
        base: Option<&str>,
        bounds: &SeriesBounds,
    ) -> Result<Self, String> {
        let handle = tokio::runtime::Handle::try_current()
            .map_err(|_| "OTLP export needs the Tokio runtime".to_owned())?;
        let client = || https_client().map_err(|e| format!("OTLP: {e}"));
        let base = base.map(|b| b.trim_end_matches('/').to_owned());
        let mut spans = opentelemetry_otlp::SpanExporter::builder()
            .with_http()
            .with_protocol(Protocol::HttpBinary)
            .with_http_client(client()?)
            .with_timeout(EXPORT_TIMEOUT);
        if let Some(b) = &base {
            spans = spans.with_endpoint(format!("{b}/v1/traces"));
        }
        let mut spans = spans
            .build()
            .map_err(|e| format!("OTLP trace exporter: {e}"))?;
        let mut logs = opentelemetry_otlp::LogExporter::builder()
            .with_http()
            .with_protocol(Protocol::HttpBinary)
            .with_http_client(client()?)
            .with_timeout(EXPORT_TIMEOUT);
        if let Some(b) = &base {
            logs = logs.with_endpoint(format!("{b}/v1/logs"));
        }
        let mut logs = logs
            .build()
            .map_err(|e| format!("OTLP log exporter: {e}"))?;
        let mut metrics = opentelemetry_otlp::MetricExporter::builder()
            .with_http()
            .with_protocol(Protocol::HttpBinary)
            .with_http_client(OnRuntime {
                client: client()?,
                handle: handle.clone(),
            })
            .with_timeout(EXPORT_TIMEOUT)
            // Counters keep counting from start, as on /metrics.
            .with_temporality(Temporality::Cumulative);
        if let Some(b) = &base {
            metrics = metrics.with_endpoint(format!("{b}/v1/metrics"));
        }
        let metrics = metrics
            .build()
            .map_err(|e| format!("OTLP metric exporter: {e}"))?;
        let resource = resource(ctx);
        spans.set_resource(&resource);
        logs.set_resource(&resource);
        // Exports every OTEL_METRIC_EXPORT_INTERVAL (default 60 s) and at shutdown. Every
        // stream gets its own cardinality limit (CX-ST-03); a limit the SDK refuses (none
        // is: each is between 2,000 and MAX_SERIES) would leave the stream at its default.
        let bounds = *bounds;
        let meters = SdkMeterProvider::builder()
            .with_resource(resource)
            .with_reader(PeriodicReader::builder(metrics).build())
            .with_view(move |i: &Instrument| {
                Stream::builder()
                    .with_cardinality_limit(bounds.cardinality_limit(i.name()))
                    .build()
                    .ok()
            })
            .build();
        let dropped = Arc::new(Dropped::default());
        let observed = Arc::clone(&dropped);
        meters
            .meter_with_scope(scope())
            .u64_observable_counter(otel::OTLP_DROPPED)
            .with_description(help::OTLP_DROPPED)
            .with_callback(move |o| o.observe(observed.total.load(Ordering::Relaxed), &[]))
            .build();
        let (tx, rx) = mpsc::channel(QUEUE);
        let task = handle.spawn(run(rx, spans, logs, Arc::clone(&dropped)));
        // Only creates records; nothing is emitted through it.
        let provider = SdkLoggerProvider::builder().build();
        Ok(Self {
            tx,
            logger: provider.logger("abalone"),
            dropped,
            task: Mutex::new(Some(task)),
            meters,
        })
    }
}

async fn run(
    mut rx: mpsc::Receiver<Item>,
    spans: opentelemetry_otlp::SpanExporter,
    logs: opentelemetry_otlp::LogExporter,
    dropped: Arc<Dropped>,
) {
    let scope = scope();
    let mut span_buf: Vec<SpanData> = Vec::new();
    let mut log_buf: Vec<SdkLogRecord> = Vec::new();
    let mut tick = tokio::time::interval(FLUSH_EVERY);
    loop {
        let (flush, waiter, closed) = tokio::select! {
            item = rx.recv() => match item {
                Some(Item::Span(s)) => {
                    span_buf.push(*s);
                    (span_buf.len() >= BATCH, None, false)
                }
                Some(Item::Log(l)) => {
                    log_buf.push(*l);
                    (log_buf.len() >= BATCH, None, false)
                }
                Some(Item::Flush(w)) => (true, Some(w), false),
                None => (true, None, true),
            },
            _ = tick.tick() => (true, None, false),
        };
        if flush {
            if !span_buf.is_empty() {
                // A batch the collector does not take is dropped, and counted.
                let batch = std::mem::take(&mut span_buf);
                let n = batch.len();
                if spans.export(batch).await.is_err() {
                    dropped.add(n);
                }
            }
            if !log_buf.is_empty() {
                let records = std::mem::take(&mut log_buf);
                let refs: Vec<(&SdkLogRecord, &InstrumentationScope)> =
                    records.iter().map(|r| (r, &scope)).collect();
                if logs.export(LogBatch::new(&refs)).await.is_err() {
                    dropped.add(records.len());
                }
            }
        }
        if let Some(w) = waiter {
            let _ = w.send(());
        }
        if closed {
            return;
        }
    }
}

fn trace_ids(request_id_hex: &str) -> Option<(TraceId, SpanId)> {
    let trace = TraceId::from_hex(request_id_hex).ok()?;
    let bytes = trace.to_bytes();
    Some((trace, SpanId::from_bytes(span_id_for(&bytes))))
}

/// A JSON value as an OTLP attribute value: scalars as themselves, anything structured
/// as its JSON text.
fn any_value(v: &Value) -> Option<AnyValue> {
    match v {
        Value::Null => None,
        Value::Bool(b) => Some(AnyValue::Boolean(*b)),
        Value::Number(n) => n
            .as_i64()
            .map(AnyValue::Int)
            .or_else(|| n.as_f64().map(AnyValue::Double)),
        Value::String(s) => Some(AnyValue::String(s.clone().into())),
        Value::Array(_) | Value::Object(_) => Some(AnyValue::String(v.to_string().into())),
    }
}

impl Otlp {
    fn push(&self, item: Item) {
        if self.tx.try_send(item).is_err() {
            self.dropped.add(1);
        }
    }
}

impl Exporter for Otlp {
    fn audit(&self, event: &AuditEvent, envelope: &[Field], extra: &[Field]) {
        let mut r = self.logger.create_log_record();
        let name = event.event.name();
        r.set_timestamp(SystemTime::now());
        r.set_observed_timestamp(SystemTime::now());
        r.set_event_name(name);
        r.set_body(AnyValue::String(name.into()));
        let failure = event.event.outcome().as_str() != "success";
        r.set_severity_number(if failure {
            Severity::Warn
        } else {
            Severity::Info
        });
        r.set_severity_text(if failure { "WARN" } else { "INFO" });
        for f in envelope {
            match (f.name, &f.value) {
                // Resource attributes, or the record itself.
                ("event" | "time" | "deployment" | "issuer" | "replica", _) => {}
                ("schema", v) => attr(&mut r, "abalone.audit.schema", v),
                ("outcome", v) => attr(&mut r, "abalone.outcome", v),
                ("reason", v) => attr(&mut r, "abalone.reason", v),
                ("route", v) => attr(&mut r, "abalone.route", v),
                ("session", v) => attr(&mut r, "abalone.session_hash", v),
                ("client_ip", v) => attr(&mut r, "client.address", v),
                ("host", v) => attr(&mut r, "server.address", v),
                ("request_id", v) => {
                    attr(&mut r, "abalone.request_id", v);
                    if let Some((t, s)) = v.as_str().and_then(trace_ids) {
                        r.set_trace_context(t, s, Some(TraceFlags::SAMPLED));
                    }
                }
                ("principal", Value::Object(p)) => {
                    for (k, key) in [
                        ("sub", "abalone.principal.sub"),
                        ("idp_iss", "abalone.principal.idp_iss"),
                        ("idp_sub", "abalone.principal.idp_sub"),
                        // Present only when telemetry.log_email is set (render.rs).
                        ("email", "abalone.principal.email"),
                    ] {
                        if let Some(v) = p.get(k) {
                            attr(&mut r, key, v);
                        }
                    }
                }
                _ => {}
            }
        }
        for f in extra {
            attr(&mut r, extra_key(f.name), &f.value);
        }
        self.push(Item::Log(Box::new(r)));
    }

    fn log(&self, level: Level, message: &'static str, fields: &[(&'static str, LogValue)]) {
        let mut r = self.logger.create_log_record();
        r.set_timestamp(SystemTime::now());
        r.set_observed_timestamp(SystemTime::now());
        r.set_body(AnyValue::String(message.into()));
        let (n, t) = match level {
            Level::Error => (Severity::Error, "ERROR"),
            Level::Warn => (Severity::Warn, "WARN"),
            Level::Info => (Severity::Info, "INFO"),
            Level::Debug => (Severity::Debug, "DEBUG"),
            Level::Trace => (Severity::Trace, "TRACE"),
        };
        r.set_severity_number(n);
        r.set_severity_text(t);
        for (k, v) in fields {
            let v = match v {
                LogValue::Str(s) => AnyValue::String((*s).into()),
                LogValue::Config(s) | LogValue::Own(s) => AnyValue::String(s.clone().into()),
                LogValue::U64(n) => i64::try_from(*n)
                    .map_or_else(|_| AnyValue::String(n.to_string().into()), AnyValue::Int),
                LogValue::Bool(b) => AnyValue::Boolean(*b),
            };
            r.add_attribute(*k, v);
        }
        self.push(Item::Log(Box::new(r)));
    }

    fn span(&self, s: &SpanRecord) {
        let trace = TraceId::from_bytes(s.request_id);
        let span = SpanId::from_bytes(span_id_for(&s.request_id));
        let mut attributes = vec![
            KeyValue::new("http.request.method", s.method),
            KeyValue::new("http.response.status_code", i64::from(s.status)),
        ];
        if let Some(r) = &s.route {
            attributes.push(KeyValue::new("abalone.route", r.clone()));
        }
        if let Some(u) = &s.upstream {
            attributes.push(KeyValue::new("abalone.upstream", u.clone()));
        }
        if let Some(p) = &s.canonical_path {
            attributes.push(KeyValue::new("url.path", p.clone()));
        }
        let name = match &s.route {
            Some(r) => Cow::Owned(format!("{} {r}", s.method)),
            None => Cow::Borrowed(s.method),
        };
        let data = SpanData {
            span_context: SpanContext::new(
                trace,
                span,
                TraceFlags::SAMPLED,
                false,
                TraceState::default(),
            ),
            parent_span_id: SpanId::INVALID,
            parent_span_is_remote: false,
            span_kind: SpanKind::Server,
            name,
            start_time: s.start,
            end_time: s.end,
            attributes,
            dropped_attributes_count: 0,
            events: SpanEvents::default(),
            links: SpanLinks::default(),
            status: if s.status >= 500 {
                Status::error("")
            } else {
                Status::Unset
            },
            instrumentation_scope: scope(),
        };
        self.push(Item::Span(Box::new(data)));
    }

    fn take_dropped(&self) -> u64 {
        self.dropped.recent.swap(0, Ordering::Relaxed)
    }

    fn meter(&self) -> Option<Meter> {
        Some(self.meters.meter_with_scope(scope()))
    }

    /// Exports what is queued and a last metric collection. The caller bounds it
    /// ([`crate::Telemetry::shutdown`]); a slow or unreachable collector costs at most
    /// that bound, after which the rest is lost (stdout keeps the audit record).
    fn shutdown(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        // A last collection and export of the metrics. The SDK call blocks until the
        // reader thread is done, so it runs off the runtime, which sends the export
        // request. Started now, before the caller's time limit can run out: a meter
        // provider whose shutdown has not started shuts down when it is dropped, blocking
        // the thread that drops it, so a collector that never answers would hold up the
        // process exit (configuration.md §2.12 `shutdown_grace`). The blocking task holds
        // a reference until its shutdown has started; it is left behind if the caller
        // stops waiting.
        let meters = self.meters.clone();
        let metrics = tokio::task::spawn_blocking(move || meters.shutdown());
        Box::pin(async move {
            let (w, done) = oneshot::channel();
            // A full queue at shutdown: wait for room rather than lose the tail.
            if self.tx.send(Item::Flush(w)).await.is_ok() {
                let _ = done.await;
            }
            self.stop();
            let _ = metrics.await;
        })
    }
}

impl Otlp {
    /// Stops the span and log export task.
    fn stop(&self) {
        let task = self
            .task
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(t) = task {
            t.abort();
        }
    }
}

impl Drop for Otlp {
    /// A shutdown cut short by its bound leaves the export task running; it ends with the
    /// exporter.
    fn drop(&mut self) {
        self.stop();
    }
}

fn attr(r: &mut SdkLogRecord, key: &'static str, v: &Value) {
    if let Some(v) = any_value(v) {
        r.add_attribute(key, v);
    }
}

/// `abalone.<field>` for the event-specific fields (a fixed set, audit-events.md §3).
fn extra_key(name: &'static str) -> &'static str {
    match name {
        "provider" => "abalone.provider",
        "reauth" => "abalone.reauth",
        "amr" => "abalone.amr",
        "auth_time" => "abalone.auth_time",
        "target_origin" => "abalone.target_origin",
        "kind" => "abalone.kind",
        "idle_timeout_s" => "abalone.idle_timeout_s",
        "absolute_expires_at" => "abalone.absolute_expires_at",
        "count" => "abalone.count",
        "application" => "abalone.application",
        "policy_rule" => "abalone.policy_rule",
        "claim" => "abalone.claim",
        "picture" => "abalone.picture",
        "client_cert" => "abalone.client_cert",
        "duration_s" => "abalone.duration_s",
        "operation" => "abalone.operation",
        "suppressed" => "abalone.suppressed",
        "config_sha256" => "abalone.config_sha256",
        "routes" => "abalone.routes",
        "applications" => "abalone.applications",
        "binary_version" => "abalone.binary_version",
        "keys" => "abalone.keys",
        "filter" => "abalone.filter",
        "errors" => "abalone.errors",
        "operator" => "abalone.operator",
        _ => "abalone.other",
    }
}

#[cfg(test)]
mod tests {
    use super::endpoint_allowed;

    #[test]
    fn endpoints_need_tls_off_loopback() {
        for url in [
            "https://otel.example.com:4318",
            "HTTPS://otel.example.com/",
            "http://localhost:4318",
            "http://LOCALHOST",
            "http://127.0.0.1:4318/v1/traces",
            "http://127.9.9.9",
            "http://[::1]:4318",
        ] {
            assert!(endpoint_allowed(url, false), "{url} must be accepted");
        }
        for url in [
            "http://otel.observability.svc:4318",
            "http://10.0.0.5:4318",
            "http://localhost.example.com",
            "http://127.0.0.1.example.com",
            "http://localhost@otel.example.com",
            "http://u:p@localhost:4318",
            "https://token@otel.example.com",
            "http://[::ffff:10.0.0.5]",
            "http://[::1",
            "grpc://localhost:4317",
            "localhost:4318",
            "http://",
        ] {
            assert!(!endpoint_allowed(url, false), "{url} must be refused");
        }
        assert!(endpoint_allowed("http://otel.observability.svc:4318", true));
        assert!(!endpoint_allowed("http://u:p@otel.example.com", true));
    }
}
