//! Prometheus metrics on the internal listener (ADR 0013, endpoints.md §6) and, when OTLP
//! export is on, the same instruments over OTLP ([`otel`], audit-events.md §6). Label
//! values come only from configuration (route, application, provider ids) and fixed sets
//! (outcome and reason codes, status classes, record types): never from request data.

pub mod otel;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use opentelemetry::metrics::Meter;
use prometheus_client::encoding::text::encode;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::metrics::histogram::{Histogram, exponential_buckets};
use prometheus_client::registry::Registry;

type L1 = [(&'static str, String); 1];
type L2 = [(&'static str, String); 2];
type L3 = [(&'static str, String); 3];

/// Descriptions, the same in the Prometheus exposition and the OTLP export.
pub(crate) mod help {
    pub(crate) const REQUESTS: &str =
        "Requests on the public listener, by route, outcome and status class";
    pub(crate) const REQUEST_DURATION: &str = "Time to the response head, by route";
    pub(crate) const ROUTE_UNSTABLE: &str =
        "Requests refused by route stability (routing.md §3.1), by the route their path selected";
    pub(crate) const LONG_LIVED_CLOSED: &str =
        "Upgraded connections and streaming responses ended, by route, kind and reason";
    pub(crate) const AUDIT_EVENTS: &str = "Audit events emitted, by event type and outcome";
    pub(crate) const AUDIT_WRITE_FAILURES: &str = "Audit lines that could not be written to stdout";
    pub(crate) const STORE_UP: &str = "1 if the last session store operation succeeded, else 0";
    pub(crate) const STORE_INTEGRITY_FAILURES: &str =
        "Store values that failed to open, by record type (endpoints.md §7.2)";
    pub(crate) const LOOKUP_REQUESTS: &str = "Lookup API requests, by application and status";
    pub(crate) const LOGIN_RATE_LIMITED: &str = "Login starts refused by login_starts_per_ip";
    pub(crate) const REQUEST_LIMITED: &str = "Requests over a configured request limit, by limit, route and action (observe: let through)";
    pub(crate) const OTLP_DROPPED: &str =
        "Log records and spans not exported over OTLP: the queue was full or the export failed";
    pub(crate) const INTERNAL_ERRORS: &str =
        "Abalone's own errors (audit-events.md §8), by code: panics and failed internal checks";
    pub(crate) const ERROR_REPORTS_DROPPED: &str = "Internal errors not delivered to Sentry or GlitchTip: the queue was full or the server refused them";
}

/// Store integrity failures counted outside telemetry (by the session store's sealer):
/// `(record type, failures so far)` for every record type, always in the same order. Read
/// whenever metrics are collected, by a Prometheus scrape or an OTLP export.
pub type IntegritySource = Arc<dyn Fn() -> Vec<(&'static str, u64)> + Send + Sync>;

/// Counters kept elsewhere and read at collection time.
#[derive(Default)]
pub(crate) struct Sources {
    integrity: OnceLock<IntegritySource>,
    reports_dropped: OnceLock<Arc<AtomicU64>>,
}

impl std::fmt::Debug for Sources {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sources")
            .field("integrity", &self.integrity.get().is_some())
            .finish()
    }
}

impl Sources {
    fn integrity(&self) -> Vec<(&'static str, u64)> {
        self.integrity.get().map(|f| f()).unwrap_or_default()
    }

    fn reports_dropped(&self) -> u64 {
        self.reports_dropped
            .get()
            .map_or(0, |n| n.load(Ordering::Relaxed))
    }
}

/// 1 ms to about 65 s.
fn duration_buckets() -> impl Iterator<Item = f64> {
    exponential_buckets(0.001, 2.0, 17)
}

fn duration_histogram() -> Histogram {
    Histogram::new(duration_buckets())
}

/// `"none"` stands for an absent identifier.
fn id_or_none(id: Option<&str>) -> String {
    id.unwrap_or("none").to_owned()
}

/// `2xx`, `3xx`… ; `reset` for a stream reset without a response.
#[must_use]
pub fn status_class(status: u16) -> &'static str {
    match status {
        100..=199 => "1xx",
        200..=299 => "2xx",
        300..=399 => "3xx",
        400..=499 => "4xx",
        500..=599 => "5xx",
        _ => "reset",
    }
}

/// Every metric Abalone exports.
#[derive(Debug)]
pub struct Metrics {
    registry: Registry,
    requests: Family<L3, Counter>,
    request_duration: Family<L1, Histogram, fn() -> Histogram>,
    route_unstable: Family<L1, Counter>,
    long_lived_closed: Family<L3, Counter>,
    audit_events: Family<L2, Counter>,
    audit_dropped: Counter,
    store_up: Gauge,
    store_integrity: Family<L1, Counter>,
    integrity_seen: [AtomicU64; 16],
    lookup_requests: Family<L2, Counter>,
    login_rate_limited: Counter,
    request_limited: Family<L3, Counter>,
    otlp_dropped: Counter,
    internal_errors: Family<L1, Counter>,
    reports_dropped: Counter,
    reports_dropped_seen: AtomicU64,
    sources: Arc<Sources>,
    /// The OTLP instruments, when OTLP export is on.
    otel: Option<otel::Instruments>,
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

impl Metrics {
    /// Prometheus only.
    #[must_use]
    pub fn new() -> Self {
        Self::with_meter(None)
    }

    /// With a `meter` (OTLP export on), every instrument is also recorded for OTLP, under
    /// the name of its Prometheus samples, with the same description, unit and labels.
    #[must_use]
    pub fn with_meter(meter: Option<&Meter>) -> Self {
        let mut registry = Registry::with_prefix("abalone");
        let requests = Family::<L3, Counter>::default();
        let request_duration =
            Family::<L1, Histogram, fn() -> Histogram>::new_with_constructor(duration_histogram);
        let route_unstable = Family::<L1, Counter>::default();
        let long_lived_closed = Family::<L3, Counter>::default();
        let audit_events = Family::<L2, Counter>::default();
        let audit_dropped = Counter::default();
        let store_up = Gauge::default();
        let store_integrity = Family::<L1, Counter>::default();
        let lookup_requests = Family::<L2, Counter>::default();
        let login_rate_limited = Counter::default();
        let request_limited = Family::<L3, Counter>::default();
        let otlp_dropped = Counter::default();
        let internal_errors = Family::<L1, Counter>::default();
        let reports_dropped = Counter::default();
        registry.register("requests", help::REQUESTS, requests.clone());
        registry.register(
            "request_duration_seconds",
            help::REQUEST_DURATION,
            request_duration.clone(),
        );
        registry.register(
            "route_unstable",
            help::ROUTE_UNSTABLE,
            route_unstable.clone(),
        );
        registry.register(
            "long_lived_closed",
            help::LONG_LIVED_CLOSED,
            long_lived_closed.clone(),
        );
        registry.register("audit_events", help::AUDIT_EVENTS, audit_events.clone());
        registry.register(
            "audit_write_failures",
            help::AUDIT_WRITE_FAILURES,
            audit_dropped.clone(),
        );
        registry.register("store_up", help::STORE_UP, store_up.clone());
        registry.register(
            "store_integrity_failures",
            help::STORE_INTEGRITY_FAILURES,
            store_integrity.clone(),
        );
        registry.register(
            "lookup_requests",
            help::LOOKUP_REQUESTS,
            lookup_requests.clone(),
        );
        registry.register(
            "login_rate_limited",
            help::LOGIN_RATE_LIMITED,
            login_rate_limited.clone(),
        );
        registry.register(
            "request_limited",
            help::REQUEST_LIMITED,
            request_limited.clone(),
        );
        registry.register("otlp_dropped", help::OTLP_DROPPED, otlp_dropped.clone());
        registry.register(
            "internal_errors",
            help::INTERNAL_ERRORS,
            internal_errors.clone(),
        );
        registry.register(
            "error_reports_dropped",
            help::ERROR_REPORTS_DROPPED,
            reports_dropped.clone(),
        );
        store_up.set(1);
        let sources = Arc::new(Sources::default());
        let otel = meter.map(|m| otel::Instruments::new(m, Arc::clone(&sources)));
        Self {
            registry,
            requests,
            request_duration,
            route_unstable,
            long_lived_closed,
            audit_events,
            audit_dropped,
            store_up,
            store_integrity,
            integrity_seen: Default::default(),
            lookup_requests,
            login_rate_limited,
            request_limited,
            otlp_dropped,
            internal_errors,
            reports_dropped,
            reports_dropped_seen: AtomicU64::new(0),
            sources,
            otel,
        }
    }

    /// A finished request; `secs` is the time to its response head (or reset). A
    /// `route_unstable` outcome also counts in `abalone_route_unstable_total{route}`.
    pub fn request(&self, route: Option<&str>, outcome: &'static str, status: u16, secs: f64) {
        let route = id_or_none(route);
        let class = status_class(status);
        if let Some(o) = &self.otel {
            o.request(&route, outcome, class, secs);
        }
        self.requests
            .get_or_create(&[
                ("route", route.clone()),
                ("outcome", outcome.to_owned()),
                ("status_class", class.to_owned()),
            ])
            .inc();
        if outcome == "route_unstable" {
            self.route_unstable
                .get_or_create(&[("route", route.clone())])
                .inc();
        }
        self.request_duration
            .get_or_create(&[("route", route)])
            .observe(secs);
    }

    /// A long-lived connection ended.
    pub fn long_lived(&self, route: &str, kind: &'static str, reason: &'static str) {
        if let Some(o) = &self.otel {
            o.long_lived(route, kind, reason);
        }
        self.long_lived_closed
            .get_or_create(&[
                ("route", route.to_owned()),
                ("kind", kind.to_owned()),
                ("reason", reason.to_owned()),
            ])
            .inc();
    }

    pub(crate) fn audit_event(&self, event: &'static str, outcome: &'static str) {
        if let Some(o) = &self.otel {
            o.audit_event(event, outcome);
        }
        self.audit_events
            .get_or_create(&[("event", event.to_owned()), ("outcome", outcome.to_owned())])
            .inc();
    }

    pub(crate) fn audit_write_failed(&self) {
        if let Some(o) = &self.otel {
            o.audit_write_failed();
        }
        self.audit_dropped.inc();
    }

    /// Records whether the store answered.
    pub fn store_available(&self, up: bool) {
        if let Some(o) = &self.otel {
            o.store_available(up);
        }
        self.store_up.set(i64::from(up));
    }

    /// The current value of `abalone_store_up`.
    #[must_use]
    pub fn store_is_up(&self) -> bool {
        self.store_up.get() == 1
    }

    /// Where `abalone_store_integrity_failures_total{type}` comes from: the session store's
    /// own counters, read at every collection (Prometheus scrape, OTLP export). Set once;
    /// later calls are ignored.
    pub fn set_integrity_source(&self, source: IntegritySource) {
        let _ = self.sources.integrity.set(source);
    }

    /// Where `abalone_error_reports_dropped_total` comes from: the reporter's own count.
    pub(crate) fn set_reports_dropped(&self, dropped: Arc<AtomicU64>) {
        let _ = self.sources.reports_dropped.set(dropped);
    }

    /// An internal error (audit-events.md §8); `code` is from its fixed set.
    pub fn internal_error(&self, code: &'static str) {
        if let Some(o) = &self.otel {
            o.internal_error(code);
        }
        self.internal_errors
            .get_or_create(&[("code", code.to_owned())])
            .inc();
    }

    /// Brings the Prometheus counters fed by [`Self::set_integrity_source`] and the error
    /// reporter up to date
    /// (before a scrape; the OTLP export reads the source itself).
    pub(crate) fn sync_sources(&self) {
        for (slot, (record_type, total)) in self.sources.integrity().into_iter().enumerate() {
            self.sync_integrity(slot, record_type, total);
        }
        let total = self.sources.reports_dropped();
        let before = self.reports_dropped_seen.swap(total, Ordering::Relaxed);
        self.reports_dropped.inc_by(total.saturating_sub(before));
    }

    /// Brings `store_integrity_failures{type}` up to `total`. `slot` is the record type's
    /// position in the source.
    fn sync_integrity(&self, slot: usize, record_type: &'static str, total: u64) {
        let Some(seen) = self.integrity_seen.get(slot) else {
            return;
        };
        let before = seen.swap(total, Ordering::Relaxed);
        let c = self
            .store_integrity
            .get_or_create(&[("type", record_type.to_owned())]);
        if total > before {
            c.inc_by(total.saturating_sub(before));
        }
    }

    /// A lookup API answer.
    pub fn lookup(&self, application: Option<&str>, status: u16) {
        let application = id_or_none(application);
        let status = status.to_string();
        if let Some(o) = &self.otel {
            o.lookup(&application, &status);
        }
        self.lookup_requests
            .get_or_create(&[("application", application), ("status", status)])
            .inc();
    }

    pub fn login_rate_limited(&self) {
        if let Some(o) = &self.otel {
            o.login_rate_limited();
        }
        self.login_rate_limited.inc();
    }

    /// A request over the limit `limit`; `action` tells whether it was refused
    /// (`enforce`) or let through (`observe`).
    pub fn request_limited(&self, limit: &str, route: &str, action: &'static str) {
        if let Some(o) = &self.otel {
            o.request_limited(limit, route, action);
        }
        self.request_limited
            .get_or_create(&[
                ("limit", limit.to_owned()),
                ("route", route.to_owned()),
                ("action", action.to_owned()),
            ])
            .inc();
    }

    /// Records dropped by the OTLP queue since the last call. Over OTLP the exporter
    /// observes its own total (`otlp.rs`).
    pub fn otlp_dropped(&self, n: u64) {
        self.otlp_dropped.inc_by(n);
    }

    /// The OpenMetrics text exposition.
    #[must_use]
    pub fn encode(&self) -> String {
        let mut out = String::new();
        if encode(&mut out, &self.registry).is_err() {
            out.clear();
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_are_fixed_sets() {
        let m = Metrics::new();
        m.request(Some("wiki"), "forwarded", 200, 0.01);
        m.request(None, "no_route", 404, 0.0);
        let totals = Arc::new(std::sync::Mutex::new(vec![("central", 3), ("hop", 0)]));
        let t = Arc::clone(&totals);
        m.set_integrity_source(Arc::new(move || t.lock().unwrap().clone()));
        m.sync_sources();
        m.sync_sources();
        totals.lock().unwrap()[0].1 = 5;
        m.sync_sources();
        m.store_available(false);
        let text = m.encode();
        assert!(text.contains(
            "abalone_requests_total{route=\"wiki\",outcome=\"forwarded\",status_class=\"2xx\"} 1"
        ));
        assert!(text.contains("route=\"none\""));
        assert!(text.contains("abalone_store_integrity_failures_total{type=\"central\"} 5"));
        assert!(text.contains("abalone_store_integrity_failures_total{type=\"hop\"} 0"));
        assert!(text.contains("abalone_store_up 0"));
        assert!(!text.contains("abalone_route_unstable_total{"));
    }

    #[test]
    fn route_unstable_carries_the_route() {
        let m = Metrics::new();
        m.request(Some("api"), "route_unstable", 400, 0.0);
        m.request(Some("api"), "route_unstable", 400, 0.0);
        m.request(Some("api"), "bad_request", 400, 0.0);
        let text = m.encode();
        assert!(
            text.contains("abalone_route_unstable_total{route=\"api\"} 2"),
            "{text}"
        );
    }

    /// Every Prometheus metric has its OTLP twin, named after its samples: a metric added
    /// to one export and not the other fails here.
    #[test]
    fn otlp_names_cover_every_prometheus_metric() {
        let m = Metrics::new();
        // A family without a sample has no `# TYPE` line.
        m.request(None, "no_route", 404, 0.0);
        m.request(Some("api"), "route_unstable", 400, 0.0);
        m.long_lived("wiki", "websocket", "recheck_denied");
        m.audit_event("store.unavailable", "failure");
        m.set_integrity_source(Arc::new(|| vec![("central", 0)]));
        m.sync_sources();
        m.lookup(None, 401);
        m.request_limited("per-client", "wiki", "enforce");
        m.internal_error("panic");
        let text = m.encode();
        let mut prometheus: Vec<String> = text
            .lines()
            .filter_map(|l| l.strip_prefix("# TYPE "))
            .map(|l| {
                let (name, kind) = l.split_once(' ').unwrap();
                match kind {
                    "counter" => format!("{name}_total"),
                    _ => name.to_owned(),
                }
            })
            .collect();
        prometheus.sort();
        let mut otlp: Vec<String> = otel::NAMES.iter().map(|n| (*n).to_owned()).collect();
        otlp.sort();
        assert_eq!(prometheus, otlp);
    }
}
