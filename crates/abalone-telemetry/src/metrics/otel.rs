//! The OTLP side of [`super::Metrics`] (ADR 0013, audit-events.md §6): every Prometheus
//! instrument again, named after its Prometheus samples (`abalone_requests_total`, …), with
//! the same description, unit and labels. Recorded next to the Prometheus instruments, so
//! both exports count the same events; exported by the OTLP exporter's periodic reader
//! (`otlp.rs`).

use std::sync::Arc;

use opentelemetry::KeyValue;
use opentelemetry::metrics::{Counter, Gauge, Histogram, Meter};

use super::{Sources, help};

/// `abalone_requests_total{route,outcome,status_class}`.
pub const REQUESTS: &str = "abalone_requests_total";
/// `abalone_request_duration_seconds{route}` (histogram, seconds).
pub const REQUEST_DURATION: &str = "abalone_request_duration_seconds";
/// `abalone_route_unstable_total{route}`.
pub const ROUTE_UNSTABLE: &str = "abalone_route_unstable_total";
/// `abalone_long_lived_closed_total{route,kind,reason}`.
pub const LONG_LIVED_CLOSED: &str = "abalone_long_lived_closed_total";
/// `abalone_audit_events_total{event,outcome}`.
pub const AUDIT_EVENTS: &str = "abalone_audit_events_total";
/// `abalone_audit_write_failures_total`.
pub const AUDIT_WRITE_FAILURES: &str = "abalone_audit_write_failures_total";
/// `abalone_store_up` (gauge).
pub const STORE_UP: &str = "abalone_store_up";
/// `abalone_store_integrity_failures_total{type}`.
pub const STORE_INTEGRITY_FAILURES: &str = "abalone_store_integrity_failures_total";
/// `abalone_lookup_requests_total{application,status}`.
pub const LOOKUP_REQUESTS: &str = "abalone_lookup_requests_total";
/// `abalone_login_rate_limited_total`.
pub const LOGIN_RATE_LIMITED: &str = "abalone_login_rate_limited_total";
/// `abalone_request_limited_total{limit,route,action}`.
pub const REQUEST_LIMITED: &str = "abalone_request_limited_total";
/// `abalone_otlp_dropped_total`: observed by the OTLP exporter itself (`otlp.rs`), which
/// is the one that counts the drops.
pub const OTLP_DROPPED: &str = "abalone_otlp_dropped_total";
/// `abalone_internal_errors_total{code}`.
pub const INTERNAL_ERRORS: &str = "abalone_internal_errors_total";
/// `abalone_error_reports_dropped_total`.
pub const ERROR_REPORTS_DROPPED: &str = "abalone_error_reports_dropped_total";

/// Every OTLP metric name, one per Prometheus metric.
pub const NAMES: [&str; 14] = [
    REQUESTS,
    REQUEST_DURATION,
    ROUTE_UNSTABLE,
    LONG_LIVED_CLOSED,
    AUDIT_EVENTS,
    AUDIT_WRITE_FAILURES,
    STORE_UP,
    STORE_INTEGRITY_FAILURES,
    LOOKUP_REQUESTS,
    LOGIN_RATE_LIMITED,
    REQUEST_LIMITED,
    OTLP_DROPPED,
    INTERNAL_ERRORS,
    ERROR_REPORTS_DROPPED,
];

/// Upper bounds of the fixed label sets (audit-events.md §4: label values come only from
/// configuration and fixed sets), each above the set's current size so that a code added
/// later does not overflow. The sets: request outcome codes (15), status classes
/// ([`super::status_class`], 6), long-lived connection kinds (2) and close reasons (5),
/// audit event types (20) and outcomes (3), lookup API statuses (fewer than 16), store
/// record types (11).
const OUTCOMES: usize = 32;
const STATUS_CLASSES: usize = 6;
const LONG_LIVED_KINDS: usize = 4;
const CLOSE_REASONS: usize = 16;
const AUDIT_EVENT_TYPES: usize = 64;
const AUDIT_OUTCOMES: usize = 4;
const LOOKUP_STATUSES: usize = 16;
const RECORD_TYPES: usize = 16;
/// The SDK's own default; no stream gets less.
const SDK_DEFAULT_LIMIT: usize = 2_000;
/// No stream gets more (about 5,000 routes for `abalone_requests_total`): the SDK reserves
/// room for the whole limit up front.
pub const MAX_SERIES: usize = 1_000_000;

/// The label sets that depend on the configuration, which bound every OTLP metric stream's
/// cardinality (CX-ST-03). The OpenTelemetry SDK keeps at most a fixed number of label
/// combinations per stream (2,000 by default) and merges the excess into one series
/// labelled `otel.metric.overflow=true`; each stream's limit is set to the number of
/// combinations its labels can take, so nothing merges and the OTLP export keeps
/// matching `/metrics`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SeriesBounds {
    /// Configured routes (`route` label; `none` comes on top).
    pub routes: usize,
    /// Configured applications (`application` label of the lookup API; `none` on top).
    pub applications: usize,
}

impl SeriesBounds {
    #[must_use]
    pub fn from_config(c: &abalone_core::config::Config) -> Self {
        Self {
            routes: c.routes.len(),
            applications: c.applications.len(),
        }
    }

    /// The cardinality limit of the OTLP stream `instrument` (one of [`NAMES`]): how many
    /// label combinations it can have, at least the SDK's default and at most
    /// [`MAX_SERIES`].
    #[must_use]
    pub fn cardinality_limit(&self, instrument: &str) -> usize {
        let routes = self.routes.saturating_add(1);
        let applications = self.applications.saturating_add(1);
        let combinations = match instrument {
            REQUESTS => routes
                .saturating_mul(OUTCOMES)
                .saturating_mul(STATUS_CLASSES),
            REQUEST_DURATION | ROUTE_UNSTABLE => routes,
            LONG_LIVED_CLOSED => routes
                .saturating_mul(LONG_LIVED_KINDS)
                .saturating_mul(CLOSE_REASONS),
            AUDIT_EVENTS => AUDIT_EVENT_TYPES.saturating_mul(AUDIT_OUTCOMES),
            STORE_INTEGRITY_FAILURES => RECORD_TYPES,
            LOOKUP_REQUESTS => applications.saturating_mul(LOOKUP_STATUSES),
            // A limit has one action, so each route has one series per limit it names.
            REQUEST_LIMITED => routes.saturating_mul(abalone_core::validate::MAX_LIMITS_PER_ROUTE),
            _ => 1,
        };
        combinations.clamp(SDK_DEFAULT_LIMIT, MAX_SERIES)
    }
}

/// The synchronous OTLP instruments. `abalone_store_integrity_failures_total` and
/// `abalone_error_reports_dropped_total` are observable counters reading [`Sources`] at each
/// collection, like a Prometheus scrape.
#[derive(Debug)]
pub(super) struct Instruments {
    requests: Counter<u64>,
    request_duration: Histogram<f64>,
    route_unstable: Counter<u64>,
    long_lived_closed: Counter<u64>,
    audit_events: Counter<u64>,
    audit_write_failures: Counter<u64>,
    store_up: Gauge<i64>,
    lookup_requests: Counter<u64>,
    login_rate_limited: Counter<u64>,
    request_limited: Counter<u64>,
    internal_errors: Counter<u64>,
}

impl Instruments {
    pub(super) fn new(meter: &Meter, sources: Arc<Sources>) -> Self {
        let counter = |name: &'static str, description: &'static str| {
            meter
                .u64_counter(name)
                .with_description(description)
                .build()
        };
        let reports = Arc::clone(&sources);
        meter
            .u64_observable_counter(ERROR_REPORTS_DROPPED)
            .with_description(help::ERROR_REPORTS_DROPPED)
            .with_callback(move |o| o.observe(reports.reports_dropped(), &[]))
            .build();
        meter
            .u64_observable_counter(STORE_INTEGRITY_FAILURES)
            .with_description(help::STORE_INTEGRITY_FAILURES)
            .with_callback(move |o| {
                for (record_type, total) in sources.integrity() {
                    o.observe(total, &[KeyValue::new("type", record_type)]);
                }
            })
            .build();
        let store_up = meter
            .i64_gauge(STORE_UP)
            .with_description(help::STORE_UP)
            .build();
        store_up.record(1, &[]);
        Self {
            requests: counter(REQUESTS, help::REQUESTS),
            request_duration: meter
                .f64_histogram(REQUEST_DURATION)
                .with_description(help::REQUEST_DURATION)
                .with_unit("s")
                .with_boundaries(super::duration_buckets().collect())
                .build(),
            route_unstable: counter(ROUTE_UNSTABLE, help::ROUTE_UNSTABLE),
            long_lived_closed: counter(LONG_LIVED_CLOSED, help::LONG_LIVED_CLOSED),
            audit_events: counter(AUDIT_EVENTS, help::AUDIT_EVENTS),
            audit_write_failures: counter(AUDIT_WRITE_FAILURES, help::AUDIT_WRITE_FAILURES),
            store_up,
            lookup_requests: counter(LOOKUP_REQUESTS, help::LOOKUP_REQUESTS),
            login_rate_limited: counter(LOGIN_RATE_LIMITED, help::LOGIN_RATE_LIMITED),
            request_limited: counter(REQUEST_LIMITED, help::REQUEST_LIMITED),
            internal_errors: counter(INTERNAL_ERRORS, help::INTERNAL_ERRORS),
        }
    }

    pub(super) fn request(
        &self,
        route: &str,
        outcome: &'static str,
        class: &'static str,
        secs: f64,
    ) {
        self.requests.add(
            1,
            &[
                KeyValue::new("route", route.to_owned()),
                KeyValue::new("outcome", outcome),
                KeyValue::new("status_class", class),
            ],
        );
        self.request_duration
            .record(secs, &[KeyValue::new("route", route.to_owned())]);
        if outcome == "route_unstable" {
            self.route_unstable
                .add(1, &[KeyValue::new("route", route.to_owned())]);
        }
    }

    pub(super) fn long_lived(&self, route: &str, kind: &'static str, reason: &'static str) {
        self.long_lived_closed.add(
            1,
            &[
                KeyValue::new("route", route.to_owned()),
                KeyValue::new("kind", kind),
                KeyValue::new("reason", reason),
            ],
        );
    }

    pub(super) fn audit_event(&self, event: &'static str, outcome: &'static str) {
        self.audit_events.add(
            1,
            &[
                KeyValue::new("event", event),
                KeyValue::new("outcome", outcome),
            ],
        );
    }

    pub(super) fn audit_write_failed(&self) {
        self.audit_write_failures.add(1, &[]);
    }

    pub(super) fn store_available(&self, up: bool) {
        self.store_up.record(i64::from(up), &[]);
    }

    pub(super) fn lookup(&self, application: &str, status: &str) {
        self.lookup_requests.add(
            1,
            &[
                KeyValue::new("application", application.to_owned()),
                KeyValue::new("status", status.to_owned()),
            ],
        );
    }

    pub(super) fn internal_error(&self, code: &'static str) {
        self.internal_errors.add(1, &[KeyValue::new("code", code)]);
    }

    pub(super) fn login_rate_limited(&self) {
        self.login_rate_limited.add(1, &[]);
    }

    pub(super) fn request_limited(&self, limit: &str, route: &str, action: &'static str) {
        self.request_limited.add(
            1,
            &[
                KeyValue::new("limit", limit.to_owned()),
                KeyValue::new("route", route.to_owned()),
                KeyValue::new("action", action),
            ],
        );
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::arithmetic_side_effects)]

    use super::*;

    /// CX-ST-03: every stream's limit covers every label combination the configuration
    /// allows, never below the SDK's default nor above [`MAX_SERIES`].
    #[test]
    fn cardinality_limits_follow_the_configuration() {
        let none = SeriesBounds::default();
        for name in NAMES {
            assert_eq!(none.cardinality_limit(name), 2_000, "{name}");
        }
        let b = SeriesBounds {
            routes: 30,
            applications: 200,
        };
        assert_eq!(b.cardinality_limit(REQUESTS), 31 * 32 * 6);
        assert_eq!(b.cardinality_limit(REQUEST_DURATION), 2_000);
        assert_eq!(b.cardinality_limit(LONG_LIVED_CLOSED), 2_000);
        assert_eq!(b.cardinality_limit(LOOKUP_REQUESTS), 201 * 16);
        assert_eq!(b.cardinality_limit(AUDIT_EVENTS), 2_000);
        assert_eq!(b.cardinality_limit(STORE_INTEGRITY_FAILURES), 2_000);
        assert_eq!(b.cardinality_limit(STORE_UP), 2_000);
        let b = SeriesBounds {
            routes: 3_000,
            applications: 0,
        };
        assert_eq!(b.cardinality_limit(REQUEST_DURATION), 3_001);
        assert_eq!(b.cardinality_limit(ROUTE_UNSTABLE), 3_001);
        assert_eq!(b.cardinality_limit(LONG_LIVED_CLOSED), 3_001 * 4 * 16);
        assert_eq!(b.cardinality_limit(REQUESTS), 3_001 * 32 * 6);
        assert_eq!(b.cardinality_limit(REQUEST_LIMITED), 3_001 * 4);
        let huge = SeriesBounds {
            routes: usize::MAX,
            applications: usize::MAX,
        };
        for name in NAMES {
            assert!(huge.cardinality_limit(name) <= MAX_SERIES, "{name}");
        }
        assert_eq!(huge.cardinality_limit(REQUESTS), MAX_SERIES);
    }

    /// The status classes fit their bound (the other fixed sets are defined in the crates
    /// that record them).
    #[test]
    fn fixed_set_bounds_hold() {
        let classes: std::collections::BTreeSet<&str> = [0, 100, 200, 300, 400, 500, 600, 999]
            .into_iter()
            .map(super::super::status_class)
            .collect();
        assert!(classes.len() <= STATUS_CLASSES);
    }
}
