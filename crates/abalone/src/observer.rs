//! The proxy's [`Observer`]: request and long-lived connection metrics, request spans for
//! OTLP, and the forwarded `traceparent` (ADR 0013). Abalone starts its own trace per
//! request: the trace ID is the request ID and the span ID is derived from it, so the
//! forwarded header, the exported span and the request's audit records agree.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::panic::Location;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use abalone_core::units::Id;
use abalone_proxy::Observer;
use abalone_proxy::observe::{LongLivedKind, LongLivedSummary, RequestId, RequestSummary};
use abalone_telemetry::{InternalError, Level, LogValue, SpanRecord, Telemetry, span_id_for};
use http::HeaderValue;

/// The refused address of an upstream is logged at most this often, as `store.unavailable`
/// is (audit-events.md §3): requests must not be able to fill the log.
const REFUSAL_LOG_INTERVAL: Duration = Duration::from_secs(10);

/// Telemetry observer.
#[derive(Debug)]
pub struct TelemetryObserver {
    telemetry: Arc<Telemetry>,
    /// Per upstream: when its refused address was last logged, and how many refusals
    /// were not logged since.
    refusals: Mutex<BTreeMap<Id, (Instant, u64)>>,
}

impl TelemetryObserver {
    #[must_use]
    pub fn new(telemetry: Arc<Telemetry>) -> Self {
        Self {
            telemetry,
            refusals: Mutex::default(),
        }
    }

    /// How many refusals went unlogged since the last line, if one is due now.
    fn refusal_due(&self, upstream: &Id, now: Instant) -> Option<u64> {
        let mut refusals = self.refusals.lock().unwrap_or_else(PoisonError::into_inner);
        match refusals.get_mut(upstream) {
            Some((last, suppressed))
                if now.saturating_duration_since(*last) < REFUSAL_LOG_INTERVAL =>
            {
                *suppressed = suppressed.saturating_add(1);
                None
            }
            Some((last, suppressed)) => {
                *last = now;
                Some(std::mem::take(suppressed))
            }
            None => {
                refusals.insert(upstream.clone(), (now, 0));
                Some(0)
            }
        }
    }
}

fn method_name(m: &http::Method) -> &'static str {
    match *m {
        http::Method::GET => "GET",
        http::Method::HEAD => "HEAD",
        http::Method::POST => "POST",
        http::Method::PUT => "PUT",
        http::Method::DELETE => "DELETE",
        http::Method::PATCH => "PATCH",
        http::Method::OPTIONS => "OPTIONS",
        http::Method::TRACE => "TRACE",
        http::Method::CONNECT => "CONNECT",
        // Extension methods are request data: never exported verbatim.
        _ => "_OTHER",
    }
}

impl Observer for TelemetryObserver {
    fn request_finished(&self, summary: &RequestSummary) {
        let route = summary.route.as_ref().map(|r| r.as_str().to_owned());
        self.telemetry.metrics().request(
            route.as_deref(),
            summary.outcome.code(),
            summary.status,
            summary.head_duration.as_secs_f64(),
        );
        if let Some(id) = summary.request_id
            && self.telemetry.exporting()
        {
            let end = SystemTime::now();
            self.telemetry.span(&SpanRecord {
                request_id: id.0,
                method: method_name(&summary.method),
                upstream: summary.upstream.as_ref().map(|u| u.as_str().to_owned()),
                canonical_path: summary.route.as_ref().and(summary.canonical_path.clone()),
                route,
                status: summary.status,
                start: end.checked_sub(summary.duration).unwrap_or(end),
                end,
            });
        }
    }

    fn long_lived_closed(&self, summary: &LongLivedSummary) {
        let kind = match summary.kind {
            LongLivedKind::WebSocket => "websocket",
            LongLivedKind::Streaming => "streaming",
        };
        self.telemetry
            .metrics()
            .long_lived(summary.route.as_str(), kind, summary.reason.code());
    }

    fn upstream_address_refused(&self, upstream: &Id, address: IpAddr) {
        let Some(suppressed) = self.refusal_due(upstream, Instant::now()) else {
            return;
        };
        self.telemetry.log(
            Level::Warn,
            "upstream connection refused: allow_plaintext accepts private addresses only",
            &[
                ("upstream", LogValue::Config(upstream.to_string())),
                ("address", LogValue::Config(address.to_string())),
                ("suppressed", LogValue::U64(suppressed)),
            ],
        );
    }

    fn internal_error(
        &self,
        request_id: Option<&RequestId>,
        code: &'static str,
        at: &'static Location<'static>,
    ) {
        self.telemetry.internal_error(&InternalError::new(
            code,
            at,
            request_id.map(RequestId::hex),
        ));
    }

    fn traceparent(&self, request_id: &RequestId) -> Option<HeaderValue> {
        let span = span_id_for(&request_id.0);
        let mut span_hex = String::with_capacity(16);
        for b in span {
            span_hex.push_str(&format!("{b:02x}"));
        }
        let flags = if self.telemetry.exporting() {
            "01"
        } else {
            "00"
        };
        HeaderValue::from_str(&format!("00-{}-{span_hex}-{flags}", request_id.hex())).ok()
    }
}

#[cfg(test)]
mod tests {
    use abalone_telemetry::{Capture, LineWriter, SinkContext};

    use super::*;

    struct Shared(Arc<Capture>);

    impl LineWriter for Shared {
        fn write_line(&self, line: &str) -> bool {
            self.0.write_line(line)
        }
    }

    #[test]
    fn refused_addresses_are_logged_at_intervals() {
        let log = Arc::new(Capture::default());
        let o = TelemetryObserver::new(Arc::new(Telemetry::new(
            SinkContext::default(),
            &abalone_core::secret::Key32::new([7; 32]),
            Level::Info,
            Box::new(Shared(Arc::clone(&log))),
            None,
        )));
        let (a, b): (Id, Id) = ("umami".parse().unwrap(), "other".parse().unwrap());
        for _ in 0..3 {
            o.upstream_address_refused(&a, "169.254.169.254".parse().unwrap());
        }
        let lines = log.lines();
        assert_eq!(lines.len(), 1, "{lines:?}");
        let line: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
        assert_eq!(line["level"], "warn");
        assert_eq!(line["upstream"], "umami");
        assert_eq!(line["address"], "169.254.169.254");
        assert_eq!(line["suppressed"], 0);
        assert!(line.get("schema").is_none());

        // Another upstream has its own interval; the next line counts what was dropped.
        let now = Instant::now();
        assert_eq!(o.refusal_due(&b, now), Some(0));
        let later = now.checked_add(REFUSAL_LOG_INTERVAL).unwrap();
        assert_eq!(o.refusal_due(&a, later), Some(2));
        assert_eq!(o.refusal_due(&a, later), None);
    }
}
