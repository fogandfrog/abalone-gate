//! OTLP metric export (ADR 0013, audit-events.md §6) against an in-process collector stub:
//! the export request carries the Prometheus instruments again, with the same names,
//! descriptions, labels, values and histogram buckets as `/metrics`.
#![allow(
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::type_complexity
)]

use std::collections::{BTreeMap, BTreeSet};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use abalone_core::secret::Key32;
use abalone_telemetry::metrics::otel;
use abalone_telemetry::otlp::{Otlp, SeriesBounds};
use abalone_telemetry::{Envelope, Event, Level, LineWriter, LogValue, SinkContext, Telemetry};
use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
use opentelemetry_proto::tonic::common::v1::{KeyValue, any_value};
use opentelemetry_proto::tonic::metrics::v1::{
    AggregationTemporality, NumberDataPoint, metric, number_data_point,
};
use prost::Message as _;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

type Received = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

/// An OTLP/HTTP collector: records each request's path and body, answers 200.
async fn collector() -> (String, Received) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let got: Received = Arc::default();
    let g = Arc::clone(&got);
    tokio::spawn(async move {
        while let Ok((conn, _)) = listener.accept().await {
            tokio::spawn(serve(conn, Arc::clone(&g)));
        }
    });
    (format!("http://{addr}"), got)
}

/// One HTTP/1.1 connection, keep-alive, bodies sized by `content-length`.
async fn serve(mut conn: TcpStream, got: Received) {
    let mut buf = Vec::new();
    loop {
        let head_end = loop {
            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
            if !read_more(&mut conn, &mut buf).await {
                return;
            }
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
        let path = head.split(' ').nth(1).unwrap_or_default().to_owned();
        let len: usize = head
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse().ok())?
            })
            .unwrap_or(0);
        while buf.len() < head_end + len {
            if !read_more(&mut conn, &mut buf).await {
                return;
            }
        }
        let body = buf[head_end..head_end + len].to_vec();
        buf.drain(..head_end + len);
        got.lock().unwrap().push((path, body));
        let ok =
            b"HTTP/1.1 200 OK\r\ncontent-type: application/x-protobuf\r\ncontent-length: 0\r\n\r\n";
        if conn.write_all(ok).await.is_err() {
            return;
        }
    }
}

async fn read_more(conn: &mut TcpStream, buf: &mut Vec<u8>) -> bool {
    let mut chunk = [0u8; 4096];
    match conn.read(&mut chunk).await {
        Ok(0) | Err(_) => false,
        Ok(n) => {
            buf.extend_from_slice(&chunk[..n]);
            true
        }
    }
}

/// Refuses every line, so `abalone_audit_write_failures_total` counts.
struct Refuse;

impl LineWriter for Refuse {
    fn write_line(&self, _: &str) -> bool {
        false
    }
}

/// `(metric name, sorted labels, value)`; for a histogram, the value is its count.
type Sample = (String, Vec<(String, String)>, String);

fn labels(text: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = text
        .split(',')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap();
            (k.to_owned(), v.trim_matches('"').to_owned())
        })
        .collect();
    out.sort();
    out
}

/// The OpenMetrics exposition's samples (histogram buckets and sums left out), its HELP
/// texts, and the `le` bounds and cumulative counts of `series`' buckets.
fn prometheus(
    text: &str,
    series: &str,
) -> (BTreeSet<Sample>, BTreeMap<String, String>, Vec<(f64, u64)>) {
    let mut samples = BTreeSet::new();
    let mut help = BTreeMap::new();
    let mut buckets = Vec::new();
    for l in text.lines() {
        if let Some(h) = l.strip_prefix("# HELP ") {
            let (name, text) = h.split_once(' ').unwrap();
            help.insert(name.to_owned(), text.to_owned());
            continue;
        }
        if l.starts_with('#') || l.is_empty() {
            continue;
        }
        let (s, value) = l.rsplit_once(' ').unwrap();
        let (name, labels_text) = match s.split_once('{') {
            Some((n, rest)) => (n, rest.trim_end_matches('}')),
            None => (s, ""),
        };
        let mut ls = labels(labels_text);
        if let Some(base) = name.strip_suffix("_bucket") {
            let le = ls.iter().position(|(k, _)| k == "le").unwrap();
            let (_, bound) = ls.remove(le);
            if base == series && ls == [("route".to_owned(), "wiki".to_owned())] && bound != "+Inf"
            {
                buckets.push((bound.parse().unwrap(), value.parse().unwrap()));
            }
            continue;
        }
        if name.ends_with("_sum") {
            continue;
        }
        let name = name.strip_suffix("_count").unwrap_or(name);
        samples.insert((name.to_owned(), ls, value.to_owned()));
    }
    (samples, help, buckets)
}

fn attrs(kvs: &[KeyValue]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = kvs
        .iter()
        .map(|kv| {
            let v = match kv.value.as_ref().and_then(|v| v.value.as_ref()) {
                Some(any_value::Value::StringValue(s)) => s.clone(),
                other => panic!("{}: {other:?}", kv.key),
            };
            (kv.key.clone(), v)
        })
        .collect();
    out.sort();
    out
}

fn number(dp: &NumberDataPoint) -> String {
    match dp.value {
        Some(number_data_point::Value::AsInt(i)) => i.to_string(),
        Some(number_data_point::Value::AsDouble(d)) => d.to_string(),
        None => panic!("no value"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn otlp_metrics_match_prometheus() {
    let (base, got) = collector().await;
    let ctx = SinkContext {
        deployment: "test".into(),
        issuer: "https://auth.example.com".into(),
        replica: "abalone-0".into(),
        log_email: false,
        operator: None,
    };
    let otlp = Otlp::new(&ctx, Some(&base)).unwrap();
    let t = Telemetry::new(
        ctx,
        &Key32::new([7; 32]),
        Level::Info,
        Box::new(Refuse),
        Some(Box::new(otlp)),
    );
    let m = t.metrics();
    m.set_integrity_source(Arc::new(|| vec![("central", 3), ("hop", 0)]));
    m.request(Some("wiki"), "forwarded", 200, 0.012);
    m.request(Some("wiki"), "forwarded", 200, 0.5);
    m.request(Some("wiki"), "denied", 403, 0.0005);
    m.request(None, "no_route", 404, 0.0);
    m.request(Some("api"), "route_unstable", 400, 0.0);
    m.long_lived("wiki", "websocket", "recheck_denied");
    m.store_available(false);
    m.lookup(Some("app"), 200);
    m.login_rate_limited();
    m.request_limited("per-client", "wiki", "observe");
    m.internal_error("panic");
    t.audit(
        Envelope::default(),
        Event::StoreUnavailable {
            operation: "login",
            reason: "timeout",
            suppressed: 0,
        },
    );
    t.sync_metrics();
    let (prom, help, prom_buckets) = prometheus(&m.encode(), otel::REQUEST_DURATION);

    // Shutdown runs a last collection and export.
    t.shutdown(Duration::from_secs(10)).await;
    let body = got
        .lock()
        .unwrap()
        .iter()
        .rev()
        .find(|(p, _)| p == "/v1/metrics")
        .map(|(_, b)| b.clone())
        .expect("no metrics exported");
    let req = ExportMetricsServiceRequest::decode(body.as_slice()).unwrap();
    assert_eq!(req.resource_metrics.len(), 1);
    let rm = &req.resource_metrics[0];
    let resource = attrs(
        &rm.resource
            .as_ref()
            .unwrap()
            .attributes
            .iter()
            .filter(|kv| kv.key != "service.version")
            .cloned()
            .collect::<Vec<_>>(),
    );
    assert_eq!(
        resource,
        [
            ("deployment.environment.name", "test"),
            ("service.instance.id", "abalone-0"),
            ("service.name", "abalone"),
        ]
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
    );

    let mut samples = BTreeSet::new();
    let mut names = BTreeSet::new();
    for sm in &rm.scope_metrics {
        assert_eq!(sm.scope.as_ref().unwrap().name, "abalone");
        for metric in &sm.metrics {
            names.insert(metric.name.as_str());
            // Prometheus: `# HELP abalone_requests <description>.` (no `_total`).
            let family = metric.name.strip_suffix("_total").unwrap_or(&metric.name);
            assert_eq!(
                help.get(family),
                Some(&format!("{}.", metric.description)),
                "{}",
                metric.name
            );
            let cumulative = i32::from(AggregationTemporality::Cumulative);
            match metric.data.as_ref().unwrap() {
                metric::Data::Sum(s) => {
                    assert!(s.is_monotonic, "{}", metric.name);
                    assert_eq!(s.aggregation_temporality, cumulative, "{}", metric.name);
                    assert!(metric.name.ends_with("_total"), "{}", metric.name);
                    assert_eq!(metric.unit, "", "{}", metric.name);
                    for dp in &s.data_points {
                        samples.insert((metric.name.clone(), attrs(&dp.attributes), number(dp)));
                    }
                }
                metric::Data::Gauge(g) => {
                    assert_eq!(metric.name, otel::STORE_UP);
                    for dp in &g.data_points {
                        samples.insert((metric.name.clone(), attrs(&dp.attributes), number(dp)));
                    }
                }
                metric::Data::Histogram(h) => {
                    assert_eq!(metric.name, otel::REQUEST_DURATION);
                    assert_eq!(metric.unit, "s");
                    assert_eq!(h.aggregation_temporality, cumulative);
                    for dp in &h.data_points {
                        let a = attrs(&dp.attributes);
                        if a == [("route".to_owned(), "wiki".to_owned())] {
                            // Same bounds, same cumulative counts as the `le` buckets.
                            let mut running = 0;
                            let otlp_buckets: Vec<(f64, u64)> = dp
                                .explicit_bounds
                                .iter()
                                .zip(&dp.bucket_counts)
                                .map(|(b, c)| {
                                    running += c;
                                    (*b, running)
                                })
                                .collect();
                            assert_eq!(otlp_buckets, prom_buckets);
                            assert_eq!(dp.count, 3);
                        }
                        samples.insert((metric.name.clone(), a, dp.count.to_string()));
                    }
                }
                other => panic!("{}: {other:?}", metric.name),
            }
        }
    }
    assert_eq!(names, BTreeSet::from(otel::NAMES));
    assert!(!prom_buckets.is_empty());
    assert_eq!(samples, prom);
}

fn context() -> SinkContext {
    SinkContext {
        deployment: "test".into(),
        issuer: "https://auth.example.com".into(),
        replica: "abalone-0".into(),
        log_email: false,
        operator: None,
    }
}

fn telemetry(otlp: Otlp) -> Telemetry {
    Telemetry::new(
        context(),
        &Key32::new([7; 32]),
        Level::Info,
        Box::new(Refuse),
        Some(Box::new(otlp)),
    )
}

/// The request outcome codes (`abalone_proxy::observe::Outcome`).
const OUTCOMES: [&str; 15] = [
    "forwarded",
    "gate",
    "request_limited",
    "endpoint",
    "no_route",
    "route_unstable",
    "bad_request",
    "method_not_allowed",
    "version_not_supported",
    "too_large",
    "upstream_error",
    "upstream_timeout",
    "upgrade_limit",
    "body_aborted",
    "internal",
];

/// One status per class: `1xx` … `5xx`, and `reset`.
const STATUSES: [u16; 6] = [101, 200, 302, 404, 503, 0];

/// Records every (route, outcome, status class) of 30 routes once: 2,700 combinations of
/// `abalone_requests_total`, above the SDK's default limit of 2,000, then shuts down (the
/// last collection is exported). Returns the Prometheus samples of that metric.
async fn export_requests(otlp: Otlp) -> BTreeSet<Sample> {
    let t = telemetry(otlp);
    let m = t.metrics();
    for r in 0..30 {
        let route = format!("route-{r}");
        for outcome in OUTCOMES {
            for status in STATUSES {
                m.request(Some(&route), outcome, status, 0.001);
            }
        }
    }
    let (prom, _, _) = prometheus(&m.encode(), otel::REQUEST_DURATION);
    let prom = prom
        .into_iter()
        .filter(|(n, _, _)| n == otel::REQUESTS)
        .collect();
    t.shutdown(Duration::from_secs(10)).await;
    prom
}

/// The `abalone_requests_total` points of the last metric export.
fn exported_requests(got: &Received) -> Vec<(Vec<KeyValue>, String)> {
    let body = got
        .lock()
        .unwrap()
        .iter()
        .rev()
        .find(|(p, _)| p == "/v1/metrics")
        .map(|(_, b)| b.clone())
        .expect("no metrics exported");
    let req = ExportMetricsServiceRequest::decode(body.as_slice()).unwrap();
    let mut out = Vec::new();
    for rm in &req.resource_metrics {
        for sm in &rm.scope_metrics {
            for metric in sm.metrics.iter().filter(|m| m.name == otel::REQUESTS) {
                let Some(metric::Data::Sum(s)) = &metric.data else {
                    panic!("{}", metric.name)
                };
                for dp in &s.data_points {
                    out.push((dp.attributes.clone(), number(dp)));
                }
            }
        }
    }
    out
}

fn overflow(kvs: &[KeyValue]) -> bool {
    kvs.iter().any(|kv| kv.key == "otel.metric.overflow")
}

/// CX-ST-03: each OTLP stream's cardinality limit comes from the configuration, so 2,700
/// label combinations (30 routes) all export as themselves and match `/metrics`; with
/// the SDK's default limit, the excess would be merged into one overflow series.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn otlp_streams_sized_from_configuration() {
    let (base, got) = collector().await;
    let bounds = SeriesBounds {
        routes: 30,
        applications: 0,
    };
    let otlp = Otlp::with_bounds(&context(), Some(&base), &bounds).unwrap();
    let prom = export_requests(otlp).await;
    let points = exported_requests(&got);
    assert_eq!(points.len(), 30 * 15 * 6);
    assert!(points.iter().all(|(a, _)| !overflow(a)));
    let otlp_samples: BTreeSet<Sample> = points
        .iter()
        .map(|(a, v)| (otel::REQUESTS.to_owned(), attrs(a), v.clone()))
        .collect();
    assert_eq!(otlp_samples, prom);

    // The SDK's default: 2,000 combinations, then one overflow series for the rest.
    let (base, got) = collector().await;
    let otlp = Otlp::new(&context(), Some(&base)).unwrap();
    export_requests(otlp).await;
    let points = exported_requests(&got);
    assert_eq!(points.iter().filter(|(a, _)| overflow(a)).count(), 1);
    assert_eq!(points.len(), 2_001);
}

/// A collector that accepts connections and never answers.
async fn silent_collector() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((conn, _)) = listener.accept().await {
            held.push(conn);
        }
    });
    format!("http://{addr}")
}

/// An address where connections are refused.
async fn refusing_collector() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    format!("http://{addr}")
}

/// Uncertainty (c) of the session store review: with a collector that is slow or
/// refuses connections, recording telemetry stays an in-memory update or a queue push
/// (excess records are dropped and counted), `Telemetry::shutdown` returns within its
/// bound, and the process can exit right after (the runtime does not wait on exports).
fn unresponsive_collector_is_bounded(collector: fn() -> Pin<Box<dyn Future<Output = String>>>) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let base = collector().await;
        let t = telemetry(Otlp::new(&context(), Some(&base)).unwrap());
        let started = Instant::now();
        for i in 0..20_000u64 {
            t.log(Level::Info, "load", &[("n", LogValue::U64(i))]);
            t.metrics().request(Some("wiki"), "forwarded", 200, 0.001);
        }
        let recording = started.elapsed();
        assert!(recording < Duration::from_secs(5), "{recording:?}");
        let started = Instant::now();
        t.shutdown(Duration::from_secs(2)).await;
        let shutdown = started.elapsed();
        assert!(shutdown < Duration::from_millis(2_500), "{shutdown:?}");
    });
    let started = Instant::now();
    drop(rt);
    let exit = started.elapsed();
    assert!(exit < Duration::from_secs(6), "{exit:?}");
}

#[test]
fn slow_collector_does_not_block() {
    unresponsive_collector_is_bounded(|| Box::pin(silent_collector()));
}

#[test]
fn refusing_collector_does_not_block() {
    unresponsive_collector_is_bounded(|| Box::pin(refusing_collector()));
}
