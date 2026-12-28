//! Internal errors end to end (audit-events.md §8): a panic becomes an `error` line, a
//! metric and one envelope at a Sentry or GlitchTip stand-in; what is not delivered is
//! counted. The panic hook is global to the process, so one test only installs it.
#![allow(
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::type_complexity
)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use abalone_core::dsn::Dsn;
use abalone_core::secret::Key32;
use abalone_telemetry::otlp::Otlp;
use abalone_telemetry::{
    Capture, Exporter, InternalError, Level, Reporter, SinkContext, SpanRecord, Telemetry,
    install_panic_hook,
};
use serde_json::Value;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

type Received = Arc<Mutex<Vec<(String, String)>>>;

/// An HTTP server that records each request's head and body and answers `status`.
async fn server(status: &'static str) -> (String, Received) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let got: Received = Arc::default();
    let g = Arc::clone(&got);
    tokio::spawn(async move {
        while let Ok((conn, _)) = listener.accept().await {
            tokio::spawn(answer(conn, Arc::clone(&g), status));
        }
    });
    (addr, got)
}

async fn answer(mut conn: TcpStream, got: Received, status: &'static str) {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        if conn.read(&mut byte).await.unwrap_or(0) == 0 {
            return;
        }
        buf.push(byte[0]);
    }
    let head = String::from_utf8(buf).unwrap().to_ascii_lowercase();
    let len = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length: ")?.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0; len];
    conn.read_exact(&mut body).await.unwrap();
    let body = String::from_utf8_lossy(&body).into_owned();
    got.lock().unwrap().push((head, body));
    let resp = format!("HTTP/1.1 {status}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
    let _ = conn.write_all(resp.as_bytes()).await;
}

fn hub(addr: &str, exporter: Option<Otlp>) -> (Arc<Capture>, Telemetry) {
    let lines = Arc::new(Capture::default());
    let dsn = Dsn::parse(&format!("http://publickey@{addr}/42"), false).unwrap();
    let t = Telemetry::new(
        SinkContext::default(),
        &Key32::new([7; 32]),
        Level::Info,
        Box::new(Arc::clone(&lines)),
        exporter.map(|x| -> Box<dyn Exporter> { Box::new(x) }),
    )
    .with_reporter(Reporter::new(&dsn, "prod").unwrap());
    (lines, t)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn panics_are_reported_without_their_formatted_text() {
    let (addr, got) = server("200 OK").await;
    let (lines, t) = hub(&addr, None);
    let t = Arc::new(t);
    install_panic_hook(&t, || Some("ab".repeat(16)));

    assert!(tokio::spawn(async { panic!("static text") }).await.is_err());
    let canary = "hunter2".to_owned();
    // The same position twice: logged and reported once, counted twice.
    for _ in 0..2 {
        let c = canary.clone();
        assert!(
            tokio::spawn(async move { panic!("cookie {c}") })
                .await
                .is_err()
        );
    }
    t.shutdown(Duration::from_secs(10)).await;

    let got = got.lock().unwrap().clone();
    assert_eq!(got.len(), 2, "{got:?}");
    let (head, body) = &got[0];
    assert!(
        head.starts_with("post /api/42/envelope/ http/1.1"),
        "{head}"
    );
    assert!(head.contains("sentry_key=publickey"), "{head}");
    let parts: Vec<&str> = body.lines().collect();
    let [envelope, item, event] = parts.as_slice() else {
        panic!("{body}");
    };
    let envelope: Value = serde_json::from_str(envelope).unwrap();
    let item: Value = serde_json::from_str(item).unwrap();
    assert_eq!(item["type"], "event");
    assert_eq!(item["length"], event.len());
    let event: Value = serde_json::from_str(event).unwrap();
    assert_eq!(event["event_id"], envelope["event_id"]);
    assert_eq!(event["event_id"].as_str().unwrap().len(), 32);
    assert_eq!(event["level"], "fatal");
    assert_eq!(event["environment"], "prod");
    assert_eq!(event["tags"]["request_id"], "ab".repeat(16));
    let exception = &event["exception"]["values"][0];
    assert_eq!(exception["type"], "panic");
    assert_eq!(exception["value"], "static text");
    let frame = &exception["stacktrace"]["frames"][0];
    let file = frame["filename"].as_str().unwrap();
    assert!(file.ends_with("tests/error_reporting.rs"), "{file}");
    assert!(frame["lineno"].as_u64().unwrap() > 0);

    let logged = lines.lines();
    assert_eq!(logged.len(), 2, "{logged:?}");
    let line: Value = serde_json::from_str(&logged[1]).unwrap();
    assert_eq!(line["level"], "error");
    assert_eq!(line["code"], "panic");
    assert_eq!(line["request_id"], "ab".repeat(16));
    assert!(!format!("{logged:?}{got:?}").contains("hunter2"));
    t.sync_metrics();
    let metrics = t.metrics().encode();
    assert!(metrics.contains("abalone_internal_errors_total{code=\"panic\"} 3"));
    assert!(metrics.contains("abalone_error_reports_dropped_total 0"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn undelivered_reports_and_records_are_counted() {
    let (addr, got) = server("401 Unauthorized").await;
    let otlp = Otlp::new(&SinkContext::default(), Some(&format!("http://{addr}"))).unwrap();
    let (_, t) = hub(&addr, Some(otlp));
    let at = std::panic::Location::caller();
    // One report, one log record, one span.
    t.internal_error(&InternalError::new("proxy.route_missing", at, None));
    let now = std::time::SystemTime::now();
    t.span(&SpanRecord {
        request_id: [1; 16],
        method: "GET",
        route: None,
        upstream: None,
        canonical_path: None,
        status: 500,
        start: now,
        end: now,
    });
    t.shutdown(Duration::from_secs(10)).await;
    let paths = format!("{:?}", got.lock().unwrap());
    for p in ["/api/42/envelope/", "/v1/logs", "/v1/traces"] {
        assert!(paths.contains(p), "{p} not called: {paths}");
    }
    t.sync_metrics();
    let metrics = t.metrics().encode();
    assert!(
        metrics.contains("abalone_error_reports_dropped_total 1"),
        "{metrics}"
    );
    assert!(
        metrics.contains("abalone_otlp_dropped_total 2"),
        "{metrics}"
    );
}
