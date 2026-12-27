//! Response bounds while the client does not read (Codex reviews CX-F2-01, CX-FN-02):
//! hyper polls a response body only when it can send more of it, so session re-checks,
//! `stream_max_duration` and `request_timeout` must end a response that hyper is not
//! polling (HTTP/1.1 with a full socket buffer, HTTP/2 with a stream window at zero), and
//! re-checks count from admission, not from the response head. The bound holds until
//! hyper is done with the response body (CX-F3-02), and ends the request body too while
//! hyper is not polling it (CX-F3-01).

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use abalone_proxy::observe::{CloseReason, Completion, Outcome, RequestSummary};
use http_body_util::BodyExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

use crate::harness::h2raw::*;
use crate::harness::*;

type Frame = (u8, u8, u32, Vec<u8>);

const WINDOW_UPDATE: u8 = 8;

/// A raw HTTP/2 client that keeps the connection healthy while it reads: it sends a `PING`
/// of its own before each read and acknowledges the server's `PING`s and `SETTINGS`, so
/// neither the keep-alive `PING` nor `idle_timeout` closes the connection.
#[derive(Default)]
struct H2Client {
    buf: Vec<u8>,
    closed: bool,
}

impl H2Client {
    /// Connects with `SETTINGS_INITIAL_WINDOW_SIZE = 0`: no stream can receive `DATA`.
    async fn connect_zero_window(env: &Env) -> (Self, TcpStream) {
        let mut s = TcpStream::connect(env.addr).await.unwrap();
        s.write_all(PREFACE).await.unwrap();
        s.write_all(&frame(SETTINGS, 0, 0, &[0, 4, 0, 0, 0, 0]))
            .await
            .unwrap();
        (Self::default(), s)
    }

    /// Reads frames for `wait`.
    async fn pump(&mut self, s: &mut TcpStream, wait: Duration) -> Vec<Frame> {
        let _ = s.write_all(&frame(PING, 0, 0, &[7; 8])).await;
        let deadline = tokio::time::Instant::now() + wait;
        let mut out = Vec::new();
        let mut chunk = vec![0u8; 65536];
        while !self.closed {
            let n = match tokio::time::timeout_at(deadline, s.read(&mut chunk)).await {
                Err(_) => break,
                Ok(Ok(0) | Err(_)) => {
                    self.closed = true;
                    break;
                }
                Ok(Ok(n)) => n,
            };
            self.buf.extend_from_slice(&chunk[..n]);
            while let Some(f) = self.take() {
                if f.0 == PING && f.1 & 1 == 0 {
                    let _ = s.write_all(&frame(PING, 1, 0, &f.3)).await;
                }
                if f.0 == SETTINGS && f.1 & 1 == 0 {
                    let _ = s.write_all(&frame(SETTINGS, 1, 0, &[])).await;
                }
                out.push(f);
            }
        }
        out
    }

    fn take(&mut self) -> Option<Frame> {
        if self.buf.len() < 9 {
            return None;
        }
        let len =
            ((self.buf[0] as usize) << 16) | ((self.buf[1] as usize) << 8) | self.buf[2] as usize;
        if self.buf.len() < 9 + len {
            return None;
        }
        let stream =
            u32::from_be_bytes([self.buf[5], self.buf[6], self.buf[7], self.buf[8]]) & 0x7fff_ffff;
        let f = (
            self.buf[3],
            self.buf[4],
            stream,
            self.buf[9..9 + len].to_vec(),
        );
        self.buf.drain(..9 + len);
        Some(f)
    }
}

/// Opens stream 1 on `host` and `path` with the session cookie over a zero window, reads
/// for 500 ms (the response head arrives, no `DATA` can), then waits up to 3 s for the
/// stream to be reset, keeping the connection alive. `revoke` runs before the wait.
/// Returns how long the reset took after `revoke`.
async fn zero_window_stream_reset(
    env: &Env,
    host: &str,
    path: &str,
    revoke: impl FnOnce(),
) -> Duration {
    let (mut c, mut s) = H2Client::connect_zero_window(env).await;
    let cookie = SESSION_COOKIE.as_bytes();
    let block = request_block(path, host, &[(b"cookie", cookie)]);
    s.write_all(&frame(HEADERS, END_HEADERS | END_STREAM, 1, &block))
        .await
        .unwrap();
    let mut seen = Vec::new();
    for _ in 0..5 {
        seen.extend(c.pump(&mut s, Duration::from_millis(100)).await);
    }
    assert!(seen.iter().any(|f| f.0 == HEADERS && f.2 == 1), "{seen:?}");
    assert!(
        !seen
            .iter()
            .any(|f| f.0 == DATA && f.2 == 1 && !f.3.is_empty()),
        "{seen:?}"
    );
    assert!(!seen.iter().any(|f| f.0 == RST_STREAM), "{seen:?}");
    revoke();
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(3) {
        let frames = c.pump(&mut s, Duration::from_millis(100)).await;
        assert!(!frames.iter().any(|f| f.0 == GOAWAY), "{frames:?}");
        assert!(!c.closed, "the connection stays open");
        if frames.iter().any(|f| f.0 == RST_STREAM && f.2 == 1) {
            let e = start.elapsed();
            // The connection still serves: PINGs acknowledged, no GOAWAY.
            let after = c.pump(&mut s, Duration::from_millis(200)).await;
            assert!(
                after.iter().any(|f| f.0 == PING && f.1 & 1 == 1),
                "{after:?}"
            );
            assert!(!c.closed);
            return e;
        }
    }
    panic!("stream 1 was not reset");
}

async fn one_summary(env: &Env) -> RequestSummary {
    assert!(
        eventually(Duration::from_secs(3), || !env
            .observer
            .requests
            .lock()
            .unwrap()
            .is_empty())
        .await
    );
    let summaries = env.observer.requests.lock().unwrap().clone();
    assert_eq!(summaries.len(), 1, "{summaries:?}");
    summaries[0].clone()
}

async fn long_lived_closed(env: &Env, reason: CloseReason) -> bool {
    eventually(Duration::from_secs(2), || {
        env.observer
            .long_lived
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.reason == reason)
    })
    .await
}

/// CX-F2-01, HTTP/1.1: an SSE stream whose client stopped reading (its socket buffers
/// full, hyper no longer polls the body) is closed by the re-check that finds the session
/// revoked, and the upstream connection with it.
#[tokio::test]
async fn revoked_stream_closes_under_h1_backpressure() {
    let (h, p) = probe();
    let env = Env::start(Options::default().app(h)).await;
    let mut s = TcpStream::connect(env.addr).await.unwrap();
    s.write_all(
        format!(
            "GET /sse-flood HTTP/1.1\r\nhost: stream.example.com\r\ncookie: {SESSION_COOKIE}\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let head = read_head(&mut s).await;
    assert_eq!(status_of(&head), 200, "{head}");
    // The client reads nothing more: the buffers fill within milliseconds.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!p.dropped.load(Ordering::SeqCst));
    env.gate.revoked.store(true, Ordering::SeqCst);
    let start = Instant::now();
    assert!(
        eventually(Duration::from_secs(3), || p.dropped.load(Ordering::SeqCst)).await,
        "the upstream connection is closed"
    );
    // Re-checks every 200 ms: the next one closes it.
    let e = start.elapsed();
    assert!(e < Duration::from_millis(1500), "{e:?}");
    let summary = one_summary(&env).await;
    assert_eq!(summary.completion, Completion::Recheck, "{summary:?}");
    assert_eq!(summary.status, 200, "{summary:?}");
    assert!(long_lived_closed(&env, CloseReason::Recheck).await);
    drop(s);
}

/// CX-F2-01, HTTP/2: a client keeps an SSE stream's window at zero while acknowledging
/// PINGs; the re-check that finds the session revoked resets that stream (and only it)
/// and closes the upstream connection.
#[tokio::test]
async fn revoked_stream_closes_under_h2_zero_window() {
    let (h, p) = probe();
    // Short enough for keep-alive PINGs to flow, and be acknowledged, during the test.
    let env = Env::start(
        Options::default()
            .app(h)
            .extra("[limits]\nidle_timeout = \"600ms\"\n"),
    )
    .await;
    let revoked = env.gate.revoked.clone();
    let e = zero_window_stream_reset(&env, "stream.example.com", "/sse", || {
        revoked.store(true, Ordering::SeqCst);
    })
    .await;
    assert!(e < Duration::from_millis(1500), "{e:?}");
    assert!(eventually(Duration::from_secs(2), || p.dropped.load(Ordering::SeqCst)).await);
    let summary = one_summary(&env).await;
    assert_eq!(summary.completion, Completion::Recheck, "{summary:?}");
    assert_eq!(summary.status, 200, "{summary:?}");
    assert!(long_lived_closed(&env, CloseReason::Recheck).await);
}

/// A route with a 2 s re-check interval and an upstream that may take 10 s to answer.
const LATE: &str = r#"
[[upstreams]]
id = "late"
url = "http://{APP}"
response_header_timeout = "10s"

[[routes]]
id = "late"
host = "late.example.com"
path = "/"
mode = "browser"
upstream = "late"
application = "app"
policy = { allow_any_authenticated = true }
recheck_interval = "2s"
"#;

/// Reads the body until it ends; returns whether it ended with an error.
async fn drain_err(resp: http::Response<hyper::body::Incoming>) -> bool {
    let mut body = resp.into_body();
    loop {
        match body.frame().await {
            None => return false,
            Some(Err(_)) => return true,
            Some(Ok(_)) => {}
        }
    }
}

/// CX-F2-01: re-checks count from admission, not from the response head. The head arrives
/// 1.5 intervals (3 s) after admission; the store hangs: the re-check due one interval
/// after admission is overdue at two intervals, and the stream closes then, at 4 s (on
/// the old schedule, which started at the head, 5 s).
#[tokio::test]
async fn late_response_with_a_hung_store_closes_two_intervals_after_admission() {
    let (h, p) = probe();
    let env = Env::start(Options::default().app(h).extra(LATE)).await;
    *env.gate.recheck_delay.lock().unwrap() = Duration::from_secs(30);
    let start = Instant::now();
    let r = env
        .get(
            "late.example.com",
            "/late-sse/3000",
            &[("cookie", SESSION_COOKIE)],
        )
        .await;
    assert_eq!(r.status(), http::StatusCode::OK);
    let head = start.elapsed();
    assert!(head >= Duration::from_millis(2900), "{head:?}");
    assert!(drain_err(r).await, "cut short");
    let e = start.elapsed();
    assert!(
        e >= Duration::from_millis(3700) && e < Duration::from_millis(4600),
        "{e:?}"
    );
    assert_eq!(env.gate.rechecks.load(Ordering::SeqCst), 1);
    assert_eq!(env.gate.overdue.load(Ordering::SeqCst), 1);
    assert!(eventually(Duration::from_secs(2), || p.dropped.load(Ordering::SeqCst)).await);
    let summary = one_summary(&env).await;
    assert_eq!(summary.completion, Completion::Recheck, "{summary:?}");
    assert!(long_lived_closed(&env, CloseReason::Recheck).await);
}

/// CX-F2-01: a request still waiting for its response head when a re-check closes it
/// ends then (two intervals, 4 s, after admission with a hung store): no response, the
/// connection closed (configuration.md §2.4). The head would come at 7 s.
#[tokio::test]
async fn hung_store_ends_a_request_still_waiting_for_its_head() {
    let (h, _) = probe();
    let env = Env::start(Options::default().app(h).extra(LATE)).await;
    *env.gate.recheck_delay.lock().unwrap() = Duration::from_secs(30);
    let start = Instant::now();
    let r = raw(
        env.addr,
        format!(
            "GET /late-sse/7000 HTTP/1.1\r\nhost: late.example.com\r\ncookie: {SESSION_COOKIE}\r\n\r\n"
        )
        .as_bytes(),
        Duration::from_secs(9),
    )
    .await;
    let e = start.elapsed();
    assert!(r.closed);
    assert!(r.text.is_empty(), "no response: {}", r.text);
    assert!(
        e >= Duration::from_millis(3700) && e < Duration::from_millis(5000),
        "{e:?}"
    );
    assert_eq!(env.gate.overdue.load(Ordering::SeqCst), 1);
    let summary = one_summary(&env).await;
    assert_eq!(summary.status, 0, "{summary:?}");
    assert_eq!(summary.outcome, Outcome::Forwarded, "{summary:?}");
    assert_eq!(summary.completion, Completion::Recheck, "{summary:?}");
}

/// CX-FN-02, HTTP/1.1: a response whose upstream frames are always ready, read slowly,
/// ends at `request_timeout` (1 s on `small`) and closes the upstream connection.
#[tokio::test]
async fn ready_body_read_slowly_ends_at_request_timeout_h1() {
    let (h, p) = probe();
    let env = Env::start(Options::default().app(h)).await;
    let mut s = TcpStream::connect(env.addr).await.unwrap();
    s.write_all(b"GET /flood HTTP/1.1\r\nhost: small.example.com\r\n\r\n")
        .await
        .unwrap();
    let head = read_head(&mut s).await;
    assert_eq!(status_of(&head), 200, "{head}");
    // 4 KiB every 50 ms: data is always waiting for the client, which keeps reading.
    let reader = tokio::spawn(async move {
        let mut b = vec![0u8; 4096];
        loop {
            tokio::time::sleep(Duration::from_millis(50)).await;
            if matches!(s.read(&mut b).await, Ok(0) | Err(_)) {
                return;
            }
        }
    });
    assert!(
        eventually(Duration::from_secs(4), || p.dropped.load(Ordering::SeqCst)).await,
        "the upstream connection is closed"
    );
    let summary = one_summary(&env).await;
    assert_eq!(summary.completion, Completion::Timeout, "{summary:?}");
    assert!(
        summary.duration >= Duration::from_millis(900)
            && summary.duration < Duration::from_millis(2000),
        "{summary:?}"
    );
    reader.abort();
}

/// CX-F2-03: hyper's keep-alive `PING` times out while the socket is full. hyper ends the
/// streams at once, but its `GOAWAY`, and the timeout the connection future returns after
/// it, wait for room in the socket; here the client never reads again, so the connection
/// task closes the connection when it goes idle (h2 stops reading once a `GOAWAY` is
/// pending), 300 to 375 ms later. The stream's report waits for that cause: a timeout,
/// not a client abort.
#[tokio::test]
async fn keep_alive_timeout_with_a_full_socket_is_a_timeout() {
    let (h, _) = probe();
    // `PING` after 300 ms without a request frame, timeout 300 ms later.
    let env = Env::start(
        Options::default()
            .app(h)
            .extra("[limits]\nidle_timeout = \"300ms\"\n"),
    )
    .await;
    let mut s = TcpStream::connect(env.addr).await.unwrap();
    s.write_all(PREFACE).await.unwrap();
    s.write_all(&frame(SETTINGS, 0, 0, &[])).await.unwrap();
    let cookie = SESSION_COOKIE.as_bytes();
    let block = request_block("/sse-flood", "stream.example.com", &[(b"cookie", cookie)]);
    s.write_all(&frame(HEADERS, END_HEADERS | END_STREAM, 1, &block))
        .await
        .unwrap();
    // A frame that needs no answer and does not count as a request frame for hyper's
    // keep-alive: the connection is never idle while the proxy reads.
    let nudge = frame(WINDOW_UPDATE, 0, 0, &1u32.to_be_bytes());
    // Phase 1: reads everything (the default windows let 64 KiB through), never answers
    // the server's PING, and waits for it, so it is written before the socket fills.
    let start = Instant::now();
    let mut c = H2Client::default();
    let mut chunk = vec![0u8; 65536];
    'wait: loop {
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "no PING from the server"
        );
        s.write_all(&nudge).await.unwrap();
        if let Ok(n) = tokio::time::timeout(Duration::from_millis(50), s.read(&mut chunk)).await {
            let n = n.unwrap();
            assert!(n > 0, "closed early");
            c.buf.extend_from_slice(&chunk[..n]);
            while let Some(f) = c.take() {
                if f.0 == PING && f.1 & 1 == 0 {
                    break 'wait;
                }
            }
        }
    }
    // Phase 2: windows wide open, then never reads again: the socket fills before the
    // keep-alive timeout.
    s.write_all(&frame(WINDOW_UPDATE, 0, 1, &0x4000_0000u32.to_be_bytes()))
        .await
        .unwrap();
    s.write_all(&frame(WINDOW_UPDATE, 0, 0, &0x4000_0000u32.to_be_bytes()))
        .await
        .unwrap();
    let nudger = tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_millis(50)).await;
            if s.write_all(&nudge).await.is_err() {
                return;
            }
        }
    });
    let summary = one_summary(&env).await;
    assert_eq!(summary.completion, Completion::Timeout, "{summary:?}");
    assert_eq!(summary.status, 200, "{summary:?}");
    nudger.abort();
}

/// CX-FN-02, HTTP/2: the same response on a stream whose window stays at zero is reset at
/// `request_timeout`.
#[tokio::test]
async fn ready_body_in_a_zero_window_ends_at_request_timeout_h2() {
    let (h, p) = probe();
    let env = Env::start(Options::default().app(h)).await;
    let start = Instant::now();
    let e = zero_window_stream_reset(&env, "small.example.com", "/flood", || {}).await;
    // Reset 1 s after the request; the wait started 500 ms in.
    let total = start.elapsed();
    assert!(
        total >= Duration::from_millis(900) && total < Duration::from_millis(2200),
        "{total:?} {e:?}"
    );
    assert!(eventually(Duration::from_secs(2), || p.dropped.load(Ordering::SeqCst)).await);
    let summary = one_summary(&env).await;
    assert_eq!(summary.completion, Completion::Timeout, "{summary:?}");
}

/// CX-F3-02: hyper polls a response's frame before it waits for the stream's window, and
/// holds it until the client grants some. A finite response whose single frame is held so
/// (a zero window, `PING`s acknowledged) still ends at `request_timeout`: the stream is
/// reset, and the summary reports `timeout`, not `complete`.
#[tokio::test]
async fn last_frame_held_by_a_zero_window_ends_at_request_timeout_h2() {
    let (h, _) = probe();
    let env = Env::start(Options::default().app(h)).await;
    let start = Instant::now();
    // `/slow/0`: four bytes with a `Content-Length`, the body's end known with its only
    // frame.
    let e = zero_window_stream_reset(&env, "small.example.com", "/slow/0", || {}).await;
    // Reset 1 s after the request; the wait started 500 ms in.
    let total = start.elapsed();
    assert!(
        total >= Duration::from_millis(900) && total < Duration::from_millis(2200),
        "{total:?} {e:?}"
    );
    let summary = one_summary(&env).await;
    assert_eq!(summary.completion, Completion::Timeout, "{summary:?}");
    assert_eq!(summary.status, 200, "{summary:?}");
}

/// A raw HTTP/2 upstream for CX-F3-01: it grants no stream window
/// (`SETTINGS_INITIAL_WINDOW_SIZE = 0`, sent first), answers the first request at once
/// with a `200` head and 16 bytes of a body that never ends, and records the type and
/// stream of each frame it receives. `grant` opens stream 1's window.
struct Stingy {
    addr: SocketAddr,
    frames: Arc<Mutex<Vec<(u8, u32)>>>,
    grant: Arc<Notify>,
}

async fn spawn_stingy() -> Stingy {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let frames = Arc::new(Mutex::new(Vec::new()));
    let grant = Arc::new(Notify::new());
    let (seen, granted) = (frames.clone(), grant.clone());
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        s.write_all(&frame(SETTINGS, 0, 0, &[0, 4, 0, 0, 0, 0]))
            .await
            .unwrap();
        let mut preface = vec![0u8; PREFACE.len()];
        s.read_exact(&mut preface).await.unwrap();
        let mut c = H2Client::default();
        let mut chunk = vec![0u8; 65536];
        let mut answered = false;
        loop {
            tokio::select! {
                n = s.read(&mut chunk) => {
                    let n = match n {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    c.buf.extend_from_slice(&chunk[..n]);
                    while let Some(f) = c.take() {
                        seen.lock().unwrap().push((f.0, f.2));
                        let reply = if f.0 == SETTINGS && f.1 & 1 == 0 {
                            Some(frame(SETTINGS, 1, 0, &[]))
                        } else if f.0 == PING && f.1 & 1 == 0 {
                            Some(frame(PING, 1, 0, &f.3))
                        } else if f.0 == HEADERS && !answered {
                            answered = true;
                            // HPACK static index 8: `:status: 200`.
                            let mut r = frame(HEADERS, END_HEADERS, f.2, &[0x88]);
                            r.extend(frame(DATA, 0, f.2, &[b'y'; 16]));
                            Some(r)
                        } else {
                            None
                        };
                        if let Some(r) = reply
                            && s.write_all(&r).await.is_err()
                        {
                            return;
                        }
                    }
                }
                () = granted.notified() => {
                    let update = frame(WINDOW_UPDATE, 0, 1, &(1u32 << 20).to_be_bytes());
                    if s.write_all(&update).await.is_err() {
                        return;
                    }
                }
            }
        }
    });
    Stingy {
        addr,
        frames,
        grant,
    }
}

/// An HTTP/2 upstream on a route with a 1 s `request_timeout`.
const STINGY: &str = r#"
[[upstreams]]
id = "stingy"
url = "http://{STINGY}"
http2 = true

[[routes]]
id = "stingy"
host = "stingy.example.com"
path = "/"
mode = "public"
upstream = "stingy"
request_timeout = "1s"
body_read_timeout = "30s"
"#;

/// CX-F3-01: an HTTP/2 upstream answers at once and withholds upload capacity, so hyper's
/// upload task holds a chunk of the request body, and the body, waiting for that capacity.
/// The client keeps its window at zero, so the response's bound fires in the stream's
/// watch (`request_timeout`), which drops the stream's task. Both streams are reset all the
/// same: the client's, whose request body is released, and the upstream's, whose upload
/// task is dropped with the chunk it held, so nothing of the body follows once the
/// upstream grants capacity.
#[tokio::test]
async fn early_response_with_a_stalled_upload_ends_both_streams_at_request_timeout() {
    let up = spawn_stingy().await;
    let env =
        Env::start(Options::default().extra(&STINGY.replace("{STINGY}", &up.addr.to_string())))
            .await;
    let (mut c, mut s) = H2Client::connect_zero_window(&env).await;
    let start = Instant::now();
    let mut block = Vec::new();
    literal(&mut block, b":method", b"POST");
    literal(&mut block, b":scheme", b"http");
    literal(&mut block, b":path", b"/upload");
    literal(&mut block, b":authority", b"stingy.example.com");
    s.write_all(&frame(HEADERS, END_HEADERS, 1, &block))
        .await
        .unwrap();
    // The upstream answers before anything of the body was sent.
    let mut seen = Vec::new();
    while !seen.iter().any(|f: &Frame| f.0 == HEADERS && f.2 == 1) {
        assert!(start.elapsed() < Duration::from_millis(800), "{seen:?}");
        seen.extend(c.pump(&mut s, Duration::from_millis(50)).await);
    }
    // Body bytes the proxy reads, but cannot forward: the upstream grants no window.
    s.write_all(&frame(DATA, 0, 1, &[b'x'; 64])).await.unwrap();
    let reset = loop {
        assert!(
            start.elapsed() < Duration::from_secs(4),
            "the client's stream was not reset"
        );
        let frames = c.pump(&mut s, Duration::from_millis(100)).await;
        assert!(!c.closed, "the connection stays open");
        if frames.iter().any(|f| f.0 == RST_STREAM && f.2 == 1) {
            break start.elapsed();
        }
    };
    assert!(
        reset >= Duration::from_millis(900) && reset < Duration::from_millis(2200),
        "{reset:?}"
    );
    // The upstream's stream is reset too, before it granted any window...
    assert!(
        eventually(Duration::from_secs(1), || up
            .frames
            .lock()
            .unwrap()
            .contains(&(RST_STREAM, 1)))
        .await,
        "{:?}",
        up.frames.lock().unwrap()
    );
    // ...and nothing of the body follows once it does.
    up.grant.notify_one();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let frames = up.frames.lock().unwrap().clone();
    assert!(!frames.contains(&(DATA, 1)), "{frames:?}");
    let summary = one_summary(&env).await;
    assert_eq!(summary.completion, Completion::Timeout, "{summary:?}");
    assert_eq!(summary.status, 200, "{summary:?}");
}
